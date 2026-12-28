#!/usr/bin/env python3
"""
檔案用途：驗證 scripts/hook_adapter.py 跨四宿主（Antigravity / Claude Code / Codex CLI / Gemini CLI）與四事件的正規化、純策略評估、宿主回應序列化、惡意/異常輸入 fail-closed 與 CLI 子程序契約；所在層：tests/；主要關聯：scripts/hook_adapter.py、docs/PORTABLE_HOOKS_SPEC.md。
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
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
    """驗證邊界讀取、重複鍵拒絕、非標準 JSON 常數與隱形字元防護。"""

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

    def test_parse_strict_json_rejects_malformed_empty_non_object_and_constants(self) -> None:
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
    """驗證 4 宿主 x 4 事件（16 組合）完整正規化與非法宿主/事件/別名拒絕。"""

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
    """驗證純策略評估、fail-closed 行為、Antigravity protojson 不變量與各宿主回應契約。"""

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

    def test_evaluate_policy_fails_closed_on_invalid_event_or_policy(self) -> None:
        valid_pre = ha.normalize_event("claude", _make_synthetic_payload("claude", "PreToolUse"))
        valid_stop = ha.normalize_event("antigravity", _make_synthetic_payload("antigravity", "Stop"))

        # 無效事件 -> PreToolUse 預設 fail-closed deny
        d_bad_ev = ha.evaluate_policy_decision("not-an-event", ha.HookPolicy())
        self.assertEqual(d_bad_ev.action, "deny")
        self.assertTrue(d_bad_ev.fail_closed)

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

    def test_claude_codex_gemini_wire_contracts_and_stop_no_loop(self) -> None:
        # Claude & Codex PreToolUse permissionDecision
        for host in ("claude", "codex"):
            pre_ev = ha.normalize_event(host, _make_synthetic_payload(host, "PreToolUse"))
            for action in ("allow", "deny", "ask"):
                code, payload = ha.render_host_response(
                    host, pre_ev, ha.HookDecision(action=action, reason="policy msg")
                )
                self.assertEqual(code, 0)
                self.assertEqual(payload["hookSpecificOutput"]["hookEventName"], "PreToolUse")
                self.assertEqual(payload["hookSpecificOutput"]["permissionDecision"], action)

            # fail_closed deny 採 exit 2
            code_fc, payload_fc = ha.render_host_response(
                host, pre_ev, ha.HookDecision(action="deny", reason="bad", fail_closed=True)
            )
            self.assertEqual(code_fc, 2)
            self.assertEqual(payload_fc["hookSpecificOutput"]["permissionDecision"], "deny")

            # Stop 永遠回傳 {} (exit 0)，絕不回傳 block 造成無窮迴圈
            stop_ev = ha.normalize_event(host, _make_synthetic_payload(host, "Stop"))
            for action in ("stop", "deny", "ask", "allow", "noop"):
                self.assertEqual(
                    ha.render_host_response(host, stop_ev, ha.HookDecision(action=action, reason="x")),
                    (0, {}),
                )

        # Gemini BeforeTool / AfterAgent
        gem_pre = ha.normalize_event("gemini", _make_synthetic_payload("gemini", "PreToolUse"))
        for action in ("allow", "deny", "ask"):
            code, payload = ha.render_host_response(
                "gemini", gem_pre, ha.HookDecision(action=action, reason="gem msg")
            )
            self.assertEqual(code, 0)
            self.assertEqual(payload["decision"], action)

        code_fc, payload_fc = ha.render_host_response(
            "gemini", gem_pre, ha.HookDecision(action="deny", reason="bad", fail_closed=True)
        )
        self.assertEqual(code_fc, 2)
        self.assertEqual(payload_fc["decision"], "deny")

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

    def _run_cli(self, args: list[str], stdin_bytes: bytes) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, ADAPTER_SCRIPT, *args],
            input=stdin_bytes,
            capture_output=True,
            timeout=5,
            check=False,
        )

    def test_cli_antigravity_stop_valid_and_malformed_always_emit_stop(self) -> None:
        valid = json.dumps(_make_synthetic_payload("antigravity", "Stop")).encode("utf-8")
        proc_ok = self._run_cli(["--host", "antigravity", "--event", "Stop"], valid)
        self.assertEqual(proc_ok.returncode, 0)
        self.assertEqual(proc_ok.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

        # 截斷/重複鍵/超長輸入仍維持 Stop 安全輸出
        for bad in [
            b"{broken",
            b'{"hookEventName":"Stop","hookEventName":"Stop","conversationId":"c1"}',
            b"x" * (ha.MAX_PAYLOAD_BYTES + 16),
        ]:
            with self.subTest(bad_len=len(bad)):
                proc_bad = self._run_cli(["--host", "antigravity", "--event", "Stop"], bad)
                self.assertEqual(proc_bad.returncode, 0)
                self.assertEqual(proc_bad.stdout.decode("utf-8").strip(), '{"decision":"stop"}')

    def test_cli_pre_tool_use_fail_closed_across_hosts(self) -> None:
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

    def test_cli_claude_and_gemini_policy_flags(self) -> None:
        claude_payload = json.dumps(_make_synthetic_payload("claude", "PreToolUse")).encode("utf-8")
        proc_ask = self._run_cli(
            ["--host", "claude", "--event", "PreToolUse", "--ask-tool", "Bash"],
            claude_payload,
        )
        self.assertEqual(proc_ask.returncode, 0)
        out_ask = json.loads(proc_ask.stdout.decode("utf-8"))
        self.assertEqual(out_ask["hookSpecificOutput"]["permissionDecision"], "ask")

        gemini_payload = json.dumps(_make_synthetic_payload("gemini", "PreToolUse")).encode("utf-8")
        proc_deny = self._run_cli(
            ["--host", "gemini", "--event", "BeforeTool", "--deny-pattern", "pytest"],
            gemini_payload,
        )
        self.assertEqual(proc_deny.returncode, 0)
        out_deny = json.loads(proc_deny.stdout.decode("utf-8"))
        self.assertEqual(out_deny["decision"], "deny")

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

        # PostToolUse / SessionStart 策略 deny/stop 跨宿主渲染
        for host in ("claude", "codex", "gemini"):
            post_ev = ha.normalize_event(host, _make_synthetic_payload(host, "PostToolUse"))
            code_deny, out_deny = ha.render_host_response(
                host, post_ev, ha.HookDecision(action="deny", reason="flagged")
            )
            self.assertEqual(code_deny, 0)
            expected_key = "deny" if host == "gemini" else "block"
            self.assertEqual(out_deny["decision"], expected_key)

            sess_ev = ha.normalize_event(host, _make_synthetic_payload(host, "SessionStart"))
            code_stop, out_stop = ha.render_host_response(
                host, sess_ev, ha.HookDecision(action="stop", reason="halted")
            )
            self.assertEqual(code_stop, 0)
            self.assertIs(out_stop["continue"], False)


if __name__ == "__main__":
    unittest.main()
