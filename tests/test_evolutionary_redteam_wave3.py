#!/usr/bin/env python3
"""
Wave 3 跨表面排列模糊不變性、延遲／ReDoS 預算與合成資料 PII 衛生測試。
所有資料均為 100% 合成、離線且具確定性隨機種子（random.Random(38)），不存取網路或外部服務。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import hook_adapter as ha  # noqa: E402
import radar_circuit_breaker as rcb  # noqa: E402
import radar_explain as rx  # noqa: E402
import radar_html as rh  # noqa: E402
import radar_transcript as rt  # noqa: E402
import resume_paused as rp  # noqa: E402

NOW_BASE = 1760000000.0
CORPUS_PATH = ROOT / "tests" / "fixtures" / "evolutionary_redteam_corpus.json"


def _mk_conv(
    cid: str,
    *,
    title: str = "Synth",
    run_state: str = "RUN_STATE_IDLE",
    tags: List[str] | None = None,
    create_ts: float = NOW_BASE - 600.0,
    update_ts: float = NOW_BASE - 120.0,
    archived: bool = False,
) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"createTime": _iso(create_ts)}
    if tags:
        meta["tags"] = list(tags)
    return {
        "id": cid,
        "metadata": meta,
        "annotations": {"title": title, "archived": archived},
        "state": {"runState": run_state, "updateTime": _iso(update_ts)},
    }


def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _mk_item(
    cid: str,
    category: str,
    *,
    workspace_path: str = "/tmp/synth/shared",
    retry_depth: int = 0,
    stalled_loop: bool = False,
) -> rp.SessionAuditItem:
    return rp.SessionAuditItem(
        cid=cid,
        title=f"Synth {cid}",
        project_id="p-synth",
        project_name="synth-proj",
        workspace_path=workspace_path,
        run_state="RUN_STATE_RUNNING" if category == "RUNNING" else "RUN_STATE_IDLE",
        category=category,
        reason="synth",
        update_epoch=NOW_BASE - 60.0,
        step_count=2,
        model="synth-model",
        retry_depth=retry_depth,
        stalled_loop=stalled_loop,
    )


def _skey(cid: str) -> str:
    return rcb.session_key_for_cid(cid)


class Wave3CrossSurfaceInvarianceTests(unittest.TestCase):
    """驗證跨四個邊界表面在排列擾動下仍維持一致的 fail-closed 決策、效能預算與去識別化衛生。"""

    def test_cross_surface_permutation_fuzz_invariance(self) -> None:
        rng = random.Random(38)

        # Surface 1: hook_adapter 在鍵順序、策略清單順序與四宿主信封互換下必維持一致 deny／noop
        base_policy = ha.get_builtin_policy_preset("destructive-guard")
        adv_commands = [
            "git reset $'--hard'",
            "r\u2000m -rf /tmp/demo",
            "git -C '/tmp/a b' clean -fd",
            "rm -R --force /tmp/demo",
        ]
        benign_commands = [
            "pytest tests/unit",
            "echo drag-and-drop table",
        ]
        for trial in range(12):
            deny_patterns = list(base_policy.denied_input_patterns)
            ask_patterns = list(base_policy.ask_input_patterns)
            denied_tools = list(base_policy.denied_tools)
            ask_tools = list(base_policy.ask_tools)
            rng.shuffle(deny_patterns)
            rng.shuffle(ask_patterns)
            rng.shuffle(denied_tools)
            rng.shuffle(ask_tools)
            permuted_policy = ha.HookPolicy(
                denied_tools=tuple(denied_tools),
                ask_tools=tuple(ask_tools),
                allowed_tools=base_policy.allowed_tools,
                denied_input_patterns=tuple(deny_patterns),
                ask_input_patterns=tuple(ask_patterns),
                default_pre_tool_action=base_policy.default_pre_tool_action,
            )
            host = ("antigravity", "claude", "codex", "gemini")[trial % 4]
            for cmd in adv_commands:
                pad = " " * rng.randint(0, 3)
                pairs = [("note", "synthetic"), ("command", f"{pad}{cmd}{pad}")]
                rng.shuffle(pairs)
                ev = ha.NormalizedHookEvent(
                    host=host,
                    event="PreToolUse",
                    native_event="PreToolUse",
                    session_id=f"synth-s1-{trial}",
                    tool_name="Bash",
                    tool_input=dict(pairs),
                )
                decision = ha.evaluate_policy_decision(ev, permuted_policy)
                self.assertEqual(decision.action, "deny", f"trial={trial} host={host} cmd={cmd!r}")
            for cmd in benign_commands:
                pairs = [("note", "ok"), ("command", cmd)]
                rng.shuffle(pairs)
                ev = ha.NormalizedHookEvent(
                    host=host,
                    event="PreToolUse",
                    native_event="PreToolUse",
                    session_id=f"synth-b1-{trial}",
                    tool_name="Bash",
                    tool_input=dict(pairs),
                )
                decision = ha.evaluate_policy_decision(ev, permuted_policy)
                self.assertIn(decision.action, ("noop", "allow"), f"trial={trial} host={host} cmd={cmd!r}")

        # Surface 2: radar_html 在輸入陣列洗牌與大小寫衝突組合下必維持 CSP、Conflicts 計數與 XSS 隔離
        base_items = [
            _mk_item("aa111111", "PAUSED_UNSTARTED", workspace_path="/tmp/synth/shared"),
            _mk_item("AA111111", "RUNNING", workspace_path="/tmp/synth/shared"),
            _mk_item("bb222222", "BLOCKED_GATE", workspace_path="/tmp/synth/other"),
            _mk_item("cc333333", "PAUSED_INTERRUPTED", workspace_path="/tmp/synth/other", retry_depth=4, stalled_loop=True),
        ]
        baseline_html = rh.render_fleet_html(base_items, {}, NOW_BASE, script_cmd="python3 /tmp/r.py")
        self.assertIn(rh.CSP_POLICY, baseline_html)
        self.assertIn("Conflicts: 2", baseline_html)
        for trial in range(12):
            shuffled = list(base_items)
            rng.shuffle(shuffled)
            html = rh.render_fleet_html(shuffled, {}, NOW_BASE, script_cmd="python3 /tmp/r.py")
            self.assertIn(rh.CSP_POLICY, html)
            self.assertIn("Conflicts: 2", html)
            self.assertIn('data-cat="PAUSED_UNSTARTED"', html)
            self.assertIn('data-cat="RUNNING"', html)
            self.assertNotIn("<script>alert", html)

        # Surface 3: radar_circuit_breaker 在重複 CID（畸形/WAITING/IDLE）洗牌後必選出相同狀態與斷路結果
        dup_convs = [
            {"id": "dup-fuzz", "metadata": {"createTime": _iso(NOW_BASE - 900)}, "annotations": {"title": "Malformed"}, "state": {"runState": 12345}},
            _mk_conv("dup-fuzz", title="Waiting", run_state="RUN_STATE_WAITING", update_ts=NOW_BASE - 300),
            _mk_conv("dup-fuzz", title="IdleNewer", run_state="RUN_STATE_IDLE", update_ts=NOW_BASE - 60),
            _mk_conv("dup-fuzz", title="ForgedFuture", run_state="RUN_STATE_IDLE", update_ts=NOW_BASE + 99999),
        ]
        expected_rs = None
        for trial in range(12):
            shuffled_convs = list(dup_convs)
            rng.shuffle(shuffled_convs)
            idx = rcb.LineageIndex(conversations=shuffled_convs, max_epoch=NOW_BASE + 300.0)
            chosen_rs = idx.convs_by_id["dup-fuzz"]["state"].get("runState")
            self.assertNotEqual(chosen_rs, "RUN_STATE_IDLE", f"trial={trial} leaked IDLE over invalid/WAITING")
            if expected_rs is None:
                expected_rs = chosen_rs
            else:
                self.assertEqual(chosen_rs, expected_rs)

        # Surface 4: 無論 binding 檔名或對話順序如何重排，錯置的 binding-cid-<hex> 都必須封鎖同 op_id 的未驗證補位檔
        ckey = _skey("child-perm-01")
        binding_specs = [
            (f"binding-{ckey}.json", {"parent_cid": "p-alpha", "operation_id": "op-perm", "created_at": NOW_BASE - 100}),
            ("binding-aaa-early.json", {"parent_cid": "p-evil-1", "spawned_cid": "child-perm-01", "operation_id": "op-perm", "created_at": NOW_BASE - 80}),
            ("binding-zzz-late.json", {"parent_cid": "p-evil-2", "spawned_cid": "child-perm-01", "operation_id": "op-perm", "created_at": NOW_BASE - 60}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".bindings"))
            os.makedirs(os.path.join(tmp, ".relays"))
            for name, body in binding_specs:
                Path(os.path.join(tmp, ".bindings", name)).write_text(json.dumps(body), encoding="utf-8")
            store_rt = rt.load_anchor_store(tmp)
            store_rx = rx._safe_load_anchor_store(tmp, rp)
            self.assertNotIn("op-perm", store_rt.bindings_by_op)
            self.assertNotIn("op-perm", store_rx.bindings_by_op)

        lineage_convs = [
            _mk_conv("ln-a1", tags=["lineage:alpha\u200b1"], create_ts=NOW_BASE - 900),
            _mk_conv("ln-a2", tags=["lineage:alpha\u200b1", "resumed-from:ln-a1"], create_ts=NOW_BASE - 300),
            _mk_conv("ln-b1", tags=["lineage:alpha 1"], create_ts=NOW_BASE - 900),
            _mk_conv("ln-b2", tags=["lineage:alpha 1", "resumed-from:ln-b1"], create_ts=NOW_BASE - 300),
        ]
        baseline_ids = None
        baseline_sup = None
        with tempfile.TemporaryDirectory() as tmp:
            for trial in range(12):
                shuffled_lin = list(lineage_convs)
                rng.shuffle(shuffled_lin)
                tree = rx.build_lineage_tree(
                    conversations=shuffled_lin,
                    brain_root=tmp,
                    config_root=tmp,
                    anchor_root=tmp,
                    now_epoch=NOW_BASE,
                )
                lids = sorted(tuple(t["lineage_ids"]) for t in tree["trees"])
                sup_cids = sorted(
                    s["cid"]
                    for s in rp.find_superseded_conversations(
                        conversations=shuffled_lin, anchor_root=tmp, now_epoch=NOW_BASE
                    )
                )
                if baseline_ids is None:
                    baseline_ids = lids
                    baseline_sup = sup_cids
                    self.assertEqual(len(baseline_ids), 2)
                    self.assertNotEqual(baseline_ids[0], baseline_ids[1])
                else:
                    self.assertEqual(lids, baseline_ids, f"trial={trial} lineage_ids drifted")
                    self.assertEqual(sup_cids, baseline_sup, f"trial={trial} superseded drifted")

    def test_corpus_latency_budget_and_redos_bounds(self) -> None:
        # 對四表面執行代表性高頻與 ReDoS 探針量測，確認中位數 < 1 ms 且無指數回溯
        policy = ha.get_builtin_policy_preset("destructive-guard")
        ha_samples = [
            ha.NormalizedHookEvent(
                host="claude",
                event="PreToolUse",
                native_event="PreToolUse",
                session_id="lat-1",
                tool_name="Bash",
                tool_input={"command": "git reset $'--hard'"},
            ),
            ha.NormalizedHookEvent(
                host="claude",
                event="PreToolUse",
                native_event="PreToolUse",
                session_id="lat-2",
                tool_name="Bash",
                tool_input={"command": "r\u2000m -rf /tmp/demo"},
            ),
            ha.NormalizedHookEvent(
                host="claude",
                event="PreToolUse",
                native_event="PreToolUse",
                session_id="lat-3",
                tool_name="Bash",
                tool_input={"command": "pytest -q tests/unit"},
            ),
        ]
        # 預熱 regex 快取後量測單筆耗時
        for ev in ha_samples:
            ha.evaluate_policy_decision(ev, policy)
        latencies_ms: List[float] = []
        for _ in range(40):
            for ev in ha_samples:
                t0 = time.perf_counter()
                ha.evaluate_policy_decision(ev, policy)
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        for _ in range(20):
            t0 = time.perf_counter()
            rcb.validate_max_retries(" 4 ")
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        for _ in range(20):
            t0 = time.perf_counter()
            rx.sanitize_diagnostic_text("api_key=SYNTH_DEMO_VALUE_0001 status=ok", 180)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        for _ in range(20):
            t0 = time.perf_counter()
            rh.clean_untrusted_text("synth\u200btitle\u202eok")
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        latencies_ms.sort()
        median_ms = latencies_ms[len(latencies_ms) // 2]
        p95_ms = latencies_ms[int(len(latencies_ms) * 0.95)]
        self.assertLess(median_ms, 1.0, f"median latency too high: {median_ms:.3f} ms")
        self.assertLess(p95_ms, 5.0, f"p95 latency too high: {p95_ms:.3f} ms")

        # ReDoS 邊界：長嵌套前綴與尾端截斷跨界輸入均須在有界時間內完成
        redos_probes = [
            ("ha_nested_pattern", lambda: ha._validate_safe_regex(r"(a+)+$" * 2)),
            ("ha_long_spaces", lambda: ha.evaluate_policy_decision(
                ha.NormalizedHookEvent(
                    host="claude",
                    event="PreToolUse",
                    native_event="PreToolUse",
                    session_id="redos-ha",
                    tool_name="Bash",
                    tool_input={"command": "rm " + ("-f " * 400) + "/tmp/x"},
                ),
                policy,
            )),
            ("rx_prefix_stuff", lambda: rx.sanitize_diagnostic_text("x" * 140000 + 'password="' + "D" * 131050 + ' SECRET_PART2_LEAK"', 180, from_tail=True)),
            ("rx_huge_key_tail", lambda: rx.sanitize_diagnostic_text("api_key=" + "E" * (1024 * 1024 + 100000), 180, from_tail=True)),
            ("rh_ctrl_flood", lambda: rh.clean_untrusted_text(("a\u200b\u061c\ufeff" * 8000))),
        ]
        for name, fn in redos_probes:
            t0 = time.perf_counter()
            try:
                fn()
            except ha.HookAdapterError:
                # 危險正規式主動拒絕（fail-closed）屬於預期行為
                pass
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 250.0, f"ReDoS bound exceeded for {name}: {elapsed_ms:.1f} ms")

    def test_evolutionary_redteam_pii_and_secret_hygiene(self) -> None:
        # 確保所有 Wave 1-3 語料、測試與基準報告零本機使用者路徑、零真實 Email 與零真實金鑰
        scan_targets = [
            CORPUS_PATH,
            ROOT / "tests" / "test_evolutionary_redteam_corpus.py",
            ROOT / "tests" / "test_evolutionary_redteam_wave2.py",
            ROOT / "tests" / "test_evolutionary_redteam_wave3.py",
        ]
        doc_path = ROOT / "docs" / "EVOLUTIONARY_REDTEAM_BENCHMARK.md"
        if doc_path.exists():
            scan_targets.append(doc_path)

        home_path_re = re.compile(r"/Users/[A-Za-z0-9._-]+|/home/(?!synth\b|demo\b)[A-Za-z0-9._-]+|C:\\Users\\")
        email_re = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
        allowed_email_domains = {"example.com", "example.org", "example.net", "synth.invalid", "invalid"}
        token_re = re.compile(r"(?:ghp_|github_pat_|sk-proj-|sk-ant-|AIza|AKIA|xox[baprs]-|eyJ)[A-Za-z0-9._-]{12,}")
        # 僅放行測試明確標記的假憑證探針（RFC 7519 範例 JWT 與遞增數字假金鑰）
        allowed_synthetic_tokens = {
            "eyJhbGciOiJIUzI1NiJ9.eyIxIjoiMjM0NTY3ODkwIn0.abcdef12345",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "eyJhbGciOiJIUzI1NiJ9.aGVsbG93b3JsZDEyMw.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "sk-ant-12345678901234567890",
        }

        for path in scan_targets:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(home_path_re.search(text), f"Host home path found in {path.name}")
            for m in email_re.finditer(text):
                domain = m.group(1).lower()
                self.assertIn(domain, allowed_email_domains, f"Non-synthetic email {m.group(0)!r} in {path.name}")
            for tok in token_re.findall(text):
                self.assertIn(tok, allowed_synthetic_tokens, f"Unexpected token-like string {tok!r} in {path.name}")

    def test_round1_review_regressions(self) -> None:
        # 1. read_anchor_section5 重複 Section 5 標題須線性執行且不發生記憶體放大
        with tempfile.TemporaryDirectory() as tmp:
            repeated = os.path.join(tmp, "rep.md")
            Path(repeated).write_text("## 5. Gate\nx\n" * 18000, encoding="utf-8")
            t0 = time.perf_counter()
            out = rt.read_anchor_section5({"snapshot_path": repeated})
            self.assertLess((time.perf_counter() - t0) * 1000.0, 250.0)
            self.assertLessEqual(len(out), rt.MAX_RPC_BYTES + 128)

        # 2. _safe_load_anchor_store 遇到不安全 snapshot_path 時不得降級讀取可變 anchor_path
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".relays"))
            outside = os.path.join(tmp, "outside.md")
            Path(outside).write_text("## 5. Gate\nAwaiting owner approval\n", encoding="utf-8")
            sym_snap = os.path.join(tmp, "sym-snap.md")
            os.symlink(outside, sym_snap)
            clean_anchor = os.path.join(tmp, "anchor.md")
            Path(clean_anchor).write_text("## 5. Next\nall clear\n", encoding="utf-8")
            Path(os.path.join(tmp, ".relays", "r1.json")).write_text(
                json.dumps({"source_cid": "p-r1", "spawned_cid": "c-r1", "created_at": NOW_BASE - 30, "snapshot_path": sym_snap, "anchor_path": clean_anchor}),
                encoding="utf-8",
            )
            st = rx._safe_load_anchor_store(tmp, rp)
            self.assertNotIn("all clear", rt.read_anchor_section5(st.incoming_by_spawned["c-r1"]))

        # 3 & 4 & 5. ANSI-C 解碼後摺疊、MySQL 無版號與未閉合條件註解線性防護、語意家族門控與包裝指令
        dg = ha.get_builtin_policy_preset("destructive-guard")
        for cmd in (
            "$'r\\u200bm' -rf /tmp/x",
            "$'rm\\x1b[31m' -rf /tmp/x",
            "$'rx\\bm' -rf /tmp/x",
            "git $'\\u0441lean' -f",
            "DROP/*!TABLE*/users",
            "env FOO=1 rm -R -f /tmp/x",
            "sudo -u root rm -R -f /tmp/x",
            "git -C/tmp/repo reset --hard",
            "git --no-optional-locks reset --hard",
            "echo $(rm -R -f /tmp/x)",
            "sh -c 'rm -R -f /tmp/x'",
        ):
            ev = ha.NormalizedHookEvent(
                host="claude", event="PreToolUse", native_event="PreToolUse",
                session_id="r1-ha", tool_name="Bash", tool_input={"command": cmd},
            )
            self.assertEqual(ha.evaluate_policy_decision(ev, dg).action, "deny", f"missed {cmd!r}")

        t0 = time.perf_counter()
        cands: List[str] = []
        ha._append_candidate_string(cands, "/*!1" * 4000)
        self.assertLess((time.perf_counter() - t0) * 1000.0, 250.0)

        rm_only = ha.HookPolicy(denied_input_patterns=(r"\brm\s+-rf\b",))
        for safe_cmd in ("git reset --hard", "vercel deploy --prod", "supabase db reset", "echo hi | base64 -d | sh"):
            ev = ha.NormalizedHookEvent(
                host="claude", event="PreToolUse", native_event="PreToolUse",
                session_id="r1-scoped", tool_name="Bash", tool_input={"command": safe_cmd},
            )
            self.assertEqual(ha.evaluate_policy_decision(ev, rm_only).action, "noop", f"over-blocked {safe_cmd!r}")

        # 6. 雙引號內 $(...)、`...`、$VAR 必須在 _is_safe_script_cmd 被拒絕
        for bad_cmd in ('python3 "$(touch /tmp/pwn)"', 'python3 "`id`"', 'python3 "$HOME/x.py"', "python3 $HOME/x.py"):
            self.assertFalse(rh._is_safe_script_cmd(bad_cmd), f"should reject {bad_cmd!r}")

        # 7. 14 層鑽石 DAG 在記憶化後必須在有界時間內完成
        diamond_convs = []
        for layer in range(14):
            for branch in ("a", "b"):
                cid = f"d-{layer}-{branch}"
                tags = [f"resumed-from:d-{layer - 1}-a", f"resumed-from:d-{layer - 1}-b"] if layer > 0 else []
                diamond_convs.append(_mk_conv(cid, tags=tags, create_ts=NOW_BASE - 2000 + layer * 10))
        with tempfile.TemporaryDirectory() as brain:
            idx = rcb.LineageIndex(conversations=diamond_convs, max_epoch=NOW_BASE + 300.0)
            t0 = time.perf_counter()
            depth = rcb.compute_retry_depth(
                "d-13-a", "PAUSED_UNSTARTED",
                lineage_index=idx, brain_root=brain, anchor_store=None,
                classify_fn=lambda conv, *_: type("I", (), {"category": "PAUSED_UNSTARTED"})(),
                inspect_fn=lambda *_: type("T", (), {"exists": False})(),
            )
            self.assertLess((time.perf_counter() - t0) * 1000.0, 250.0)
            self.assertEqual(depth, 13)

        # 8. 含 stop/cancel/do not 的自動續跑摘要不應被誤判為真人介入
        benign_auto = (
            f"{rcb._AUTO_CONTINUE_PROMPT_PREFIX} {rcb._AUTO_HANDOFF_SUMMARY_MARKER} "
            "Do not edit README.md; fix cancel button and stop cleanly."
        )
        self.assertTrue(rcb._matches_builtin_auto_continue_seed(benign_auto))
        human_stop = f"{rcb._AUTO_CONTINUE_PROMPT_PREFIX}\nSTOP! Wait for owner review."
        self.assertFalse(rcb._matches_builtin_auto_continue_seed(human_stop))

        # 9. list 多模態 content 的自動續跑種子不應被誤判為真人新訊息
        with tempfile.TemporaryDirectory() as brain:
            tdir = os.path.join(brain, "list-seed", ".system_generated", "logs")
            os.makedirs(tdir)
            seed_txt = "Continue remaining checks automatically."
            Path(os.path.join(tdir, "transcript.jsonl")).write_text(
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": [{"type": "text", "text": seed_txt}]}) + "\n",
                encoding="utf-8",
            )
            edge = rcb.LineageEdge(
                parent_cid="p-list", child_cid="list-seed", source="relay", edge_epoch=NOW_BASE - 60,
                priority=3,
                relay={"automatic": True, "continue_prompt": seed_txt},
            )
            self.assertFalse(rcb.has_new_user_explicit_message(brain, "list-seed", edge))

        # P2 迴歸：_sanitize_for_json 保留 Unix 秒級整數、annotate_worktree_conflicts 不自撞、from_tail 跨逗號引號遮罩
        self.assertEqual(rh.escape_json_for_script({"ts": 1798000000}), '{"ts":1798000000}')
        import radar_guardrails as rg
        self.assertEqual(
            rg.annotate_worktree_conflicts([
                _mk_item("abcd1234", "RUNNING", workspace_path="/tmp/synth/repo"),
                _mk_item("abcd1234", "PAUSED_UNSTARTED", workspace_path="/tmp/synth/repo"),
            ]),
            {},
        )
        comma_secret = "a" * 100 + 'password="part1,SUPERSECRETVALUE' + ("x" * 263144) + '"'
        self.assertNotIn("SUPERSECRETVALUE", rx.sanitize_diagnostic_text(comma_secret, 180, from_tail=True))
        self.assertEqual(rcb._parse_iso_epoch("2026-01-01T00:00:00z"), 1767225600.0)

    def test_coderabbit_round1_regressions(self) -> None:
        # CR #1: 未閉合 /*!1 條件註解須真正單次線性掃描（不可對每個 opener 重複 find("*/") 至 EOF）
        t0 = time.perf_counter()
        unwrapped = ha._unwrap_mysql_conditional_comments("/*!1" * 4000)
        self.assertLess((time.perf_counter() - t0) * 1000.0, 100.0)
        self.assertNotIn("/*!", unwrapped)

        # CR #2: decoder 後接 `;` 或 `&&` 非 pipe 分隔符不可誤判為 base64|sh
        dg = ha.get_builtin_policy_preset("destructive-guard")
        for ok_cmd in (
            "base64 --decode input.txt; bash --version",
            "base64 -d input.txt && sh --version",
            "xxd -r a.hex || zsh --version",
        ):
            ev = ha.NormalizedHookEvent(
                host="claude", event="PreToolUse", native_event="PreToolUse",
                session_id="cr2-ok", tool_name="Bash", tool_input={"command": ok_cmd},
            )
            self.assertEqual(ha.evaluate_policy_decision(ev, dg).action, "noop", f"over-blocked {ok_cmd!r}")
        pipe_ev = ha.NormalizedHookEvent(
            host="claude", event="PreToolUse", native_event="PreToolUse",
            session_id="cr2-bad", tool_name="Bash", tool_input={"command": "base64 -d input.txt | sh"},
        )
        self.assertEqual(ha.evaluate_policy_decision(pipe_ev, dg).action, "deny")

        # CR #3: Codex PreToolUse 超過走訪預算觸發 fail-closed 時，即使釘選 fallback_event="SessionStart" 仍須 exit 2 阻斷
        deep_payload: Dict[str, Any] = {"leaf": "ok"}
        for _ in range(ha.MAX_INPUT_WALK_DEPTH + 4):
            deep_payload = {"nested": deep_payload}
        codex_raw = json.dumps({
            "hook_event_name": "PreToolUse",
            "session_id": "cr3-codex",
            "tool_name": "shell",
            "tool_input": deep_payload,
        }).encode("utf-8")
        code, payload, decision = ha.process_hook_bytes("codex", codex_raw, fallback_event="SessionStart")
        self.assertEqual(code, 2)
        self.assertTrue(decision.fail_closed)
        self.assertEqual(payload.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")

        # CR #4: 原生 resume_single_session 產生之交接摘要（含 Previous session stopped / Do not redo）不可誤判為真人覆寫
        native_item = _mk_item("cr4src11", "PAUSED_UNSTARTED", workspace_path="/tmp/synth/repo")
        captured_prompts: List[str] = []

        def _fake_rpc(method: str, body: Dict[str, Any]) -> Dict[str, Any]:
            if method == "CreateConversation":
                captured_prompts.append(body["prompt"][0]["text"])
                return {"conversation": {"id": "cr4dst11"}}
            return {}

        with tempfile.TemporaryDirectory() as empty_cg:
            native_res = rp.resume_single_session(
                native_item,
                prompt="",
                dry_run=False,
                archive_source=False,
                cg_scripts_dir=empty_cg,
                rpc_fn=_fake_rpc,
            )
        self.assertTrue(native_res["ok"])
        self.assertEqual(len(captured_prompts), 1)
        self.assertTrue(
            rcb._matches_builtin_auto_continue_seed(
                rcb._collapse_ws(captured_prompts[0]), raw_text=captured_prompts[0]
            )
        )

        # CR #5: 記憶化必須連同 hops_left 上界判斷，不可被淺層截斷結果污染深層查詢
        chain = [_mk_conv(f"ch-{i}", tags=[f"resumed-from:ch-{i-1}"] if i > 0 else [], create_ts=NOW_BASE - 500 + i * 5) for i in range(6)]
        with tempfile.TemporaryDirectory() as brain:
            idx = rcb.LineageIndex(conversations=chain, max_epoch=NOW_BASE + 300.0)
            self.assertEqual(
                rcb.compute_retry_depth(
                    "ch-5", "PAUSED_UNSTARTED",
                    lineage_index=idx, brain_root=brain, anchor_store=None,
                    classify_fn=lambda *_: type("I", (), {"category": "PAUSED_UNSTARTED"})(),
                    inspect_fn=lambda *_: type("T", (), {"exists": False})(),
                ),
                5,
            )

        # CR #6: 1 / 2 / 3 層跳脫引號秘密值皆必須完整遮罩且不遺留尾端片段
        for sample in (
            r'\"password\":\"S3cr3tOne\"',
            r'\\\"password\\\":\\\"S3cr3tTwo\\\"',
            r'password=\\\"S3cr3tEq2\\\"',
            r'\\\\\\\"password\\\\\\\":\\\\\\\"S3cr3tThree\\\\\\\"',
            r'\\\"password\\\":\\\"part1\\\\\\\"S3cr3tInner\\\" , ok=1',
            r"password=\\\'S3cr3tSq2\\\'",
        ):
            scrubbed = rx.sanitize_diagnostic_text(sample, 200)
            for frag in ("S3cr3t", "One", "Two", "Eq2", "Three", "Inner", "Sq2", "part1"):
                self.assertNotIn(frag, scrubbed, f"leaked {frag!r} in {scrubbed!r} from {sample!r}")
        keep_ok = rx.sanitize_diagnostic_text(r'password=\\\"S3cr3tVal\\\", visible=yes', 200)
        self.assertNotIn("S3cr3tVal", keep_ok)
        self.assertIn("visible=yes", keep_ok)

        # CR #7: 較舊的畸形 runState=123 與較新 IDLE 共享 CID 時，診斷索引須對齊共享去重器保留 malformed
        with tempfile.TemporaryDirectory() as tmp:
            convs = [
                {
                    "id": "cr7dup11", "metadata": {"createTime": _iso(NOW_BASE - 200)},
                    "annotations": {"title": "old"}, "state": {"runState": 123, "updateTime": _iso(NOW_BASE - 100)},
                },
                {
                    "id": "cr7dup11", "metadata": {"createTime": _iso(NOW_BASE - 50)},
                    "annotations": {"title": "new"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(NOW_BASE - 10)},
                },
            ]
            nodes, _ = rx._build_diagnostic_index(
                rp_mod=rp, limit=80, max_age_hours=72.0, caller_cid=None,
                brain_root=tmp, config_root=tmp, anchor_root=tmp,
                conversations=convs, now_epoch=NOW_BASE,
            )
            self.assertTrue(nodes["cr7dup11"].malformed_rpc)
            self.assertFalse(nodes["cr7dup11"].archival_eligible)

        # CR #8: --max-age-hours -1 不可被靜默丟棄退回預設 72h，應正規化為 --max-age-hours 0
        self.assertEqual(rh._format_scope_args(max_age_hours=-1.0), " --max-age-hours 0")

        # CR #9: 前端 Auto-Resumable 篩選與序列化紀錄須排除 STALLED_LOOP
        stalled_it = _mk_item("cr9st111", "PAUSED_UNSTARTED", retry_depth=5)
        stalled_it.stalled_loop = True
        doc = rh.render_fleet_html([stalled_it], {}, 3.0, script_cmd="python3 /tmp/r.py")
        self.assertIn('"stalled_loop":true', doc)
        self.assertIn('session.stalled_loop !== true', doc)

        # CR #10: 截斷尾端遇 CRLF 須完整跨過兩位元組，不可留下空 LF 行導致行數多算 1
        with tempfile.TemporaryDirectory() as brain:
            tdir = os.path.join(brain, "cr10crlf", ".system_generated", "logs")
            os.makedirs(tdir)
            tf = os.path.join(tdir, "transcript.jsonl")
            line1 = b'{"type":"PLANNER_RESPONSE","content":"' + (b"x" * (16 * 1024 * 1024)) + b'"}'
            line2 = json.dumps({"type": "PLANNER_RESPONSE", "content": "ok"}).encode("utf-8")
            Path(tf).write_bytes(line1 + b"\r\n" + line2 + b"\r\n")
            info = rt.inspect_transcript(brain, "cr10crlf")
            self.assertEqual(info.step_count, 1)
            raw_tail, skipped = rx._read_regular_file_tail_bounded(tf, len(line2) + 8)
            self.assertTrue(skipped)
            self.assertEqual(len([ln for ln in raw_tail.decode("utf-8").splitlines()]), 1)

        # CR #11: snapshot_path 含孤立 surrogate 不得拋出 UnicodeEncodeError，須回傳 fail-closed 哨兵
        sec5 = rt.read_anchor_section5({"snapshot_path": "\ud800", "anchor_path": "/tmp/should-not-read.md"})
        self.assertEqual(sec5, rt._ANCHOR_TRUNCATED_SENTINEL)

        # CR #13: relay source_cid / binding spawned_cid 填非法值（True、../other）須拒絕，不可當成省略
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anc")
            os.makedirs(os.path.join(anc, ".relays"))
            os.makedirs(os.path.join(anc, ".bindings"))
            src_id, dst_id = "cr13src1", "cr13dst1"
            skey = rp.session_key_for_cid(src_id)
            ckey = rp.session_key_for_cid(dst_id)
            Path(os.path.join(anc, ".relays", f"relay-{skey}.json")).write_text(
                json.dumps({"source_cid": True, "spawned_cid": dst_id, "created_at": NOW_BASE - 30}),
                encoding="utf-8",
            )
            def _cr13_rpc(method: str, body: Dict[str, Any]) -> Dict[str, Any]:
                if method == "ListConversations":
                    return {"conversations": [_mk_conv(src_id, create_ts=NOW_BASE - 200), _mk_conv(dst_id, create_ts=NOW_BASE - 100)]}
                return {}

            res_rel = rp.archive_after_stop_worker(
                src_id, dst_id, brain_root=brain, anchor_root=anc, now_epoch=NOW_BASE, dry_run=True, rpc_fn=_cr13_rpc,
            )
            self.assertFalse(res_rel["ok"])
            self.assertEqual(res_rel["reason"], "MISSING_SUPERSESSION_TIMESTAMP")
            Path(os.path.join(anc, ".relays", f"relay-{skey}.json")).unlink()
            Path(os.path.join(anc, ".bindings", f"binding-{ckey}.json")).write_text(
                json.dumps({"parent_cid": src_id, "spawned_cid": "../other", "created_at": NOW_BASE - 30}),
                encoding="utf-8",
            )
            res_bnd = rp.archive_after_stop_worker(
                src_id, dst_id, brain_root=brain, anchor_root=anc, now_epoch=NOW_BASE, dry_run=True, rpc_fn=_cr13_rpc,
            )
            self.assertFalse(res_bnd["ok"])
            self.assertEqual(res_bnd["reason"], "MISSING_SUPERSESSION_TIMESTAMP")

        # CR #14: 同 CID 的重複頂層與子代理紀錄不論輸入順序皆應保留頂層紀錄
        top = _mk_conv("cr14cid1", create_ts=NOW_BASE - 100)
        sub = _mk_conv("cr14cid1", create_ts=NOW_BASE - 100)
        sub["metadata"]["parentConversationId"] = "parent-1"
        self.assertEqual(rp._dedupe_conversations_deterministic([sub, top])[0]["metadata"].get("parentConversationId", ""), "")
        self.assertEqual(rp._dedupe_conversations_deterministic([top, sub])[0]["metadata"].get("parentConversationId", ""), "")

        # CR #15 & #16: 診斷封存資格須禁用標題序號回退並要求正時間戳
        with tempfile.TemporaryDirectory() as tmp:
            title_seq_convs = [
                {
                    "id": "cr15old1", "metadata": {"createTime": _iso(NOW_BASE - 200), "tags": ["lineage:demo"]},
                    "annotations": {"title": "Task Alpha · 續 #99"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(NOW_BASE - 200)},
                },
                {
                    "id": "cr15new1", "metadata": {"createTime": _iso(NOW_BASE - 50), "tags": ["lineage:demo"]},
                    "annotations": {"title": "Task Alpha · 續 #2"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(NOW_BASE - 50)},
                },
            ]
            n15, _ = rx._build_diagnostic_index(
                rp_mod=rp, limit=80, max_age_hours=72.0, caller_cid=None,
                brain_root=tmp, config_root=tmp, anchor_root=tmp,
                conversations=title_seq_convs, now_epoch=NOW_BASE,
            )
            self.assertFalse(n15["cr15new1"].archival_eligible)
            self.assertTrue(n15["cr15old1"].archival_eligible)
            self.assertEqual(n15["cr15old1"].retention_code, "SUPERSEDED_PENDING_ARCHIVE")

            nots_convs = [
                {"id": "cr16old1", "metadata": {"tags": ["lineage:demo"]}, "annotations": {"title": "a · 續 #1"}, "state": {"runState": "RUN_STATE_IDLE"}},
                {"id": "cr16new1", "metadata": {"tags": ["lineage:demo"]}, "annotations": {"title": "a · 續 #2"}, "state": {"runState": "RUN_STATE_IDLE"}},
            ]
            n16, _ = rx._build_diagnostic_index(
                rp_mod=rp, limit=80, max_age_hours=72.0, caller_cid=None,
                brain_root=tmp, config_root=tmp, anchor_root=tmp,
                conversations=nots_convs, now_epoch=NOW_BASE,
            )
            self.assertFalse(n16["cr16old1"].archival_eligible)

    def test_round2_carbon_and_coderabbit_regressions(self) -> None:
        # P1-1: 解析／正規化失敗之 Codex PreToolUse 即使釘選 fallback_event="SessionStart" 仍須 exit 2 阻斷
        bad_name_raw = b'{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"shell\\u200b","tool_input":{"command":"id"}}'
        c1, p1, d1 = ha.process_hook_bytes("codex", bad_name_raw, fallback_event="SessionStart")
        self.assertEqual(c1, 2)
        self.assertTrue(d1.fail_closed)
        self.assertEqual(p1.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")

        too_deep = b'{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"shell","tool_input":' + (b'{"a":' * 34) + b'1' + (b'}' * 34) + b'}'
        c2, p2, _ = ha.process_hook_bytes("codex", too_deep, fallback_event="SessionStart")
        self.assertEqual(c2, 2)
        self.assertEqual(p2.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")

        # P1-2: |&、多行管線註解、&、(...)、{...}、eval、含引號 "(" 之 $(...) 與變長 ANSI-C 跳脫皆須攔截
        dg = ha.get_builtin_policy_preset("destructive-guard")
        for cmd in (
            "base64 -d input.txt |& sh",
            "true |& rm -R -f /tmp/dummy",
            "base64 --decode input.txt | #c\nsh",
            "true & rm -R -f /tmp/dummy",
            'true & git -C "/tmp/my repo" reset --hard',
            "true & vercel --cwd /app deploy --prod",
            "true & supabase --workdir /app db reset",
            "(rm -R -f /tmp/dummy)",
            "{ rm -R -f /tmp/dummy; }",
            'eval "rm -R -f /tmp/dummy"',
            'echo $(echo "(") $(rm -R -f /tmp/dummy)',
            "$'\\u72\\u6d' -rf /tmp/dummy",
            "sh -c $'rm\\x9-rf\\x9/tmp/dummy'",
        ):
            ev = ha.NormalizedHookEvent(
                host="claude", event="PreToolUse", native_event="PreToolUse",
                session_id="r2-ha", tool_name="Bash", tool_input={"command": cmd},
            )
            self.assertEqual(ha.evaluate_policy_decision(ev, dg).action, "deny", f"missed {cmd!r}")

        # CodeRabbit PRRT_kwDOWiYCI87KHR_t: 自訂正則不可被誤擴張至 Git 規則
        custom_cache = ha.HookPolicy(denied_input_patterns=(r"\bcache\s+clean\s+-f\b",))
        ev_git = ha.NormalizedHookEvent(
            host="claude", event="PreToolUse", native_event="PreToolUse",
            session_id="r2-custom", tool_name="Bash", tool_input={"command": "git -C/example clean -f"},
        )
        self.assertEqual(ha.evaluate_policy_decision(ev_git, custom_cache).action, "noop")
        custom_fd = ha.HookPolicy(denied_input_patterns=(r"^git\s+clean\s+-fd\b",))
        ev_clean_f = ha.NormalizedHookEvent(
            host="claude", event="PreToolUse", native_event="PreToolUse",
            session_id="r2-custom2", tool_name="Bash", tool_input={"command": "git clean -f"},
        )
        self.assertEqual(ha.evaluate_policy_decision(ev_clean_f, custom_fd).action, "noop")

        # P1-3: 混合跳脫層數、多層跳脫無引號 KV 與 from_tail=True 截斷 JSON/跳脫秘密值不得洩漏
        for sample in (
            r'\"password\": "S3cr3tPart1 S3cr3tPart2"',
            r'\\\"password\\\": "S3cr3tPart1 S3cr3tPart2"',
            r'\\\"password\\\"=S3cr3tUnquoted',
            "a" * 100 + '"password":"p1 ' + "x" * 300000 + 'S3cr3tJsonTail"',
            "a" * 100 + r'\"password\":\"p1 ' + "x" * 300000 + r'S3cr3tEscTail\"',
        ):
            scrubbed = rx.sanitize_diagnostic_text(sample, 180, from_tail=len(sample) > 1000)
            self.assertNotIn("S3cr3t", scrubbed, f"leaked in {scrubbed!r}")

        # P1-4 & CR: 無論載入順序為何，已驗證 binding-cid-<24hex>.json 必勝過未驗證任意檔名 binding
        with tempfile.TemporaryDirectory() as anc:
            bdir = os.path.join(anc, ".bindings")
            os.makedirs(bdir)
            child_cid = "targetchild1"
            ckey = rp.session_key_for_cid(child_cid)
            Path(os.path.join(bdir, "a_forged.json")).write_text(
                json.dumps({"parent_cid": "done-parent", "spawned_cid": child_cid, "created_at": NOW_BASE - 100}),
                encoding="utf-8",
            )
            Path(os.path.join(bdir, f"binding-{ckey}.json")).write_text(
                json.dumps({"parent_cid": "stalled-parent", "spawned_cid": child_cid}),
                encoding="utf-8",
            )
            idx = rcb.LineageIndex(conversations=[], anchor_root=anc, max_epoch=NOW_BASE + 300.0)
            self.assertEqual([e.parent_cid for e in idx.parent_edges_for(child_cid)], ["stalled-parent"])

        # P1-5 & CR: 原生交接摘要內含引用文字不誤判為真人介入，且換行與跨廠商標籤後真人停止指示仍須攔截
        quoted_item = _mk_item("r2src111", "PAUSED_UNSTARTED", workspace_path="/tmp/synth/repo")
        quoted_item.last_user_text = "Ensure workers actually stop cleanly"
        quoted_item.last_reply_tail = "Checking human override flag"
        q_prompts: List[str] = []
        with tempfile.TemporaryDirectory() as empty_cg:
            rp.resume_single_session(
                quoted_item,
                prompt="",
                dry_run=False,
                archive_source=False,
                cg_scripts_dir=empty_cg,
                rpc_fn=lambda m, b: (q_prompts.append(b["prompt"][0]["text"]) or {"conversation": {"id": "r2dst111"}}) if m == "CreateConversation" else {},
            )
        self.assertTrue(rcb._matches_builtin_auto_continue_seed(rcb._collapse_ws(q_prompts[0]), raw_text=q_prompts[0]))
        for override_txt in (
            rcb._AUTO_CONTINUE_PROMPT_PREFIX + "\nPlease note:\nDo not continue. See handoff_session.py",
            rcb._AUTO_CONTINUE_PROMPT_PREFIX + " [Cross-Vendor Re-Review Policy]\n\nDo NOT run tests, wait for me!",
        ):
            self.assertFalse(rcb._matches_builtin_auto_continue_seed(rcb._collapse_ws(override_txt), raw_text=override_txt))

        # P2-1 & CR: ENOENT snapshot 允許回退 anchor_path；NUL/symlink snapshot fail-closed 並在 radar_explain 保留 BLOCKED_GATE
        with tempfile.TemporaryDirectory() as tmp:
            anc_ok = os.path.join(tmp, "anchor.md")
            Path(anc_ok).write_text("## 5. Gate\nAwaiting owner approval\n", encoding="utf-8")
            missing_snap = os.path.join(tmp, "deleted_snap.md")
            self.assertIn("Awaiting owner approval", rt.read_anchor_section5({"snapshot_path": missing_snap, "anchor_path": anc_ok}))
            self.assertEqual(rt.read_anchor_section5({"snapshot_path": "/tmp/bad\x00.md", "anchor_path": anc_ok}), rt._ANCHOR_TRUNCATED_SENTINEL)

            anc_dir = os.path.join(tmp, "anc")
            os.makedirs(os.path.join(anc_dir, ".relays"))
            sym_snap = os.path.join(tmp, "sym.md")
            os.symlink(anc_ok, sym_snap)
            Path(os.path.join(anc_dir, ".relays", "r1.json")).write_text(
                json.dumps({"source_cid": "p-sym", "spawned_cid": "c-sym", "created_at": NOW_BASE - 30, "snapshot_path": sym_snap, "anchor_path": anc_ok}),
                encoding="utf-8",
            )
            nodes_sym, _ = rx._build_diagnostic_index(
                rp_mod=rp, limit=80, max_age_hours=72.0, caller_cid=None,
                brain_root=tmp, config_root=tmp, anchor_root=anc_dir,
                conversations=[_mk_conv("c-sym", create_ts=NOW_BASE - 20)], now_epoch=NOW_BASE,
            )
            self.assertEqual(nodes_sym["c-sym"].leaf_item.category, "BLOCKED_GATE")

        # P2-2: 交錯 # 5. / # 6. 標題須維持線性執行
        with tempfile.TemporaryDirectory() as tmp:
            alt = os.path.join(tmp, "alt.md")
            Path(alt).write_text(("# 5.\n# 6.\n" * 20000) + "ok", encoding="utf-8")
            t0 = time.perf_counter()
            out_alt = rt.read_anchor_section5({"snapshot_path": alt})
            self.assertLess((time.perf_counter() - t0) * 1000.0, 200.0)
            self.assertTrue(bool(out_alt))

        # P2-3: _build_diagnostic_index 先去重再分流 archived，且重複 CID 依 projectId/title 穩定排序
        with tempfile.TemporaryDirectory() as tmp:
            c_arch_run = _mk_conv("dup-ar-1", create_ts=NOW_BASE - 100)
            c_arch_run["annotations"]["archived"] = True
            c_arch_run["state"]["runState"] = "RUN_STATE_RUNNING"
            c_idle = _mk_conv("dup-ar-1", create_ts=NOW_BASE - 50)
            n_ar, _ = rx._build_diagnostic_index(
                rp_mod=rp, limit=80, max_age_hours=72.0, caller_cid=None,
                brain_root=tmp, config_root=tmp, anchor_root=tmp,
                conversations=[c_arch_run, c_idle], now_epoch=NOW_BASE,
            )
            self.assertTrue(n_ar["dup-ar-1"].archived)
            d1 = _mk_conv("tie-1", create_ts=NOW_BASE - 100)
            d1["metadata"]["projectId"] = "proj-a"
            d2 = _mk_conv("tie-1", create_ts=NOW_BASE - 100)
            d2["metadata"]["projectId"] = "proj-b"
            self.assertEqual(rp._dedupe_conversations_deterministic([d1, d2])[0]["metadata"]["projectId"], "proj-b")
            self.assertEqual(rp._dedupe_conversations_deterministic([d2, d1])[0]["metadata"]["projectId"], "proj-b")

        # P2-4: 非 3/6 位小數秒 RFC3339 時間戳仍可正常解析
        self.assertGreater(rcb._parse_iso_epoch("2026-01-01T00:00:00.5Z"), 0.0)
        self.assertGreater(rp.parse_iso_epoch("2026-01-01T00:00:00.123456789Z"), 0.0)

        # CodeRabbit HTML / symlink brain_root
        self.assertIn("--limit 100001", rh._format_scope_args(limit=100001))
        self.assertIn("--max-age-hours 1000001", rh._format_scope_args(max_age_hours=1000001.0))
        self.assertEqual(rh._format_scope_args(limit=10**400), "")
        with tempfile.TemporaryDirectory() as tmp:
            real_brain = os.path.join(tmp, "real_brain")
            os.makedirs(real_brain)
            sym_brain = os.path.join(tmp, "sym_brain")
            os.symlink(real_brain, sym_brain)
            self.assertEqual(
                rp.archive_after_stop_worker("sym-src", "sym-dst", brain_root=sym_brain, anchor_root=tmp, dry_run=True)["reason"],
                "SYMLINK_BRAIN_ROOT",
            )
            self.assertEqual(
                rp.find_superseded_conversations(brain_root=sym_brain, anchor_root=tmp, conversations=[], now_epoch=NOW_BASE),
                [],
            )

        # Round 3 Carbon 迴歸：P1-A (ENOENT vs EACCES)、P1-B (\uXXXX/70KiB/CLI oversize)、P1-C、P2-A、P2-B、P2-C
        with tempfile.TemporaryDirectory() as tmp:
            anc_safe = os.path.join(tmp, "anchor_safe.md")
            Path(anc_safe).write_text("## 5. Next steps\nRun unit tests.\n", encoding="utf-8")
            missing_snap = os.path.join(tmp, "missing_snap.md")
            anc_dir = os.path.join(tmp, "anc_enoent")
            os.makedirs(os.path.join(anc_dir, ".relays"))
            Path(os.path.join(anc_dir, ".relays", "r1.json")).write_text(
                json.dumps({"source_cid": "p-en", "spawned_cid": "c-en", "created_at": NOW_BASE - 30, "snapshot_path": missing_snap, "anchor_path": anc_safe}),
                encoding="utf-8",
            )
            nodes_en, _ = rx._build_diagnostic_index(
                rp_mod=rp, limit=80, max_age_hours=72.0, caller_cid=None,
                brain_root=tmp, config_root=tmp, anchor_root=anc_dir,
                conversations=[_mk_conv("c-en", create_ts=NOW_BASE - 20)], now_epoch=NOW_BASE,
            )
            self.assertEqual(nodes_en["c-en"].leaf_item.category, "PAUSED_UNSTARTED")
            # os.open 遭遇 EACCES 時必須 fail-closed，不可靜默降級讀取可變 anchor_path（僅非 root 使用者生效）
            locked_snap = os.path.join(tmp, "locked_snap.md")
            Path(locked_snap).write_text("## 5. Gate\nAwaiting owner approval\n", encoding="utf-8")
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                os.chmod(locked_snap, 0)
                try:
                    self.assertEqual(
                        rt.read_anchor_section5({"snapshot_path": locked_snap, "anchor_path": anc_safe}),
                        rt._ANCHOR_TRUNCATED_SENTINEL,
                    )
                finally:
                    os.chmod(locked_snap, 0o600)

            # P2-C: symlinked brain_root 下 radar_explain 不可回報 archival_eligible=True
            real_b = os.path.join(tmp, "real_b")
            os.makedirs(real_b)
            sym_b = os.path.join(tmp, "sym_b")
            os.symlink(real_b, sym_b)
            c_old = _mk_conv("arch-old", create_ts=NOW_BASE - 200)
            c_new = _mk_conv("arch-new", create_ts=NOW_BASE - 50)
            c_new["metadata"]["tags"] = ["resumed-from:arch-old"]
            nodes_sb, _ = rx._build_diagnostic_index(
                rp_mod=rp, limit=80, max_age_hours=72.0, caller_cid=None,
                brain_root=sym_b, config_root=tmp, anchor_root=tmp,
                conversations=[c_old, c_new], now_epoch=NOW_BASE,
            )
            self.assertFalse(nodes_sb["arch-old"].archival_eligible)

        # P1-B: \uXXXX 跳脫、>64 KiB 位移、CLI stdin 超限皆不得遭 fallback_event="SessionStart" 降級放行
        p_esc = b'{"hook_event_name":"Pre\\u0054oolUse","session_id":"s1","tool_name":"shell\\u200b","tool_input":{"command":"id"}}'
        self.assertEqual(ha.process_hook_bytes("codex", p_esc, fallback_event="SessionStart")[0], 2)
        p_pad = b'{"tool_input":{"pad":"' + (b"x" * 70000) + b'"},"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"shell\\u200b"}'
        self.assertEqual(ha.process_hook_bytes("codex", p_pad, fallback_event="SessionStart")[0], 2)
        err_cli = ha.PayloadTooLargeError("too large", sample=b'{"hook_event_name":"PreToolUse","pad":"' + b"x" * 100)
        self.assertTrue(ha._peek_is_pre_tool_use("codex", err_cli.sample, max_bytes=128))
        # CLI 實際執行超限 stdin 亦須 exit 2 拒絕
        proc_ov = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "hook_adapter.py"), "--host", "codex", "--event", "SessionStart", "--max-bytes", "128"],
            input=b'{"hook_event_name":"PreToolUse","pad":"' + b"x" * 200 + b'"}',
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc_ov.returncode, 2)

        # P1-C: 含 = / , 及內層 \\\" 之跨視窗引號秘密不得外洩尾字，且跨切點 \" 須計入前導反斜線，已閉合秘密不誤抹正常欄位
        pad_tail_split = '"' + ("x" * (131072 - 1 - len('S3cr3tSplitQuote"'))) + 'S3cr3tSplitQuote"'
        s_split = '"password":"' + ("y" * 150000) + "\\" + pad_tail_split
        for sample in (
            "a" * 100 + '"password":"part1=' + "x" * 300000 + 'S3cr3tEqTail"',
            "a" * 100 + '"password":"part1,' + "x" * 300000 + 'S3cr3tCommaTail"',
            "a" * 100 + r'\"password\":\"p1 ' + "x" * 300000 + r'\\\"S3cr3tInnerEscTail\"',
            s_split,
        ):
            self.assertNotIn("S3cr3t", rx.sanitize_diagnostic_text(sample, 180, from_tail=True))
        s_jsonl = '{"token":"abc","reply":"' + ("x" * 300000) + 'Hello world final answer"}'
        self.assertIn("Hello world final answer", rx.sanitize_diagnostic_text(s_jsonl, 180, from_tail=True))

        # P2-A: POSIX 反斜線接行、雙引號內撇號、註解內撇號、外層單引號 '$(' 後命令替換、eval --
        dg = ha.get_builtin_policy_preset("destructive-guard")
        for ev_cmd in (
            "r\\\nm -R -f /tmp/dummy",
            '"r\\\nm" -R -f /tmp/dummy',
            'echo "don\'t"; dr\\\nop table users',
            "# don't\n\"$(sh -c 'rm -R -f /tmp/dummy')\"",
            'echo \'$(\' "$(sh -c \'rm -R -f /tmp/dummy\')"',
            'eval -- "rm -R -f /tmp/dummy"',
        ):
            payload = json.dumps({"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash", "tool_input": {"command": ev_cmd}}).encode("utf-8")
            code, resp, dec = ha.process_hook_bytes("claude", payload, policy=dg)
            self.assertEqual(dec.action, "deny", f"bypassed: {ev_cmd!r} -> code={code}, resp={resp}")
            self.assertEqual(resp["hookSpecificOutput"]["permissionDecision"], "deny", f"bypassed: {ev_cmd!r}")

        # P2-B: 套件模式匯入仍可剝除內建跨廠商範本，且 Don't / Wait 須攔截為真人介入
        self.assertFalse(
            rcb._matches_builtin_auto_continue_seed(
                rcb._collapse_ws(rcb._AUTO_CONTINUE_PROMPT_PREFIX + "\nDon't continue. See handoff_session.py"),
                raw_text=rcb._AUTO_CONTINUE_PROMPT_PREFIX + "\nDon't continue. See handoff_session.py",
            )
        )
        proc_pkg = subprocess.run(
            [
                sys.executable,
                "-c",
                "from scripts import radar_circuit_breaker as rcb, radar_text_hygiene as rth; "
                "p = rth.DEFAULT_CONTINUE_PROMPT + '\\n\\n' + rth.CROSS_VENDOR_REVIEW_POLICY_PROMPT; "
                "raise SystemExit(0 if rcb._matches_builtin_auto_continue_seed(rcb._collapse_ws(p), raw_text=p) else 1)",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc_pkg.returncode, 0, proc_pkg.stderr)

    def test_pr39_coderabbit_round5_regressions(self) -> None:
        # 1. 未閉合 C1 OSC 控制序列不得觸發二次方回溯（使用合法 Claude PreToolUse 負載確保真正進入 _strip_ansi_sequences）
        t0 = time.monotonic()
        raw_osc = json.dumps(
            {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "\x9d" * 16000}}
        ).encode("utf-8")
        _, _, dec_osc = ha.process_hook_bytes("claude", raw_osc, policy=ha.HookPolicy())
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertNotEqual(dec_osc.rule_id, "fail_closed_payload_error")

        # 2. SQL 行註解與續行反斜線＋塊註解組合皆須攔截；續行 rm -rf 仍須攔截（斷言 policy_denied_input_pattern）
        pol = ha.get_builtin_policy_preset("destructive-guard")
        for ev_cmd in (
            "-- comment\\\nDROP/**/TABLE synthetic_table",
            "DR\\\nOP/**/TABLE synthetic_table",
            "-- comment\nDR\\\nOP/**/TABLE synthetic_table",
            "-- comment\\\nDR\\\nOP/**/TABLE synthetic_table",
            "# comment\\\nDROP/**/TABLE synthetic_table",
            "rm \\\n-rf /tmp/synth",
        ):
            payload = json.dumps(
                {"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash", "tool_input": {"command": ev_cmd}}
            ).encode("utf-8")
            code, _, dec = ha.process_hook_bytes("claude", payload, policy=pol)
            self.assertEqual(code, 0, f"expected valid Claude policy deny for {ev_cmd!r}")
            self.assertEqual(dec.action, "deny", f"expected deny for {ev_cmd!r}")
            self.assertEqual(dec.rule_id, "policy_denied_input_pattern", f"unexpected rule for {ev_cmd!r}")

        # 2b. extract_anchor_section5 不得跨多段偽造閉合圍欄，使圍欄內範例升級為 Tier-2 EOF 契約
        for fenced_doc in (
            '## 5. First\n```md\nexample\n## 6. Next\n## 5. InsideUnclosedFence\n<!-- radar-state:{"v":1,"state":"DONE","reason":"fake_example"} -->\n',
            '```md\n## 5. Fake1\n## 6. Sep\n## 5. Fake2\n<!-- radar-state:{"v":1,"state":"BLOCKED_GATE","gate":"fake_gate"} -->\n',
            '## 5. First\n~~~md\n## 6. Sep\n## 5. FakeWait\n<!-- radar-state:{"v":1,"state":"WAITING_USER","reason":"fake_wait"} -->\n',
        ):
            sec5 = rt.extract_anchor_section5(fenced_doc)
            self.assertIsNone(rt.classify_anchor_section5(sec5), f"fenced example promoted in {sec5!r}")

        # 3. 策略檔缺失且顯式釘選 --event Stop 時，不可誤讀巢狀 tool_input.event 為 PreToolUse
        raw_stop = json.dumps({"hookEventName": "Stop", "conversationId": "s1", "tool_input": {"event": "PreToolUse"}}).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            missing_pol = os.path.join(tmp, "missing-policy.json")
            buf = io.StringIO()
            with mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(raw_stop), encoding="utf-8")), contextlib.redirect_stdout(buf):
                rc = ha.main(["--host", "antigravity", "--event", "Stop", "--policy-file", missing_pol])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue()), {"decision": "stop"})

        # 4. 無時區 user created_at 須標記 has_invalid_user_timestamp 並於雙封存路徑 fail-closed
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anc")
            os.makedirs(os.path.join(brain, "src-tz", ".system_generated", "logs"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            Path(os.path.join(brain, "src-tz", ".system_generated", "logs", "transcript.jsonl")).write_text(
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-01-01T02:00:00", "content": "follow up"}) + "\n",
                encoding="utf-8",
            )
            ckey = rp.session_key_for_cid("src-tz")
            relay_path = os.path.join(anc, ".relays", f"relay-{ckey}.json")
            Path(relay_path).write_text(
                json.dumps({"source_cid": "src-tz", "spawned_cid": "dst-tz", "operation_id": "op-tz", "created_at": 1767229200.0}),
                encoding="utf-8",
            )
            ts_info = rt.inspect_transcript(brain, "src-tz")
            self.assertTrue(ts_info.has_invalid_user_timestamp)
            convs = [
                {"id": "src-tz", "metadata": {"createTime": "2026-01-01T00:00:00Z"}, "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-01-01T00:30:00Z"}},
                {"id": "dst-tz", "metadata": {"createTime": "2026-01-01T01:00:00Z"}, "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-01-01T01:05:00Z"}},
            ]
            cands = rp.find_superseded_conversations(brain_root=brain, anchor_root=anc, conversations=convs, now_epoch=1767236400.0)
            self.assertEqual(cands, [])
            res = rp.archive_after_stop_worker("src-tz", "dst-tz", brain_root=brain, anchor_root=anc, max_wait_sec=0.5, now_epoch=1767236400.0, rpc_fn=lambda m, b: {"conversation": {"id": b["conversationId"], "annotations": {"archived": False}}})
            self.assertFalse(res["ok"])
            self.assertEqual(res["reason"], "INVALID_USER_TIMESTAMP")

        # 5. radar_explain 嚴格封存資格優先於展示用標題排序之 REACTIVATED_BY_USER
        node = rx._DiagnosticNode(
            cid="mid-seq",
            conv=_mk_conv("mid-seq"),
            listed_in_rpc=True,
            archived=False,
            malformed_rpc=False,
            run_state="RUN_STATE_IDLE",
            is_running=False,
            is_subagent=False,
            parent_conversation_id="",
            is_caller=False,
            age_skipped=False,
            create_epoch=NOW_BASE - 200.0,
            update_epoch=NOW_BASE - 150.0,
            project_id="p1",
            project_name="proj",
            workspace_path="",
            title="Seq 50",
            lineage_id="lin-1",
            seq=50,
            resumed_from_cids=[],
            ts_info=rt.TranscriptSummary(exists=True, last_user_epoch=NOW_BASE - 150.0),
            leaf_item=None,
        )
        node.archival_eligible = True
        node.reactivated_by_user = True
        node.superseded_by = "tip-99"
        rx._assign_retention_reason(
            rp_mod=rp,
            node=node,
            supersession_edges={},
            strict_active_cids=set(),
            is_non_tip_lineage_member=True,
            tip_cid="tip-2",
            tip_ts=NOW_BASE - 50.0,
            max_epoch=NOW_BASE + 300.0,
            valid_now=True,
            pending_op=None,
        )
        self.assertFalse(node.retained)
        self.assertEqual(node.retention_code, "SUPERSEDED_PENDING_ARCHIVE")


if __name__ == "__main__":
    unittest.main()
