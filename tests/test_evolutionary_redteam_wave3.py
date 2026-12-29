#!/usr/bin/env python3
"""
Wave 3 跨表面排列模糊不變性、延遲／ReDoS 預算與合成資料 PII 衛生測試。
所有資料均為 100% 合成、離線且具確定性隨機種子（random.Random(38)），不存取網路或外部服務。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import re
import sys
import tempfile
import time
import unittest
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


if __name__ == "__main__":
    unittest.main()
