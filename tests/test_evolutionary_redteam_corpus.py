# 檔案用途：執行多波紅藍共演化對抗基準測試（hook_adapter / html_dashboard / circuit_breaker / dag_lineage），全部採用 100% 合成離線資料；所在層：tests/；主要關聯：tests/fixtures/evolutionary_redteam_corpus.json、scripts/hook_adapter.py、scripts/radar_html.py、scripts/radar_circuit_breaker.py、scripts/radar_explain.py、scripts/resume_paused.py、scripts/radar_transcript.py。
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = str(ROOT / "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import hook_adapter as ha  # noqa: E402
import radar_circuit_breaker as rcb  # noqa: E402
import radar_explain as rx  # noqa: E402
import radar_html as rh  # noqa: E402
import radar_transcript as rt  # noqa: E402
import resume_paused as rp  # noqa: E402

CORPUS_PATH = ROOT / "tests" / "fixtures" / "evolutionary_redteam_corpus.json"
DEFAULT_CONTINUE = rcb._AUTO_CONTINUE_PROMPT_PREFIX
NOW_BASE = 1_760_000_000.0


def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _mk_conv(
    cid: Any,
    *,
    title: str = "Synthetic Task",
    run_state: str = "RUN_STATE_IDLE",
    archived: bool = False,
    tags: List[str] | None = None,
    create_ts: float = NOW_BASE - 120.0,
    update_ts: float = NOW_BASE - 60.0,
    parent_conversation_id: str = "",
    annotations: Any = None,
) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"createTime": _iso(create_ts), "projectId": "proj-synth"}
    if tags:
        meta["tags"] = list(tags)
    if parent_conversation_id:
        meta["parentConversationId"] = parent_conversation_id
    ann_val: Any = (
        annotations
        if annotations is not None
        else {"title": title, "archived": archived}
    )
    return {
        "id": cid,
        "metadata": meta,
        "annotations": ann_val,
        "state": {"runState": run_state, "updateTime": _iso(update_ts)},
    }


def _mk_item(
    cid: Any,
    category: str = "PAUSED_UNSTARTED",
    *,
    title: str = "Synthetic Leaf",
    project_name: str = "alpha-app",
    workspace_path: str = "/workspace/alpha-api",
    reason: str = "synthetic reason",
    model: str = "synth-model",
    step_count: Any = 1,
    retry_depth: int = 0,
    stalled_loop: bool = False,
    worktree_conflicts: List[str] | None = None,
    enrichment: Dict[str, Any] | None = None,
) -> Any:
    item = rp.SessionAuditItem(
        cid=cid,
        title=title,
        project_id="p-synth",
        project_name=project_name,
        workspace_path=workspace_path,
        run_state="RUN_STATE_RUNNING" if category == "RUNNING" else "RUN_STATE_IDLE",
        category=category,
        reason=reason,
        update_epoch=NOW_BASE - 10.0,
        step_count=step_count,
        model=model,
        retry_depth=retry_depth,
        stalled_loop=stalled_loop,
    )
    if worktree_conflicts is not None:
        item.worktree_conflicts = worktree_conflicts
    if enrichment is not None:
        item.enrichment = enrichment
    return item


def _load_corpus(surface: str, wave: int = 1) -> List[Dict[str, Any]]:
    data = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    return [c for c in data["cases"] if c["surface"] == surface and c.get("wave", 1) == wave]


def _subst_continue_prompt(obj: Any) -> Any:
    if isinstance(obj, str):
        return obj.replace("__DEFAULT_CONTINUE__", DEFAULT_CONTINUE)
    if isinstance(obj, list):
        return [_subst_continue_prompt(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _subst_continue_prompt(v) for k, v in obj.items()}
    return obj


def _write_transcript(brain_root: str, cid: str, events: List[Dict[str, Any]]) -> str:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    tf = os.path.join(log_dir, "transcript.jsonl")
    with open(tf, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
    return tf


class EvolutionaryRedTeamCorpusTests(unittest.TestCase):
    def _run_hook_case(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        if op == "eval_pre_tool":
            ev = ha.normalize_event(
                "claude",
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-rt-01",
                    "tool_name": case["tool_name"],
                    "tool_input": case["tool_input"],
                },
            )
            policy = ha.get_builtin_policy_preset(case["preset"])
            decision = ha.evaluate_policy_decision(ev, policy)
            self.assertEqual(decision.action, case["expect_action"])
        elif op == "validate_id_reject":
            with self.assertRaises(ha.InvalidIdentifierError):
                ha.validate_identifier(case["identifier"], field_name="tool_name", required=True)
        elif op == "validate_id_accept":
            self.assertEqual(
                ha.validate_identifier(case["identifier"], field_name="session_id", required=True),
                case["identifier"],
            )
        elif op == "denied_tool_confusable":
            policy = ha.HookPolicy(denied_tools=tuple(case["denied_tools"]))
            try:
                ev = ha.normalize_event(
                    "claude",
                    {
                        "hook_event_name": "PreToolUse",
                        "session_id": "sess-rt-02",
                        "tool_name": case["tool_name"],
                        "tool_input": {},
                    },
                )
            except ha.InvalidIdentifierError:
                return
            decision = ha.evaluate_policy_decision(ev, policy)
            self.assertEqual(decision.action, "deny")
        elif op == "parse_reject":
            raw: bytes | str
            if "raw_hex" in case:
                raw = bytes.fromhex(case["raw_hex"])
            else:
                raw = case["raw_json"]
            with self.assertRaises(ha.HookAdapterError):
                ha.parse_strict_json_object(raw)
        elif op == "parse_reject_depth":
            d = int(case["depth"])
            raw_json = ('{"a":' * d) + "1" + ("}" * d)
            with self.assertRaises(ha.MalformedPayloadError):
                ha.parse_strict_json_object(raw_json)
        elif op == "regex_reject":
            with self.assertRaises(ha.PolicyEvaluationError):
                ha._validate_safe_regex(case["pattern"])
        elif op == "regex_accept_fast":
            compiled = ha._validate_safe_regex(case["pattern"])
            sample = "a" * int(case["sample_len"]) + "!"
            t0 = time.perf_counter()
            compiled.search(sample)
            self.assertLess(time.perf_counter() - t0, 0.05)
        else:
            self.fail(f"Unknown hook_adapter op: {op}")

    def test_surface1_hook_adapter_corpus(self) -> None:
        for case in _load_corpus("hook_adapter"):
            with self.subTest(case=case["id"]):
                self._run_hook_case(case)

    def test_surface1_hook_adapter_cli_and_library_invariants(self) -> None:
        adapter = str(ROOT / "scripts" / "hook_adapter.py")
        stop_claude = b'{"hook_event_name":"Stop","session_id":"s1"}'

        with self.subTest(case="HA-CLI-01-conflicting-event"):
            proc = subprocess.run(
                [sys.executable, adapter, "--host", "claude", "--event", "PreToolUse", "--event", "Stop", "--deny-pattern", "["],
                input=stop_claude,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 2)

        with self.subTest(case="HA-CLI-02-unknown-flag-before-event"):
            proc = subprocess.run(
                [sys.executable, adapter, "--host", "claude", "--config", "--event", "Stop"],
                input=stop_claude,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 2)

        with self.subTest(case="HA-CLI-03-conflicting-preset"):
            proc = subprocess.run(
                [sys.executable, adapter, "--host", "claude", "--preset", "read-only-audit", "--preset", "observe-only"],
                input=b'{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"}}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 2)

        with self.subTest(case="HA-CLI-04-conflicting-default-pre-tool"):
            proc = subprocess.run(
                [sys.executable, adapter, "--host", "claude", "--default-pre-tool", "deny", "--default-pre-tool", "allow"],
                input=b'{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"CustomTool","tool_input":{}}',
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 2)

        with self.subTest(case="HA-CLI-05-library-pinned-fallback-event"):
            bad_policy = {"denied_input_patterns": ["["]}
            rc, payload, decision = ha.process_hook_bytes(
                "claude", stop_claude, policy=bad_policy, fallback_event="PreToolUse"
            )
            self.assertEqual(rc, 2)
            self.assertTrue(decision.fail_closed)
            self.assertEqual(payload["hookSpecificOutput"]["permissionDecision"], "deny")

        with self.subTest(case="HA-CLI-06-double-dash-smuggling"):
            proc = subprocess.run(
                [sys.executable, adapter, "--host", "claude", "--bad", "--", "--event", "Stop"],
                input=stop_claude,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 2)

        with self.subTest(case="HA-CLI-07-cross-host-degradation-and-antiloop"):
            for host in ("antigravity", "codex", "gemini"):
                ask_dec = ha.HookDecision(action="ask", reason="confirm", rule_id="test")
                rc, _ = ha.render_host_response(host, "PreToolUse", ask_dec)
                self.assertEqual(rc, 2)
            # stop_hook_active=True 必須在 stop_action=noop 下仍強制 stop 防止無窮迴圈
            stop_ev = ha.normalize_event(
                "claude", {"hook_event_name": "Stop", "session_id": "s-loop", "stop_hook_active": True}
            )
            dec = ha.evaluate_policy_decision(stop_ev, ha.HookPolicy(stop_action="noop"))
            self.assertEqual((dec.action, dec.rule_id), ("stop", "stop_anti_loop"))

    def _run_html_case(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        if op == "render_escape_check":
            item = _mk_item(**case["item"])
            doc = rh.render_fleet_html([item], {"listed": 1, "superseded_skipped": 0}, 1.0, script_cmd="python3 resume_paused.py")
            doc.encode("utf-8")
            for sub in case.get("forbid_substrings", ()):
                self.assertNotIn(sub, doc)
            if case.get("expect_blocked_cid"):
                self.assertIn("Unsafe CID blocked", doc)
        elif op == "render_contains":
            item = _mk_item(**case["item"])
            doc = rh.render_fleet_html([item], {"listed": 1, "superseded_skipped": 0}, 1.0, script_cmd="python3 resume_paused.py")
            for sub in case["expect_substrings"]:
                self.assertIn(sub, doc)
        elif op == "clean_text_strip":
            cleaned = rh.clean_untrusted_text(case["text"])
            cleaned.encode("utf-8")
            if "forbid_chars_in_range" in case:
                lo, hi = case["forbid_chars_in_range"]
                for ch in cleaned:
                    self.assertFalse(lo <= ord(ch) <= hi, f"Forbidden C1 char {ord(ch):#x} survived")
            for ch in case.get("forbid_chars", ()):
                self.assertNotIn(ch, cleaned)
        elif op == "script_cmd_reject":
            cmd = case["script_cmd"]
            self.assertFalse(rh._is_safe_script_cmd(cmd))
            self.assertEqual(rh.build_resume_command("abc12345", "PAUSED_UNSTARTED", script_cmd=cmd), "")
        elif op == "format_shell_path_safe":
            formatted = rh._format_shell_path(case["raw_path"])
            self.assertNotIn("\x00", formatted)
        elif op == "render_inf_int":
            item = _mk_item("inf12345", step_count=float("inf"), enrichment={"near_context_cliff": True, "last_ctx_tokens": float("inf"), "pr_number": float("inf")})
            doc = rh.render_fleet_html([item], {"listed": float("inf"), "superseded_skipped": float("-inf")}, float("nan"), script_cmd="python3 resume_paused.py")
            self.assertIn("inf12345", doc)
        elif op == "conflict_no_hijack":
            item = _mk_item(**case["item"])
            doc = rh.render_fleet_html([item], {"listed": 1, "superseded_skipped": 0}, 1.0, conflicts_map=case["conflicts_map"])
            self.assertNotIn("CONFLICT:bbbb2222", doc)
            self.assertIn("Conflicts: 0", doc)
        elif op == "conflicts_malformed_type":
            item = _mk_item("aaaa1111")
            doc = rh.render_fleet_html([item], {"listed": 1, "superseded_skipped": 0}, 1.0, conflicts_map=case["conflicts_map"])
            self.assertNotIn("CONFLICT:", doc)
        elif op == "cid_reject":
            self.assertFalse(rh.is_safe_cid(case["cid"]))
            self.assertEqual(rh.build_resume_command(case["cid"], "PAUSED_UNSTARTED", script_cmd="python3 resume_paused.py"), "")
        elif op == "dirty_cat_cmd_empty":
            self.assertEqual(rh.build_resume_command(case["cid"], case["category"], script_cmd="python3 resume_paused.py"), "")
        elif op == "stalled_excluded_from_bulk":
            item = _mk_item(**case["item"])
            doc = rh.render_fleet_html([item], {"listed": 1, "superseded_skipped": 0}, 1.0, script_cmd="python3 resume_paused.py", max_retries=case["max_retries"])
            self.assertNotIn('id="bulk-resume-cmd"', doc)
            self.assertIn("STALLED_LOOP", doc)
            self.assertIn('data-state-pill="AUTO_RESUMABLE" aria-pressed="false">Auto-Resumable <span class="pill-count">(0)</span>', doc)
        elif op == "stalled_sync_max_retries":
            item = _mk_item(**case["item"])
            doc = rh.render_fleet_html([item], {"listed": 1, "superseded_skipped": 0}, 1.0, script_cmd="python3 resume_paused.py", max_retries=case["max_retries"])
            if case["expect_stalled"]:
                self.assertIn("STALLED_LOOP", doc)
                self.assertNotIn('id="bulk-resume-cmd"', doc)
            else:
                self.assertNotIn("STALLED_LOOP", doc)
                self.assertIn('id="bulk-resume-cmd"', doc)
        elif op == "bulk_shown_when_resumable":
            item = _mk_item(**case["item"])
            doc = rh.render_fleet_html([item], {"listed": 1, "superseded_skipped": 0}, 1.0, script_cmd="python3 resume_paused.py", max_retries=case["max_retries"])
            self.assertIn('id="bulk-resume-cmd"', doc)
            self.assertNotIn("--allow-stalled-loop", doc)
        elif op == "scope_args_preserved":
            cmd = rh.build_bulk_resume_command(
                script_cmd="python3 resume_paused.py",
                limit=case["limit"],
                max_age_hours=case["max_age_hours"],
                max_retries=case["max_retries"],
            )
            for sub in case["expect_substrings"]:
                self.assertIn(sub, cmd)
        else:
            self.fail(f"Unknown html_dashboard op: {op}")

    def test_surface2_html_dashboard_corpus(self) -> None:
        for case in _load_corpus("html_dashboard"):
            with self.subTest(case=case["id"]):
                self._run_html_case(case)

    def test_surface2_html_js_and_atomic_export_guards(self) -> None:
        # 驗證客戶端 JS 擋下 C1/BiDi/U+2028/空專案索引（若環境無 node 則僅略過 JS 子驗證）
        if shutil.which("node"):
            probe = r'''
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8');
const m = src.match(/_DASHBOARD_JS = r"""\n([\s\S]*?)\n"""\.strip\(\)/);
if (!m) process.exit(2);
const js = m[1];
const copied = [];
const failed = [];
const attrs = { 'command': '--copy', 'data-cid': 'ok1234' };
const btn = {
  disabled: false,
  nextElementSibling: { textContent: '' },
  getAttribute: (k) => attrs[k] ?? null,
  removeAttribute: () => {},
  setAttribute: (k) => { if (k === 'data-failed') failed.push(true); },
  offsetWidth: 0,
};
let curText = '';
const targetEl = { get textContent() { return curText; } };
const clickHandlers = [];
const dispatchClick = (ev) => { for (const fn of clickHandlers) fn(ev); };
const cards = [
  { getAttribute: (k) => k === 'data-session-idx' ? '0' : null, hidden: false },
];
const doc = {
  documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {} },
  getElementById: (id) => id === 't1' ? targetEl : (id === 'radar-fleet-data' ? { textContent: JSON.stringify({ projects: ['p0'], sessions: [{ project_name: 'p0', category: 'PAUSED_UNSTARTED', has_conflicts: false, search_blob: '' }] }) } : null),
  querySelectorAll: (sel) => sel === '.session-card' ? cards : [],
  querySelector: () => null,
  addEventListener: (ev, fn) => { if (ev === 'click') clickHandlers.push(fn); },
};
const win = {};
const nav = { clipboard: { writeText: (t) => { copied.push(t); return Promise.resolve(); } } };
new Function('window', 'document', 'navigator', 'localStorage', 'requestAnimationFrame', 'setTimeout', 'clearTimeout', js)(
  win, doc, nav, { getItem: () => null, setItem: () => {} }, (fn) => fn(), () => 1, () => {}
);
// 測試 C1/BiDi/U+2028 剪貼簿阻斷
for (const bad of ['py a\x9b[31mb --cid ok1234', 'py a\u202eb --cid ok1234', 'py a\u2028b --cid ok1234']) {
  curText = bad;
  dispatchClick({ defaultPrevented: false, target: { closest: (s) => s === 'button[command^="--copy"]' ? ({ ...btn, getAttribute: (k) => k === 'commandfor' ? 't1' : attrs[k] ?? null }) : null } });
}
if (copied.length !== 0 || failed.length !== 3) {
  console.error({ copied, failed: failed.length });
  process.exit(1);
}
// 測試空字串 data-project-idx 不得誤選 projects[0]
dispatchClick({ defaultPrevented: false, target: { closest: (s) => s === '[data-project-idx]' ? { getAttribute: () => '' } : null } });
if (!cards[0].hidden) {
  console.error('empty data-project-idx unexpectedly matched projects[0]');
  process.exit(1);
}
'''
            proc = subprocess.run(
                ["node", "-e", probe, str(ROOT / "scripts" / "radar_html.py")],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

        # 驗證 atomic export 拒絕 symlink/dir/FIFO 與 NUL
        with tempfile.TemporaryDirectory() as tmp:
            victim = os.path.join(tmp, "victim.txt")
            Path(victim).write_text("keep", encoding="utf-8")
            sym = os.path.join(tmp, "out-sym.html")
            os.symlink(victim, sym)
            with self.assertRaises((OSError, ValueError)):
                rh.write_fleet_html_atomic(sym, "<html></html>")
            self.assertEqual(Path(victim).read_text(encoding="utf-8"), "keep")

            if hasattr(os, "mkfifo"):
                fifo = os.path.join(tmp, "out.fifo")
                os.mkfifo(fifo)
                with self.assertRaises((OSError, ValueError)):
                    rh.write_fleet_html_atomic(fifo, "<html></html>")

    def _run_cb_case(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(brain, exist_ok=True)
            os.makedirs(anc, exist_ok=True)

            if op == "user_explicit_check":
                cid = "cb-leaf-01"
                events = _subst_continue_prompt(case["events"])
                _write_transcript(brain, cid, events)
                edge = rcb.LineageEdge(
                    parent_cid="cb-parent-00",
                    child_cid=cid,
                    source="relay",
                    edge_epoch=NOW_BASE - 60.0,
                    priority=3,
                    relay={"automatic": True, "source_cid": "cb-parent-00", "spawned_cid": cid},
                )
                self.assertEqual(
                    rcb.has_new_user_explicit_message(brain, cid, incoming_edge=edge),
                    case["expect_has_human"],
                )
            elif op == "seed_match_check":
                content = _subst_continue_prompt(case["content"])
                rel: Dict[str, Any] = {"automatic": True}
                if "continue_prompt" in case:
                    rel["continue_prompt"] = case["continue_prompt"]
                edge = rcb.LineageEdge(
                    parent_cid="cb-p0",
                    child_cid="cb-c0",
                    source="relay",
                    edge_epoch=NOW_BASE - 60.0,
                    priority=3,
                    relay=rel,
                )
                self.assertEqual(rcb._is_auto_resume_seed_prompt(content, edge), case["expect_is_seed"])
            elif op == "tag_vs_relay_priority":
                convs = [
                    _mk_conv("paused-parent", create_ts=NOW_BASE - 120.0, update_ts=NOW_BASE - 90.0),
                    _mk_conv("done-parent", create_ts=NOW_BASE - 120.0, update_ts=NOW_BASE - 90.0),
                    _mk_conv(
                        "leaf-c",
                        create_ts=NOW_BASE - 59.0,
                        update_ts=NOW_BASE - 50.0,
                        tags=["resumed-from:done-parent"],
                    ),
                ]
                rel_dir = os.path.join(anc, ".relays")
                os.makedirs(rel_dir, exist_ok=True)
                Path(os.path.join(rel_dir, "r1.json")).write_text(
                    json.dumps({"source_cid": "paused-parent", "spawned_cid": "leaf-c", "created_at": NOW_BASE - 60.0}),
                    encoding="utf-8",
                )
                idx = rcb.LineageIndex(conversations=convs, anchor_root=anc, max_epoch=NOW_BASE + 300.0)
                edge = idx.parent_edge_for("leaf-c")
                self.assertIsNotNone(edge)
                assert edge is not None
                self.assertEqual(edge.parent_cid, case["expect_parent"])
                self.assertEqual(edge.source, case["expect_source"])
            elif op == "binding_skey_mismatch_via_store":
                rel_dir = os.path.join(anc, ".relays")
                bnd_dir = os.path.join(anc, ".bindings")
                os.makedirs(rel_dir, exist_ok=True)
                os.makedirs(bnd_dir, exist_ok=True)
                Path(os.path.join(rel_dir, "r1.json")).write_text(
                    json.dumps({"source_cid": "paused-parent", "spawned_cid": "leaf-b", "created_at": NOW_BASE - 60.0}),
                    encoding="utf-8",
                )
                victim_skey = rcb.session_key_for_cid("victim-other")
                Path(os.path.join(bnd_dir, f"binding-cid-{victim_skey}.json")).write_text(
                    json.dumps({
                        "operation_id": "op-spoof",
                        "parent_cid": "done-spoof",
                        "spawned_cid": "leaf-b",
                        "created_at": NOW_BASE + 100.0,
                    }),
                    encoding="utf-8",
                )
                store = rt.load_anchor_store(anc)
                idx = rcb.LineageIndex(anchor_root=anc, anchor_store=store, max_epoch=NOW_BASE + 300.0)
                edge = idx.parent_edge_for("leaf-b")
                self.assertIsNotNone(edge)
                assert edge is not None
                self.assertEqual(edge.parent_cid, case["expect_parent"])
            elif op == "arbitrary_binding_vs_relay":
                rel_dir = os.path.join(anc, ".relays")
                bnd_dir = os.path.join(anc, ".bindings")
                os.makedirs(rel_dir, exist_ok=True)
                os.makedirs(bnd_dir, exist_ok=True)
                Path(os.path.join(rel_dir, "r1.json")).write_text(
                    json.dumps({"source_cid": "paused-p", "spawned_cid": "leaf-4f", "created_at": NOW_BASE - 60.0}),
                    encoding="utf-8",
                )
                Path(os.path.join(bnd_dir, "arbitrary-name.json")).write_text(
                    json.dumps({"parent_cid": "done-p", "spawned_cid": "leaf-4f", "created_at": NOW_BASE - 10.0}),
                    encoding="utf-8",
                )
                idx = rcb.LineageIndex(anchor_root=anc, max_epoch=NOW_BASE + 300.0)
                edge = idx.parent_edge_for("leaf-4f")
                self.assertIsNotNone(edge)
                assert edge is not None
                self.assertEqual(edge.parent_cid, case["expect_parent"])
                self.assertEqual(edge.source, case["expect_source"])
            elif op == "epoch_reject":
                for val in case["values"]:
                    with self.subTest(val=val):
                        self.assertIsNone(rcb._validated_optional_epoch(val, max_epoch=NOW_BASE + 300.0))
            elif op == "duplicate_conv_future_epoch":
                convs = [
                    _mk_conv("dup-p", run_state="RUN_STATE_IDLE", update_ts=NOW_BASE - 60.0),
                    _mk_conv("dup-p", run_state="RUN_STATE_RUNNING", update_ts=NOW_BASE + 86400.0),
                ]
                idx = rcb.LineageIndex(conversations=convs, max_epoch=NOW_BASE + 300.0)
                self.assertEqual(idx.convs_by_id["dup-p"]["state"]["runState"], "RUN_STATE_IDLE")
            elif op == "filter_case_collision_override":
                a = _mk_item("Session-ABC", "PAUSED_INTERRUPTED", retry_depth=5, stalled_loop=True)
                b = _mk_item("session-abc", "PAUSED_INTERRUPTED", retry_depth=5, stalled_loop=True)
                allowed, skipped = rcb.filter_stalled_loops(
                    [a, b], max_retries=3, explicit_cid_mode=True, allow_stalled_loop=True
                )
                self.assertEqual(len(allowed), 0)
                self.assertEqual(len(skipped), 2)
            elif op == "filter_case_collision_no_drop":
                a = _mk_item("Case-A", "PAUSED_INTERRUPTED", retry_depth=0, stalled_loop=False)
                b = _mk_item("case-a", "PAUSED_INTERRUPTED", retry_depth=5, stalled_loop=True)
                allowed, skipped = rcb.filter_stalled_loops([a, b], max_retries=3)
                self.assertEqual([x.cid for x in allowed], ["Case-A"])
                self.assertEqual([x["cid"] for x in skipped], ["case-a"])
            elif op == "glob_bracket_anchor_root":
                bracket_anc = os.path.join(tmp, "anc[1]")
                rel_dir = os.path.join(bracket_anc, ".relays")
                os.makedirs(rel_dir, exist_ok=True)
                Path(os.path.join(rel_dir, "r1.json")).write_text(
                    json.dumps({"source_cid": "p-glob", "spawned_cid": "c-glob", "created_at": NOW_BASE - 60.0}),
                    encoding="utf-8",
                )
                idx = rcb.LineageIndex(anchor_root=bracket_anc, max_epoch=NOW_BASE + 300.0)
                edge = idx.parent_edge_for("c-glob")
                self.assertIsNotNone(edge)
                assert edge is not None
                self.assertEqual(edge.parent_cid, "p-glob")
            elif op == "validate_max_retries_reject_extra":
                for val in case["values"]:
                    check_val: Any = 10**5000 if val == "10**5000" else val
                    with self.assertRaises(rcb.InvalidMaxRetriesError, msg=f"should reject {val!r}"):
                        rcb.validate_max_retries(check_val)
            elif op == "normalize_argv_max_retries_dash_h":
                norm = rcb.normalize_max_retries_argv(["--max-retries", "-h"])
                self.assertEqual(norm, ["--max-retries=-h"])
            elif op == "lone_cr_jsonl_human_stop":
                cid = "cb-cr-01"
                log_dir = os.path.join(brain, cid, ".system_generated", "logs")
                os.makedirs(log_dir, exist_ok=True)
                tf = os.path.join(log_dir, "transcript.jsonl")
                seed = json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": DEFAULT_CONTINUE})
                human = json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "STOP NOW"})
                Path(tf).write_bytes((seed + "\r" + human + "\n").encode("utf-8"))
                edge = rcb.LineageEdge("p-cr", cid, "relay", NOW_BASE - 60.0, 3, relay={"automatic": True})
                self.assertTrue(rcb.has_new_user_explicit_message(brain, cid, incoming_edge=edge))
            elif op == "oscillation_trips_at_3":
                chain = [("g0", "PAUSED_UNSTARTED"), ("g1", "PAUSED_INTERRUPTED"), ("g2", "PAUSED_PENDING_RELAY"), ("g3", "PAUSED_UNSTARTED")]
                convs = [_mk_conv(cid, create_ts=NOW_BASE - 200 + i * 20) for i, (cid, _) in enumerate(chain)]
                rel_dir = os.path.join(anc, ".relays")
                os.makedirs(rel_dir, exist_ok=True)
                for i in range(3):
                    Path(os.path.join(rel_dir, f"r{i}.json")).write_text(
                        json.dumps({"source_cid": chain[i][0], "spawned_cid": chain[i + 1][0], "created_at": NOW_BASE - 190 + i * 20}),
                        encoding="utf-8",
                    )
                    _write_transcript(brain, chain[i][0], [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": DEFAULT_CONTINUE}])
                cat_map = dict(chain)
                idx = rcb.LineageIndex(conversations=convs, anchor_root=anc, max_epoch=NOW_BASE + 300.0)
                depth = rcb.compute_retry_depth(
                    "g3", "PAUSED_UNSTARTED", lineage_index=idx, brain_root=brain, anchor_store=rt.load_anchor_store(anc),
                    classify_fn=lambda conv, *a, **k: types.SimpleNamespace(category=cat_map.get(conv.get("id", "") if isinstance(conv, dict) else str(conv), "PAUSED_UNSTARTED")),
                )
                self.assertEqual(depth, 3)
            elif op == "healthy_done_chain_no_trip":
                convs = [_mk_conv(f"d{i}", create_ts=NOW_BASE - 300 + i * 20) for i in range(7)]
                rel_dir = os.path.join(anc, ".relays")
                os.makedirs(rel_dir, exist_ok=True)
                for i in range(6):
                    Path(os.path.join(rel_dir, f"r{i}.json")).write_text(
                        json.dumps({"source_cid": f"d{i}", "spawned_cid": f"d{i+1}", "created_at": NOW_BASE - 290 + i * 20}),
                        encoding="utf-8",
                    )
                idx = rcb.LineageIndex(conversations=convs, anchor_root=anc, max_epoch=NOW_BASE + 300.0)
                depth = rcb.compute_retry_depth(
                    "d6", "PAUSED_UNSTARTED", lineage_index=idx, brain_root=brain, anchor_store=rt.load_anchor_store(anc),
                    classify_fn=lambda *a, **k: ("DONE", "ok"),
                )
                self.assertEqual(depth, 0)
            else:
                self.fail(f"Unknown circuit_breaker op: {op}")

    def test_surface3_circuit_breaker_corpus(self) -> None:
        for case in _load_corpus("circuit_breaker"):
            with self.subTest(case=case["id"]):
                self._run_cb_case(case)

    def test_surface3_large_transcript_seam_and_symlink_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(brain, exist_ok=True)
            os.makedirs(anc, exist_ok=True)
            half = rcb.MAX_TRANSCRIPT_SCAN_BYTES // 2
            seed_line = (json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": DEFAULT_CONTINUE}) + "\n").encode("utf-8")
            human_line = (json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "HUMAN_STRADDLE_STOP"}) + "\n").encode("utf-8")
            # 使用稀疏空白填滿 8 MiB 前後，確保寫入時間 < 15 ms 且精確驗證中線 straddle 紀錄不遺失
            cid_straddle = "cb-straddle"
            log_dir = os.path.join(brain, cid_straddle, ".system_generated", "logs")
            os.makedirs(log_dir, exist_ok=True)
            tf = os.path.join(log_dir, "transcript.jsonl")
            with open(tf, "wb") as fh:
                fh.write(seed_line)
                pad_len = half - len(seed_line) - (len(human_line) // 2)
                fh.write(b" " * (pad_len - 1) + b"\n")
                fh.write(human_line)
                fh.truncate(rcb.MAX_TRANSCRIPT_SCAN_BYTES + 4096)
            edge = rcb.LineageEdge("p0", cid_straddle, "relay", NOW_BASE - 60.0, 3, relay={"automatic": True})
            self.assertTrue(rcb.has_new_user_explicit_message(brain, cid_straddle, incoming_edge=edge))

            # 完整真人訊息恰好位於 tail_offset（前一個位元組為 '\n'）也不得被跳過
            cid_exact = "cb-tail-exact"
            log_dir2 = os.path.join(brain, cid_exact, ".system_generated", "logs")
            os.makedirs(log_dir2, exist_ok=True)
            tf2 = os.path.join(log_dir2, "transcript.jsonl")
            tail_offset = half + 100
            with open(tf2, "wb") as fh:
                fh.write(seed_line)
                fh.seek(tail_offset - 1)
                fh.write(b"\n" + human_line)
                fh.truncate(rcb.MAX_TRANSCRIPT_SCAN_BYTES + 100)
            self.assertTrue(rcb.has_new_user_explicit_message(brain, cid_exact, incoming_edge=edge))

            # 祖先節點 transcript.jsonl 被換成 symlink 時必須 fail-closed（不得靜默歸零）
            chain = ["s0", "s1", "s2", "s3"]
            convs = [_mk_conv(c, create_ts=NOW_BASE - 200 + i * 20) for i, c in enumerate(chain)]
            rel_dir = os.path.join(anc, ".relays")
            os.makedirs(rel_dir, exist_ok=True)
            for i in range(3):
                Path(os.path.join(rel_dir, f"rs{i}.json")).write_text(
                    json.dumps({"source_cid": chain[i], "spawned_cid": chain[i + 1], "created_at": NOW_BASE - 190 + i * 20}),
                    encoding="utf-8",
                )
            for c in ("s0", "s1"):
                _write_transcript(brain, c, [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": DEFAULT_CONTINUE}])
            s2_log = os.path.join(brain, "s2", ".system_generated", "logs")
            os.makedirs(s2_log, exist_ok=True)
            outside = os.path.join(tmp, "outside.jsonl")
            Path(outside).write_text(json.dumps({"type": "PLANNER_RESPONSE", "status": "DONE"}) + "\n", encoding="utf-8")
            os.symlink(outside, os.path.join(s2_log, "transcript.jsonl"))
            idx = rcb.LineageIndex(conversations=convs, anchor_root=anc, max_epoch=NOW_BASE + 300.0)
            depth = rcb.compute_retry_depth(
                "s3", "PAUSED_UNSTARTED", lineage_index=idx, brain_root=brain, anchor_store=rt.load_anchor_store(anc),
                classify_fn=lambda *a, **k: types.SimpleNamespace(category="PAUSED_UNSTARTED"),
            )
            self.assertGreaterEqual(depth, 3)

    def _run_dl_case(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "cfg")
            anc = os.path.join(tmp, "anc")
            for d in (brain, cfg, anc):
                os.makedirs(d, exist_ok=True)

            if op == "tree_self_loop":
                convs = [_mk_conv("self-a", tags=["resumed-from:self-a"])]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(res["stats"]["lineage_trees"], 0)
                self.assertEqual(res["stats"]["standalone_sessions"], 1)
            elif op == "tree_2cycle":
                convs = [
                    _mk_conv("c2-a", tags=["resumed-from:c2-b"]),
                    _mk_conv("c2-b", tags=["resumed-from:c2-a"]),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                joined = "\n".join(res["trees"][0]["rendered_lines"])
                self.assertIn("CYCLE_BACK_EDGE", joined)
                self.assertTrue(all(n["retention_code"] == "SINK_CYCLE_PROTECTED" for n in res["trees"][0]["nodes"]))
            elif op == "tree_3cycle":
                convs = [
                    _mk_conv("c3-a", tags=["resumed-from:c3-c"]),
                    _mk_conv("c3-b", tags=["resumed-from:c3-a"]),
                    _mk_conv("c3-c", tags=["resumed-from:c3-b"]),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(res["trees"][0]["node_count"], 3)
                self.assertIn("CYCLE_BACK_EDGE", "\n".join(res["trees"][0]["rendered_lines"]))
            elif op == "tree_cross_layer_cycle":
                rel_dir = os.path.join(anc, ".relays")
                os.makedirs(rel_dir, exist_ok=True)
                Path(os.path.join(rel_dir, "r1.json")).write_text(
                    json.dumps({"source_cid": "cyc-a", "spawned_cid": "cyc-b", "created_at": NOW_BASE - 100.0}),
                    encoding="utf-8",
                )
                convs = [_mk_conv("cyc-a", tags=["resumed-from:cyc-b"]), _mk_conv("cyc-b")]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertIn("CYCLE_BACK_EDGE", "\n".join(res["trees"][0]["rendered_lines"]))
                self.assertTrue(all(n["retention_code"] == "SINK_CYCLE_PROTECTED" for n in res["trees"][0]["nodes"]))
            elif op == "tree_cycle_prefers_exit":
                convs = [
                    _mk_conv("cx-a", tags=["resumed-from:cx-b"], create_ts=NOW_BASE - 540, update_ts=NOW_BASE - 540),
                    _mk_conv("cx-b", tags=["resumed-from:cx-a"], create_ts=NOW_BASE - 480, update_ts=NOW_BASE - 480),
                    _mk_conv("cx-c", tags=["resumed-from:cx-b"], create_ts=NOW_BASE - 1140, update_ts=NOW_BASE - 1140),
                ]
                exp = rx.explain_session("cx-b", conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(exp["supersession"]["superseded_by"], "cx-c")
            elif op == "tree_diamond_dag":
                convs = [
                    _mk_conv("d-root", create_ts=NOW_BASE - 300),
                    _mk_conv("d-left", tags=["resumed-from:d-root"], create_ts=NOW_BASE - 240),
                    _mk_conv("d-right", tags=["resumed-from:d-root"], create_ts=NOW_BASE - 180),
                    _mk_conv("d-merge", tags=["resumed-from:d-left", "resumed-from:d-right"], create_ts=NOW_BASE - 120),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertIn("SHARED_DAG_NODE", "\n".join(res["trees"][0]["rendered_lines"]))
            elif op == "tree_4tier_orphan_chain":
                ops_dir = os.path.join(anc, ".operations")
                os.makedirs(ops_dir, exist_ok=True)
                Path(os.path.join(ops_dir, "op1.json")).write_text(
                    json.dumps({"operation_id": "op1", "source_cid": "m-op", "phase": "dispatching", "created_at": NOW_BASE - 60}),
                    encoding="utf-8",
                )
                convs = [
                    _mk_conv("m-arch", archived=True, tags=["resumed-from:m-unlisted"]),
                    _mk_conv("m-op", tags=["resumed-from:m-arch"]),
                    _mk_conv("m-leaf", tags=["resumed-from:m-op"]),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                by_id = {n["cid"]: n for n in res["trees"][0]["nodes"]}
                self.assertEqual(by_id["m-unlisted"]["effective_status"], "ARCHIVED_OR_UNLISTED")
                self.assertEqual(by_id["m-arch"]["effective_status"], "ARCHIVED")
                self.assertEqual(by_id["m-op"]["effective_status"], "SUPERSEDED")
                self.assertEqual(by_id["m-leaf"]["effective_status"], "PAUSED_UNSTARTED")
            elif op == "subagent_no_supersede_parent":
                convs = [
                    _mk_conv("parent-sub", create_ts=NOW_BASE - 200),
                    _mk_conv("sub-child", parent_conversation_id="parent-sub", tags=["resumed-from:parent-sub", "lineage:Lsub"], create_ts=NOW_BASE - 100),
                ]
                sup = rp.find_superseded_conversations(conversations=convs, brain_root=brain, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(sup, [])
                items, _ = rp.audit_sessions(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual([it.cid for it in items], ["parent-sub"])
            elif op == "subagent_no_tip_leak":
                convs = [
                    _mk_conv("par-l", tags=["lineage:Lsub"], create_ts=NOW_BASE - 200),
                    _mk_conv("sub-l", parent_conversation_id="par-l", tags=["lineage:Lsub"], create_ts=NOW_BASE - 150),
                    _mk_conv("sib-l", tags=["lineage:Lsub"], create_ts=NOW_BASE - 100),
                ]
                exp = rx.explain_session("sub-l", conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(exp["supersession"].get("lineage_tip_cid", ""), "")
            elif op == "invalid_cid_not_superseded":
                convs = [
                    _mk_conv("../evil-dir"),
                    _mk_conv("child-ok", tags=["resumed-from:../evil-dir"]),
                    _mk_conv(12345),
                    _mk_conv("child-int", tags=["resumed-from:12345"]),
                ]
                sup = rp.find_superseded_conversations(conversations=convs, brain_root=brain, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(sup, [])
            elif op == "dup_cid_order_invariant":
                old_dup = _mk_conv("dup-0001", title="OldIdle", create_ts=NOW_BASE - 200, update_ts=NOW_BASE - 180)
                new_dup = _mk_conv("dup-0001", title="NewResumed", tags=["resumed-from:parent-1"], create_ts=NOW_BASE - 120, update_ts=NOW_BASE - 90)
                parent = _mk_conv("parent-1", create_ts=NOW_BASE - 250, update_ts=NOW_BASE - 220)
                r1 = rx.build_lineage_tree(conversations=[parent, old_dup, new_dup], brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                r2 = rx.build_lineage_tree(conversations=[new_dup, old_dup, parent], brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(r1["stats"]["lineage_trees"], 1)
                self.assertEqual(r1["stats"]["lineage_trees"], r2["stats"]["lineage_trees"])
                items1, stats1 = rp.audit_sessions(conversations=[parent, old_dup, new_dup], brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(stats1["listed"], 2)
                self.assertEqual(len([it for it in items1 if it.cid == "dup-0001"]), 1)
            elif op == "dup_cid_running_wins":
                idle_d = _mk_conv("dupr-001", run_state="RUN_STATE_IDLE", update_ts=NOW_BASE - 100)
                run_d = _mk_conv("dupr-001", run_state="RUN_STATE_RUNNING", update_ts=NOW_BASE - 50)
                items, _ = rp.audit_sessions(conversations=[run_d, idle_d], brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(len(items), 1)
                self.assertEqual(items[0].category, "RUNNING")
            elif op == "lineage_id_97_distinct":
                prefix = "L" * 96
                convs = [
                    _mk_conv("la-1", tags=[f"lineage:{prefix}1"]),
                    _mk_conv("lb-1", tags=[f"lineage:{prefix}2"]),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(res["stats"]["lineage_trees"], 0)
            elif op == "lineage_id_tab_vs_space":
                convs = [
                    _mk_conv("ws-1", tags=["lineage:team\talpha"]),
                    _mk_conv("ws-2", tags=["lineage:team alpha"]),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(res["stats"]["lineage_trees"], 0)
            elif op == "case_exact_explain":
                convs = [_mk_conv("AbC-11111111"), _mk_conv("abc-11111111")]
                exp = rx.explain_session("AbC-11111111", conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(exp["cid"], "AbC-11111111")
            elif op == "case_exact_select_targets":
                a = _mk_item("AbC-11111111")
                b = _mk_item("abc-11111111")
                selected = rp.select_targets([a, b], ["AbC-11111111"], include_waiting=False)
                self.assertEqual([it.cid for it in selected], ["AbC-11111111"])
            elif op == "lineage_tiebreak_update_time":
                convs = [
                    _mk_conv("lt-a", tags=["lineage:Ltb"], create_ts=NOW_BASE - 600, update_ts=NOW_BASE - 500),
                    _mk_conv("lt-b", tags=["lineage:Ltb"], create_ts=NOW_BASE - 600, update_ts=NOW_BASE - 300),
                    _mk_conv("lt-c", tags=["lineage:Ltb"], create_ts=NOW_BASE - 600, update_ts=NOW_BASE - 400),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(res["trees"][0]["root_cids"], ["lt-a"])
            elif op == "reactivation_detail_precision":
                # 讓父對話最後真人輸入落在 effective_supersession_epoch + 10.001s，驗證明細不會向下取整誤寫為 '+10s'
                convs = [
                    _mk_conv("par-dt", create_ts=NOW_BASE - 200, update_ts=NOW_BASE - 100),
                    _mk_conv("chi-dt", tags=["resumed-from:par-dt"], create_ts=NOW_BASE - 150, update_ts=NOW_BASE - 150),
                ]
                _write_transcript(
                    brain, "par-dt",
                    [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "check", "timestamp": _iso(NOW_BASE - 150 + 10.001)}],
                )
                ts_exact = rp.TranscriptSummary(last_user_epoch=NOW_BASE - 150.0 + 10.001, exists=True)
                orig_inspect = rx._safe_inspect_transcript
                try:
                    rx._safe_inspect_transcript = lambda rp_mod, b, c: ts_exact if c == "par-dt" else orig_inspect(rp_mod, b, c)
                    exp = rx.explain_session("par-dt", conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                finally:
                    rx._safe_inspect_transcript = orig_inspect
                self.assertEqual(exp["supersession"]["retention_code"], "REACTIVATED_BY_USER")
                self.assertNotIn("+10s after", exp["supersession"]["retention_detail"])
            elif op == "tip_zero_no_bogus_delta":
                convs = [
                    _mk_conv("nots-1", tags=["lineage:Lnots"]),
                    _mk_conv("nots-2", tags=["lineage:Lnots"]),
                ]
                convs[0]["metadata"]["createTime"] = ""
                convs[0]["state"]["updateTime"] = ""
                convs[1]["metadata"]["createTime"] = ""
                convs[1]["state"]["updateTime"] = ""
                ts_50 = rp.TranscriptSummary(last_user_epoch=50.0, exists=True)
                orig_inspect = rx._safe_inspect_transcript
                try:
                    rx._safe_inspect_transcript = lambda rp_mod, b, c: ts_50 if c == "nots-1" else orig_inspect(rp_mod, b, c)
                    exp = rx.explain_session("nots-1", conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                finally:
                    rx._safe_inspect_transcript = orig_inspect
                self.assertNotIn("+50s after effective supersession", exp["supersession"]["retention_detail"])
            elif op == "sanitize_secret":
                out = rx.sanitize_diagnostic_text(case["raw"], 240)
                for bad in case["forbid"]:
                    self.assertNotIn(bad, out)
            elif op == "sanitize_tail_straddle":
                huge = "A" * 132000 + "password=" + ("S3CR3T" * 25000)
                out = rx.sanitize_diagnostic_text(huge, 180, from_tail=True)
                self.assertNotIn("S3CR3T", out)
            elif op == "markdown_injection_retention_detail":
                convs = [
                    _mk_conv("md-p", run_state="RUN_STATE_RUNNING", tags=["lineage:x] [click](https://evil.invalid) **[FAKE:OK"]),
                    _mk_conv("md-c", tags=["lineage:x] [click](https://evil.invalid) **[FAKE:OK"]),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                joined = "\n".join(res["trees"][0]["rendered_lines"])
                self.assertNotIn("[click](https://evil.invalid)", joined)
                self.assertNotIn("**[FAKE:OK", joined)
            elif op == "tree_acyclic_chain":
                convs = [
                    _mk_conv("g-1", create_ts=NOW_BASE - 300),
                    _mk_conv("g-2", tags=["resumed-from:g-1"], create_ts=NOW_BASE - 200),
                    _mk_conv("g-3", tags=["resumed-from:g-2"], create_ts=NOW_BASE - 100),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertNotIn("CYCLE_BACK_EDGE", "\n".join(res["trees"][0]["rendered_lines"]))
                self.assertEqual(res["trees"][0]["max_depth"], 3)
            elif op == "lineage_shared_short":
                convs = [
                    _mk_conv("sh-1", tags=["lineage:Lshort"], create_ts=NOW_BASE - 200),
                    _mk_conv("sh-2", tags=["lineage:Lshort"], create_ts=NOW_BASE - 100),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(res["stats"]["lineage_trees"], 1)
                self.assertEqual(res["stats"]["lineage_nodes"], 2)
            elif op == "exact_cid_prefix_sibling":
                convs = [_mk_conv("abc-1"), _mk_conv("abc-12")]
                exp = rx.explain_session("abc-1", conversations=convs, brain_root=brain, config_root=cfg, anchor_root=anc, now_epoch=NOW_BASE)
                self.assertEqual(exp["cid"], "abc-1")
            elif op == "sanitize_benign_prose":
                out = rx.sanitize_diagnostic_text("token=sk-ant-12345678901234567890 hello world \u202e\u2066\x9b31m\ud800")
                self.assertIn("hello world", out)
                self.assertNotIn("sk-ant-12345678901234567890", out)
                self.assertNotIn("\u202e", out)
                self.assertNotIn("\x9b", out)
            else:
                self.fail(f"Unknown dag_lineage op: {op}")

    def test_surface4_dag_lineage_corpus(self) -> None:
        for case in _load_corpus("dag_lineage"):
            with self.subTest(case=case["id"]):
                self._run_dl_case(case)

    def test_surface4_symlink_anchor_root_and_section5_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_anc = os.path.join(tmp, "real_anc")
            os.makedirs(os.path.join(real_anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(real_anc, ".bindings"), exist_ok=True)
            Path(os.path.join(real_anc, ".bindings", "b1.json")).write_text(
                json.dumps({"operation_id": "op1", "parent_cid": "p-sym", "spawned_cid": "c-sym", "created_at": NOW_BASE - 60}),
                encoding="utf-8",
            )
            sym_anc = os.path.join(tmp, "sym_anc")
            os.symlink(real_anc, sym_anc)
            # anchor_root 本身是 symlink 時，load_anchor_store 與 _safe_load_anchor_store 必須一致 fail-closed
            self.assertFalse(rt.load_anchor_store(sym_anc).available)
            self.assertFalse(rx._safe_load_anchor_store(sym_anc, rp).available)

            # read_anchor_section5 不得跟隨 symlink 讀取外部檔案
            outside = os.path.join(tmp, "outside_note.md")
            Path(outside).write_text("## 5. Status\nowner approval required\n", encoding="utf-8")
            sym_note = os.path.join(real_anc, "snap.md")
            os.symlink(outside, sym_note)
            self.assertEqual(
                rt.read_anchor_section5({"snapshot_path": sym_note}),
                rt._ANCHOR_TRUNCATED_SENTINEL,
            )


if __name__ == "__main__":
    unittest.main()
