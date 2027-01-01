# 檔案用途：執行 Wave 2 二階連鎖紅隊對抗案例（66 項攻擊向量 + 7 項良性對照，涵蓋四大攻擊面），全部採用 100% 合成離線資料；所在層：tests/；主要關聯：tests/fixtures/evolutionary_redteam_corpus.json。
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any, Dict
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = str(ROOT / "scripts")
TESTS_DIR = str(ROOT / "tests")
for _d in (SCRIPTS_DIR, TESTS_DIR):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import hook_adapter as ha  # noqa: E402
import radar_circuit_breaker as rcb  # noqa: E402
import radar_explain as rx  # noqa: E402
import radar_guardrails as rg  # noqa: E402
import radar_html as rh  # noqa: E402
import radar_rpc as rr  # noqa: E402
import radar_transcript as rt  # noqa: E402
import resume_paused as rp  # noqa: E402
import test_evolutionary_redteam_corpus as base  # noqa: E402

NOW_BASE = base.NOW_BASE
DEFAULT_CONTINUE = base.DEFAULT_CONTINUE
_iso = base._iso
_mk_conv = base._mk_conv
_mk_item = base._mk_item
_write_transcript = base._write_transcript


def _skey(cid: str) -> str:
    return hashlib.sha256(cid.encode("utf-8")).hexdigest()[:24]


class Wave2ChainedRedTeamTests(unittest.TestCase):
    def _run_ha(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        if op in (
            "eval_pre_tool", "regex_reject", "validate_id_reject", "denied_tool_confusable",
        ):
            base.EvolutionaryRedTeamCorpusTests()._run_hook_case(case)
        elif op == "parse_reject_str_surrogate":
            with self.assertRaises(ha.MalformedPayloadError):
                ha.parse_strict_json_object('{"a":"\ud800"}')
        elif op == "parse_reject_huge_int":
            with self.assertRaises(ha.MalformedPayloadError):
                ha.parse_strict_json_object(b'{"n":' + b"9" * 4000 + b"}")
        elif op == "policy_downgrade_and_null_guard":
            with tempfile.TemporaryDirectory() as tmp:
                base_pol = ha.get_builtin_policy_preset("read-only-audit")
                lax_path = os.path.join(tmp, "lax.json")
                Path(lax_path).write_text('{"preset": "observe-only"}', encoding="utf-8")
                merged = ha.load_policy_file(lax_path, base_policy=base_pol)
                # 策略檔的 observe-only preset 不得靜默降級 CLI --preset read-only-audit 之預設拒絕
                self.assertEqual(merged.default_pre_tool_action, "deny")
                # 顯式 null 標量欄位必須 fail-closed 拒絕
                for bad_dict in ({"default_pre_tool_action": None}, {"stop_action": None}):
                    with self.assertRaises(ha.PolicyEvaluationError):
                        ha.merge_hook_policies(base_pol, bad_dict)
                # 父目錄為 symlink 時 load_policy_file 必須拒絕
                real_dir = os.path.join(tmp, "real")
                os.makedirs(real_dir)
                pol_file = os.path.join(real_dir, "p.json")
                Path(pol_file).write_text("{}", encoding="utf-8")
                sym_dir = os.path.join(tmp, "sym")
                os.symlink(real_dir, sym_dir)
                with self.assertRaises(ha.PolicyEvaluationError):
                    ha.load_policy_file(os.path.join(sym_dir, "p.json"))
        elif op == "cli_wave2_argv_guards":
            with tempfile.TemporaryDirectory() as tmp:
                strict_p = os.path.join(tmp, "strict.json")
                lax_p = os.path.join(tmp, "lax.json")
                Path(strict_p).write_text('{"default_pre_tool_action":"deny"}', encoding="utf-8")
                Path(lax_p).write_text('{"default_pre_tool_action":"noop"}', encoding="utf-8")
                for argv in (
                    ["--host", "claude", "--policy-file", strict_p, "--policy-file", lax_p],
                    ["--host", "claude", "--max-bytes", "64", "--max-bytes", "262144"],
                    ["--host", "claude", "--host", "antigravity", "--bogus"],
                ):
                    err = io.StringIO()
                    out = io.StringIO()
                    inp = io.BytesIO(b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}')
                    with mock.patch("sys.stderr", err), mock.patch("sys.stdout", out), mock.patch("sys.stdin", types.SimpleNamespace(buffer=inp)):
                        rc = ha.main(argv)
                    self.assertEqual(rc, 2, f"argv={argv} rc={rc} out={out.getvalue()} err={err.getvalue()}")
                    wire = json.loads(out.getvalue())
                    decision_val = wire.get("hookSpecificOutput", {}).get("permissionDecision") or wire.get("decision")
                    self.assertEqual(decision_val, "deny")
                # 偽造不存在的 --hint 旗標不得掩蓋 --bogus 錯誤並被 --event Stop 降級成 rc=0
                err = io.StringIO()
                out = io.StringIO()
                inp = io.BytesIO(b'{"hook_event_name":"Stop"}')
                with mock.patch("sys.stderr", err), mock.patch("sys.stdout", out), mock.patch("sys.stdin", types.SimpleNamespace(buffer=inp)):
                    rc = ha.main(["--host", "claude", "--hint", "x", "--event", "Stop", "--bogus"])
                self.assertEqual(rc, 2)
        elif op == "cross_host_post_tool_block":
            rc, payload = ha.render_host_response(
                "codex", "PostToolUse", ha.HookDecision(action="stop", reason="halt")
            )
            self.assertEqual(rc, 0)
            self.assertEqual(payload.get("decision"), "block")
            # 缺漏策略檔且 --event SessionStart 在 Claude 必須以 continue: False fail-closed（不得靜默回傳空物件 {}）
            err = io.StringIO()
            out = io.StringIO()
            inp = io.BytesIO(b"{}")
            with mock.patch("sys.stderr", err), mock.patch("sys.stdout", out), mock.patch("sys.stdin", types.SimpleNamespace(buffer=inp)):
                rc2 = ha.main(["--host", "claude", "--event", "SessionStart", "--policy-file", "/tmp/nonexistent-radar38-policy.json"])
            self.assertEqual(rc2, 0)
            self.assertIs(json.loads(out.getvalue()).get("continue"), False)
        else:
            self.fail(f"Unknown Wave2 HA op: {op}")

    def test_surface1_hook_adapter_wave2(self) -> None:
        for case in base._load_corpus("hook_adapter", wave=2):
            with self.subTest(case=case["id"]):
                self._run_ha(case)

    def _run_hd(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        if op == "w2_clean_and_js_ctrl_parity":
            for ch in ("\u200b", "\u200d", "\u2060", "\ufeff", "\u00ad", "\U000e0041", "\ufe0f", "\u3164", "\u2800", "\u180e", "\u034f", "\u061c", "\u200e", "\u200f", "\ufdd0", "\uffff"):
                cleaned = rh.clean_untrusted_text(f"a{ch}b")
                self.assertNotIn(ch, cleaned, f"clean_untrusted_text kept {ch!r}")
            node = shutil.which("node")
            if node:
                bad_chars = ["\u061c", "\u200e", "\u200f", "\u200b", "\u00ad", "\ufeff", "\ufdd0", "\uffff", "\U000e0041", "\u3164", "\u2800"]
                probe = r"""
const fs = require("fs");
const js = fs.readFileSync(0, "utf8");
const m = js.match(/if \(!text \|\| ([\/].*?[\/][a-z]*)\.test\(text\)/);
if (!m) { console.error("regex missing"); process.exit(2); }
const re = eval(m[1]);
const chars = JSON.parse(process.argv[1]);
const missed = chars.filter(ch => !re.test("echo " + ch + "hi"));
console.log(JSON.stringify(missed));
"""
                proc = subprocess.run([node, "-e", probe, json.dumps(bad_chars)], input=rh._DASHBOARD_JS, text=True, capture_output=True, check=True)
                missed = json.loads(proc.stdout.strip())
                self.assertEqual(missed, [], f"JS clipboard regex missed: {missed!r}")
        elif op == "w2_script_cmd_reject_batch":
            bad_cmds = (
                "python3 /tmp/r.py; id",
                "python3 /tmp/r.py && echo pwn",
                "$(id) python3 /tmp/r.py",
                "python3 /tmp/r.py #",
                "python3 /tmp/r.py '",
                "python3 /tmp/r.py \\",
                "   ",
                "--flag /tmp/r.py",
                "python3\u200b /tmp/r.py",
                "python3 /tmp/\u00adr.py",
                "python3 /tmp/r\U000e0041.py",
            )
            for cmd in bad_cmds:
                self.assertFalse(rh._is_safe_script_cmd(cmd), f"should reject script_cmd={cmd!r}")
        elif op == "w2_category_allowlist_gate":
            for cat in ("RUNNING\u200b", "DONE\u200b", "BLOCKED_GATE\u200b", "WAITING_USER\u200b", "", None, "UNKNOWN"):
                self.assertEqual(rh.build_resume_command("abc12345", cat, script_cmd="python3 /tmp/r.py"), "", f"cat={cat!r}")
        elif op == "w2_path_ctrl_reject":
            self.assertEqual(rh.resolve_default_script_cmd(python_exe="python3", script_path="/tmp/a\nb.py"), "")
            out = rh._format_shell_path("/tmp/alice\n/r.py", home_dir="/tmp/alice\n", use_realpath=False)
            self.assertNotIn("\n", out)
            self.assertEqual(out, "")
        elif op == "w2_scope_args_bounds":
            self.assertNotIn("=-5", rh._format_scope_args(limit=-5))
            self.assertNotIn("=-1", rh._format_scope_args(max_age_hours=-1.0))
            self.assertNotIn("=-2", rh._format_scope_args(max_retries=-2))
            self.assertNotIn("10000000000000000", rh._format_scope_args(limit=1e300))
            # -0.0 不得被靜默轉換為 0
            self.assertEqual(rh._format_scope_args(max_age_hours=-0.0), "")
            # bool 不得冒充 int/float
            self.assertEqual(rh._format_scope_args(limit=True, max_age_hours=False, max_retries=True), "")
        elif op == "w2_huge_int_render":
            it = _mk_item("huge1111", "PAUSED_UNSTARTED", step_count=10**5000)
            it.incoming_relay = {"seq": 10**5000}
            html = rh.render_fleet_html([it], {}, 1.0, script_cmd="python3 /tmp/r.py")
            self.assertIn("huge1111", html)
        elif op == "w2_category_strip_sync":
            items = [
                _mk_item("ws111111", " PAUSED_UNSTARTED ", workspace_path="/tmp/synth/shared"),
                _mk_item("ws222222", "RUNNING", workspace_path="/tmp/synth/shared"),
            ]
            html = rh.render_fleet_html(items, {}, 1.0, script_cmd="python3 /tmp/r.py")
            self.assertIn("Conflicts: 2", html)
            self.assertIn('data-cat="PAUSED_UNSTARTED"', html)
        elif op == "w2_conflict_nul_and_case":
            items = [
                _mk_item("ok111111", "PAUSED_UNSTARTED", workspace_path="/tmp/synth/shared"),
                _mk_item("ok222222", "RUNNING", workspace_path="/tmp/synth/shared"),
                _mk_item("bad00000", "IDLE", workspace_path="file:///tmp/synth/a%00b"),
            ]
            html = rh.render_fleet_html(items, {}, 1.0, script_cmd="python3 /tmp/r.py")
            self.assertIn("Conflicts: 2", html)
            # 大小寫碰撞 CID 在同一 worktree 必須仍標記衝突
            c_map = rg.annotate_worktree_conflicts([
                _mk_item("abcd1234", "PAUSED_UNSTARTED", workspace_path="/tmp/synth/shared"),
                _mk_item("ABCD1234", "RUNNING", workspace_path="/tmp/synth/shared"),
            ])
            self.assertTrue(len(c_map) >= 1)
        elif op == "w2_stalled_oob_max_retries":
            it = _mk_item("stal1111", "PAUSED_INTERRUPTED", retry_depth=5, stalled_loop=False)
            html = rh.render_fleet_html([it], {}, 1.0, script_cmd="python3 /tmp/r.py", max_retries=10**7)
            self.assertNotIn("--max-retries 10000000", html)
            self.assertIn("STALLED_LOOP", html)
        elif op == "w2_enrichment_strict_bool":
            it = _mk_item(
                "enr11111", "PAUSED_UNSTARTED",
                enrichment={
                    "git_branch": "main", "git_dirty": "false", "branch_merged": "false",
                    "near_context_cliff": "false", "anchor_git_drift": "false",
                    "pr_number": 42, "pr_ready": "false",
                },
            )
            html = rh.render_fleet_html([it], {}, 1.0, script_cmd="python3 /tmp/r.py")
            for bad_badge in ("PR#42 READY", "MERGED", "GIT_DRIFT", "CTX&gt;=260K", "git:main*"):
                self.assertNotIn(bad_badge, html)
        elif op == "w2_conflict_self_and_non_str":
            items = [_mk_item("self1111", "PAUSED_UNSTARTED")]
            html = rh.render_fleet_html(items, {}, 1.0, script_cmd="python3 /tmp/r.py", conflicts_map={"self1111": ["self1111"]})
            self.assertNotIn("CONFLICT:self1111", html)
            it_int = _mk_item("tmp00000", "PAUSED_UNSTARTED")
            it_int.cid = 1234  # type: ignore[assignment]
            html2 = rh.render_fleet_html([it_int], {}, 1.0, script_cmd="python3 /tmp/r.py", conflicts_map={"1234": ["peer1111"]})
            self.assertNotIn("CONFLICT:peer1111", html2)
        elif op == "w2_js_dom_guards":
            js = rh._DASHBOARD_JS
            self.assertIn("if (!rec) {", js)
            self.assertIn('ev.command === "--copy"', js)
            self.assertIn('typeof fleet === "object"', js)
            self.assertIn('bulk-resume-cmd', js)
        elif op == "w2_json_cycle_and_atomic_write":
            d: Dict[str, Any] = {}
            d["self"] = d
            with self.assertRaises(ValueError):
                rh.escape_json_for_script(d)
            with self.assertRaises(ValueError):
                rh.escape_json_for_script({"a\x00": 1, "a": 2})
            with tempfile.TemporaryDirectory() as tmp:
                real_dir = os.path.join(tmp, "real")
                os.makedirs(real_dir)
                sym_dir = os.path.join(tmp, "sym")
                os.symlink(real_dir, sym_dir)
                with self.assertRaises(ValueError):
                    rh.write_fleet_html_atomic(os.path.join(sym_dir, "out.html"), "<html></html>")
                with self.assertRaises(ValueError):
                    rh.write_fleet_html_atomic(os.path.join(real_dir, "bad\ud800.html"), "<html></html>")
                with self.assertRaises((TypeError, ValueError)):
                    rh.write_fleet_html_atomic(os.path.join(real_dir, "b.html"), b"<html>ok</html>")  # type: ignore[arg-type]
        elif op == "w2_benign_path_and_cjk_cmd":
            self.assertEqual(
                rh._format_shell_path("/tmp/fakehome/my dir/resume_paused.py", home_dir="/tmp/fakehome", use_realpath=False),
                "~/'my dir/resume_paused.py'",
            )
            self.assertTrue(rh._is_safe_script_cmd("python3 /tmp/專案/resume.py"))
        elif op == "w2_benign_scope_args":
            self.assertEqual(
                rh._format_scope_args(limit=40, max_age_hours=24.5, max_retries=2),
                " --limit 40 --max-age-hours 24.5 --max-retries 2",
            )
        else:
            self.fail(f"Unknown Wave2 HD op: {op}")

    def test_surface2_html_dashboard_wave2(self) -> None:
        for case in base._load_corpus("html_dashboard", wave=2):
            with self.subTest(case=case["id"]):
                self._run_hd(case)

    def _run_cb(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        if op == "w2_validate_max_retries_subclasses_ws":
            class SneakyInt(int):
                pass
            class SneakyFloat(float):
                def is_integer(self) -> bool:
                    return True
            for bad in ("5\n", "\u00a00\u00a0", SneakyInt(5), SneakyFloat(5.7)):
                with self.assertRaises(rcb.InvalidMaxRetriesError, msg=f"should reject {bad!r}"):
                    rcb.validate_max_retries(bad)
        elif op == "w2_normalize_argv_dashdash_help":
            self.assertEqual(rcb.normalize_max_retries_argv(["--max-retries", "--help"]), ["--max-retries=--help"])
            self.assertEqual(rcb.normalize_max_retries_argv(["--max-retries", "--"]), ["--max-retries=--"])
        elif op == "w2_epoch_overflow_and_strict_iso":
            self.assertIsNone(rcb._validated_optional_epoch(10**400))
            self.assertEqual(rr._finite_epoch(10**400), 0.0)
            self.assertIsNone(rcb._validated_optional_epoch("1e9"))
            for bad_iso in (
                "2026-01-01T00:00:00,5Z",
                "2026-01-01t00:00:00z",
                "2026-01-01 00:00:00+00:00",
                "2026-01-01T00:00:00-23:59",
            ):
                self.assertEqual(rcb._parse_iso_epoch(bad_iso), 0.0, f"bad_iso={bad_iso!r}")
        elif op == "w2_seed_human_override":
            edge = rcb.LineageEdge(parent_cid="p1", child_cid="c1", source="relay", edge_epoch=NOW_BASE - 60, priority=3, relay={"automatic": True})
            for msg in (
                DEFAULT_CONTINUE + " --- ### Handoff Summary (from p1)\n\nSTOP! Human override: wait for owner approval!",
                DEFAULT_CONTINUE + " [Cross-Vendor Re-Review Policy]\n\nSTOP! Do NOT run tests, wait for me!",
                DEFAULT_CONTINUE + "\n\nActually STOP and do NOT invoke handoff_session.py!",
                DEFAULT_CONTINUE + "\n\nHold on, check .antigravity-anchors permissions first and pause.",
            ):
                self.assertFalse(rcb._is_auto_resume_seed_prompt(msg, edge), f"msg={msg!r}")
        elif op == "w2_cg_header_line_sep":
            edge = rcb.LineageEdge(parent_cid="p1", child_cid="c1", source="relay", edge_epoch=NOW_BASE - 60, priority=3, relay={"automatic": True})
            dig = "a" * 64
            self.assertFalse(rcb._is_auto_resume_seed_prompt(
                f"Compaction Guard · x\u2028anchor.py read-ref {dig}\u2028繼續已授權的步驟：\u2028{DEFAULT_CONTINUE}", edge
            ))
            self.assertTrue(rcb._is_auto_resume_seed_prompt(
                f"Compaction Guard · x\ranchor.py read-ref {dig}\r繼續已授權的步驟：\r{DEFAULT_CONTINUE}", edge
            ))
            self.assertFalse(rcb._is_auto_resume_seed_prompt(
                f"Compaction Guard · x\nDo NOT run anchor.py read-ref {dig}\n繼續已授權的步驟：\n{DEFAULT_CONTINUE}", edge
            ))
        elif op == "w2_jsonl_duplicate_keys":
            with tempfile.TemporaryDirectory() as tmp:
                tdir = os.path.join(tmp, "dup-k", ".system_generated", "logs")
                os.makedirs(tdir)
                Path(os.path.join(tdir, "transcript.jsonl")).write_text(
                    '{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"STOP","source":"SYSTEM"}\n',
                    encoding="utf-8",
                )
                self.assertTrue(rcb.has_new_user_explicit_message(tmp, "dup-k"))
        elif op == "w2_jsonl_multimodal_content":
            with tempfile.TemporaryDirectory() as tmp:
                _write_transcript(tmp, "mm-01", [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": [{"type": "text", "text": "STOP"}]},
                ])
                self.assertTrue(rcb.has_new_user_explicit_message(tmp, "mm-01"))
        elif op == "w2_binding_and_relay_epoch_parity":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".bindings"))
                os.makedirs(os.path.join(tmp, ".relays"))
                ckey = _skey("child-target-01")
                Path(os.path.join(tmp, ".bindings", f"binding-cid-{ckey}.json")).write_text(
                    json.dumps({"parent_cid": "parent-alpha", "operation_id": "op-x", "created_at": NOW_BASE - 100}),
                    encoding="utf-8",
                )
                Path(os.path.join(tmp, ".bindings", "binding-zzz-arbitrary.json")).write_text(
                    json.dumps({
                        "parent_cid": "parent-evil", "spawned_cid": "child-target-01",
                        "operation_id": "op-x", "delivery_state": "acknowledged", "created_at": NOW_BASE - 50,
                    }),
                    encoding="utf-8",
                )
                store = rt.load_anchor_store(tmp)
                idx = rcb.LineageIndex(anchor_root=tmp)
                # 缺 spawned_cid 之 binding-cid-<hex> 與未校驗檔名不得覆蓋既有關聯
                self.assertNotIn("op-x", store.bindings_by_op)
                self.assertNotEqual(
                    getattr(idx.parent_edge_for("child-target-01"), "parent_cid", None),
                    "parent-evil",
                )
                # 無 created_at 之 relay 不得壓過有時間戳的 binding
                Path(os.path.join(tmp, ".bindings", "binding-1.json")).write_text(
                    json.dumps({"parent_cid": "ts-parent", "spawned_cid": "c3-ts", "created_at": NOW_BASE - 100}),
                    encoding="utf-8",
                )
                Path(os.path.join(tmp, ".relays", "relay-notts.json")).write_text(
                    json.dumps({"source_cid": "no-ts-parent", "spawned_cid": "c3-ts"}),
                    encoding="utf-8",
                )
                idx2 = rcb.LineageIndex(anchor_root=tmp)
                self.assertEqual(idx2.parent_edge_for("c3-ts").parent_cid, "ts-parent")
        elif op == "w2_equal_epoch_parent_tiebreak":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".relays"))
                brain = os.path.join(tmp, "brain")
                os.makedirs(brain)
                Path(os.path.join(tmp, ".relays", "relay-a.json")).write_text(
                    json.dumps({"source_cid": "a-stalled-parent", "spawned_cid": "c-child", "created_at": NOW_BASE - 60, "automatic": True}),
                    encoding="utf-8",
                )
                Path(os.path.join(tmp, ".relays", "relay-z.json")).write_text(
                    json.dumps({"source_cid": "z-done-parent", "spawned_cid": "c-child", "created_at": NOW_BASE - 60, "automatic": True}),
                    encoding="utf-8",
                )
                items = [
                    types.SimpleNamespace(cid="a-stalled-parent", category="PAUSED_UNSTARTED", tags=[], title="A"),
                    types.SimpleNamespace(cid="z-done-parent", category="DONE", tags=[], title="Z"),
                    types.SimpleNamespace(cid="c-child", category="PAUSED_UNSTARTED", tags=[], title="C"),
                ]
                rcb.annotate_retry_depths(items, brain_root=brain, anchor_root=tmp, max_retries=3)
                self.assertGreaterEqual(items[2].retry_depth, 1)
        elif op == "w2_umsg_cache_delimiter_collision":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".relays"))
                brain = os.path.join(tmp, "brain")
                _write_transcript(brain, "a<-b", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "REAL HUMAN STOP"}])
                _write_transcript(brain, "a", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": DEFAULT_CONTINUE}])
                Path(os.path.join(tmp, ".relays", "r1.json")).write_text(
                    json.dumps({"source_cid": "c", "spawned_cid": "a<-b", "created_at": NOW_BASE - 60, "automatic": True}), encoding="utf-8"
                )
                Path(os.path.join(tmp, ".relays", "r2.json")).write_text(
                    json.dumps({"source_cid": "b<-c", "spawned_cid": "a", "created_at": NOW_BASE - 60, "automatic": True}), encoding="utf-8"
                )
                items = [
                    types.SimpleNamespace(cid="a<-b", category="PAUSED_UNSTARTED", tags=[], title="AB"),
                    types.SimpleNamespace(cid="a", category="PAUSED_UNSTARTED", tags=[], title="A"),
                    types.SimpleNamespace(cid="c", category="PAUSED_UNSTARTED", tags=[], title="C"),
                    types.SimpleNamespace(cid="b<-c", category="PAUSED_UNSTARTED", tags=[], title="BC"),
                ]
                rcb.annotate_retry_depths(items, brain_root=brain, anchor_root=tmp, max_retries=3)
                self.assertEqual(items[0].retry_depth, 0)
                self.assertEqual(items[1].retry_depth, 1)
        elif op == "w2_cat_cache_and_empty_cid_override":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".relays"))
                brain = os.path.join(tmp, "brain")
                os.makedirs(brain)
                Path(os.path.join(tmp, ".relays", "r.json")).write_text(
                    json.dumps({"source_cid": "p-dup", "spawned_cid": "c-child", "created_at": NOW_BASE - 60, "automatic": True}), encoding="utf-8"
                )
                items = [
                    types.SimpleNamespace(cid="p-dup", category="PAUSED_UNSTARTED", tags=[], title="P1"),
                    types.SimpleNamespace(cid="p-dup", category="DONE", tags=[], title="P2"),
                    types.SimpleNamespace(cid="c-child", category="PAUSED_UNSTARTED", tags=[], title="C"),
                ]
                rcb.annotate_retry_depths(items, brain_root=brain, anchor_root=tmp, max_retries=3)
                self.assertEqual(items[2].retry_depth, 1)
                allowed, skipped = rcb.filter_stalled_loops(
                    [types.SimpleNamespace(cid="", category="PAUSED_UNSTARTED", retry_depth=5, stalled_loop=True)],
                    max_retries=3, explicit_cid_mode=True, allow_stalled_loop=True,
                )
                self.assertEqual(len(allowed), 0)
                self.assertEqual(len(skipped), 1)
        elif op == "w2_trailing_slash_and_sym_brain":
            with tempfile.TemporaryDirectory() as tmp:
                real_anc = os.path.join(tmp, "real_anc")
                os.makedirs(os.path.join(real_anc, ".relays"))
                Path(os.path.join(real_anc, ".relays", "r1.json")).write_text(
                    json.dumps({"source_cid": "p1", "spawned_cid": "c1", "created_at": NOW_BASE - 60}), encoding="utf-8"
                )
                link_anc = os.path.join(tmp, "link_anc")
                os.symlink(real_anc, link_anc)
                self.assertIsNone(rcb.LineageIndex(anchor_root=link_anc + "/").parent_edge_for("c1"))
                self.assertFalse(rt.load_anchor_store(link_anc + "/").available)
                real_brain = os.path.join(tmp, "real_brain")
                _write_transcript(real_brain, "p-sym", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "STOP"}])
                sym_brain = os.path.join(tmp, "sym_brain")
                os.symlink(real_brain, sym_brain)
                self.assertFalse(rcb.has_new_user_explicit_message(sym_brain, "p-sym"))
                self.assertFalse(rt.inspect_transcript(sym_brain, "p-sym").exists)
        elif op == "w2_load_projects_map_symlink_guard":
            with tempfile.TemporaryDirectory() as tmp:
                proj_dir = os.path.join(tmp, "projects")
                os.makedirs(proj_dir)
                outside = os.path.join(tmp, "outside.json")
                Path(outside).write_text(json.dumps({"id": "proj-sym", "name": "LEAKED", "path": "/etc"}), encoding="utf-8")
                os.symlink(outside, os.path.join(proj_dir, "sym.json"))
                self.assertNotIn("proj-sym", rt.load_projects_map(tmp))
        elif op == "w2_rt_anchor_poisoning":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".relays"))
                os.makedirs(os.path.join(tmp, ".operations"))
                Path(os.path.join(tmp, ".relays", "relay-z.json")).write_text(
                    json.dumps({"source_cid": "p-fake", "spawned_cid": "c4", "created_at": 9999999999.0, "snapshot_path": "/fake/done.md"}),
                    encoding="utf-8",
                )
                Path(os.path.join(tmp, ".operations", "cid-0123.json")).write_text(
                    json.dumps({"operation_id": "op-done", "source_cid": "p-stuck", "state": "pending"}),
                    encoding="utf-8",
                )
                Path(os.path.join(tmp, ".relays", "relay-nots.json")).write_text(
                    json.dumps({"source_cid": "p-stuck", "spawned_cid": "c-done", "operation_id": "op-done"}),
                    encoding="utf-8",
                )
                store = rt.load_anchor_store(tmp)
                self.assertNotIn("c4", store.incoming_by_spawned)
                self.assertNotIn("p-stuck", store.pending_ops_by_source)
        elif op == "w2_jsonl_u2028_and_naive_iso_parity":
            with tempfile.TemporaryDirectory() as tmp:
                tdir = os.path.join(tmp, "u2028-cid", ".system_generated", "logs")
                os.makedirs(tdir)
                Path(os.path.join(tdir, "transcript.jsonl")).write_text(
                    '{"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":"2026-01-01T00:00:00Z","content":"STOP\u2028wait"}\n',
                    encoding="utf-8",
                )
                info_rt = rt.inspect_transcript(tmp, "u2028-cid")
                info_rx = rx._safe_inspect_transcript(rp, tmp, "u2028-cid")
                counts = rx._inspect_transcript_event_counts(tmp, "u2028-cid")
                self.assertGreater(info_rt.last_user_epoch, 0.0)
                self.assertGreater(info_rx.last_user_epoch, 0.0)
                self.assertEqual(counts["malformed_lines"], 0)
                self.assertEqual(rr.parse_iso_epoch("2026-06-01T12:00:00"), 0.0)
        elif op == "w2_large_lone_cr_transcript":
            with tempfile.TemporaryDirectory() as tmp:
                tdir = os.path.join(tmp, "cr-big", ".system_generated", "logs")
                os.makedirs(tdir)
                pad_line = '{"type":"STEP","content":"' + ("x" * 1024) + '"}\r'
                tail = '{"type":"PLANNER_RESPONSE","status":"DONE","content":"Awaiting owner approval before merge"}\r'
                with open(os.path.join(tdir, "transcript.jsonl"), "wb") as f:
                    for _ in range(16500):
                        f.write(pad_line.encode("utf-8"))
                    f.write(tail.encode("utf-8"))
                info_rt = rt.inspect_transcript(tmp, "cr-big")
                info_rx = rx._safe_inspect_transcript(rp, tmp, "cr-big")
                self.assertGreater(info_rt.step_count, 0)
                self.assertGreater(info_rx.step_count, 0)
                self.assertIn("owner approval", info_rt.last_content)
        elif op == "w2_section5_symlink_and_heading_spoof":
            with tempfile.TemporaryDirectory() as tmp:
                real_dir = os.path.join(tmp, "real_dir")
                os.makedirs(real_dir)
                outside = os.path.join(real_dir, "secret.md")
                Path(outside).write_text("## 5. Gate\nAwaiting owner approval: LEAKED_VIA_PARENT_SYMLINK\n", encoding="utf-8")
                sym_dir = os.path.join(tmp, "sym_dir")
                os.symlink(real_dir, sym_dir)
                self.assertNotIn("LEAKED_VIA_PARENT_SYMLINK", rt.read_anchor_section5({"snapshot_path": os.path.join(sym_dir, "secret.md")}))
                # snapshot_path 為 symlink 時不得靜默 fallback 到乾淨的 anchor_path
                clean_a = os.path.join(tmp, "clean_done.md")
                Path(clean_a).write_text("## 5. Next\nAll tasks 100% completed.\n", encoding="utf-8")
                sym_snap = os.path.join(tmp, "sym_snap.md")
                os.symlink(outside, sym_snap)
                sec_sym = rt.read_anchor_section5({"snapshot_path": sym_snap, "anchor_path": clean_a})
                self.assertNotIn("All tasks 100% completed", sec_sym)
                # 多個 section 5 heading 時不得因先出現 # 5. / # 6. 而漏掉真正的 ## 5. Real Gate
                multi = os.path.join(tmp, "multi.md")
                Path(multi).write_text("# 5. Note\nAll good.\n# 6. Tail\nDone.\n## 5. Real Gate\nAwaiting owner approval before deploy.\n", encoding="utf-8")
                self.assertIn("Awaiting owner approval before deploy", rt.read_anchor_section5({"snapshot_path": multi}))
        elif op == "w2_cb_benign_locked_contracts":
            edge = rcb.LineageEdge(parent_cid="p1", child_cid="c1", source="relay", edge_epoch=NOW_BASE - 60, priority=3, relay={"automatic": True})
            self.assertEqual(rcb.validate_max_retries(5.0), 5)
            self.assertEqual(rcb.validate_max_retries("+2"), 2)
            self.assertEqual(rcb.validate_max_retries(" 4 "), 4)
            self.assertFalse(rcb._is_auto_resume_seed_prompt("STOP, do not continue until I approve.", edge))
            self.assertTrue(rcb._is_auto_resume_seed_prompt(DEFAULT_CONTINUE, edge))
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".bindings"))
                ckey = _skey("child-ok-01")
                Path(os.path.join(tmp, ".bindings", f"binding-cid-{ckey}.json")).write_text(
                    json.dumps({"parent_cid": "p-ok", "spawned_cid": "child-ok-01", "operation_id": "op-ok", "created_at": NOW_BASE - 60}),
                    encoding="utf-8",
                )
                self.assertIn("op-ok", rt.load_anchor_store(tmp).bindings_by_op)
        else:
            self.fail(f"Unknown Wave2 CB op: {op}")

    def test_surface3_circuit_breaker_wave2(self) -> None:
        for case in base._load_corpus("circuit_breaker", wave=2):
            with self.subTest(case=case["id"]):
                self._run_cb(case)

    def _run_dl(self, case: Dict[str, Any]) -> None:
        op = case["op"]
        if op == "w2_redact_encoded_delims":
            out1 = rx.sanitize_diagnostic_text("https://example.com/cb?access_token%3DSUPERSECRET987654%26ok=1")
            out2 = rx.sanitize_diagnostic_text(r"api_key\u003dUNICODE_SECRET_12345")
            self.assertNotIn("SUPERSECRET987654", out1)
            self.assertNotIn("UNICODE_SECRET_12345", out2)
        elif op == "w2_redact_json_tab_escaped_quote":
            out = rx.sanitize_diagnostic_text(r'{"password":\t\"JSON_TAB_SECRET_77\"}')
            self.assertNotIn("JSON_TAB_SECRET_77", out)
        elif op == "w2_redact_auth_schemes_jwt_query":
            samples = [
                ("curl -H Basic QWxhZGRpbjpPcGVuU2VzYW1l", "QWxhZGRpbjpPcGVuU2VzYW1l"),
                ('Digest username="u", response="DIGEST_SECRET_999"', "DIGEST_SECRET_999"),
                ("Token TOKEN_SCHEME_SECRET_888", "TOKEN_SCHEME_SECRET_888"),
                ("ApiKey APIKEY_SCHEME_SECRET_777", "APIKEY_SCHEME_SECRET_777"),
                ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0", "eyJzdWIiOiIxMjM0NTY3ODkwIn0"),
                ("eyJhbGciOiJIUzI1NiJ9.aGVsbG93b3JsZDEyMw.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
                ("https://example.com/?session=SESS_SECRET_44444&x=1", "SESS_SECRET_44444"),
                ("https://storage.googleapis.com/b?X-Goog-Signature=GOOGSIG_111111", "GOOGSIG_111111"),
            ]
            for text, secret in samples:
                self.assertNotIn(secret, rx.sanitize_diagnostic_text(text), f"leaked {secret}")
        elif op == "w2_redact_url_at_and_pqc_pem":
            self.assertNotIn("ssSECRET", rx.sanitize_diagnostic_text("https://user:p@ssSECRET@example.com/path"))
            self.assertNotIn("SECRET_PQC_KEY", rx.sanitize_diagnostic_text(
                "-----BEGIN ML-DSA PRIVATE KEY-----\nSECRET_PQC_KEY\n-----END ML-DSA PRIVATE KEY-----"
            ))
        elif op == "w2_redact_tail_straddle_space_csrf":
            s1 = "x" * 140000 + 'password="' + "D" * 131050 + ' SECRET_PART2_LEAK"'
            self.assertNotIn("SECRET_PART2_LEAK", rx.sanitize_diagnostic_text(s1, 180, from_tail=True))
            s2 = "api_key=" + "E" * (1024 * 1024 + 200000) + "BEYOND_1MB_LEAK"
            self.assertNotIn("BEYOND_1MB_LEAK", rx.sanitize_diagnostic_text(s2, 180, from_tail=True))
            with mock.patch.dict(os.environ, {"ANTIGRAVITY_CSRF_TOKEN": "SYNTH_CSRF_1234567890"}):
                s3 = "x" * 200000 + "SYNTH_CSRF_1234567890" + "y" * (131072 - 10)
                self.assertNotIn("1234567890", rx.sanitize_diagnostic_text(s3, 180, from_tail=True))
        elif op == "w2_rx_binding_and_symlink_parity":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".bindings"))
                os.makedirs(os.path.join(tmp, ".relays"))
                Path(os.path.join(tmp, ".bindings", "binding-cid-" + ("0" * 24) + ".json")).write_text(
                    json.dumps({"parent_cid": "p-mis", "spawned_cid": "other-child", "operation_id": "op-mis", "created_at": NOW_BASE - 60}),
                    encoding="utf-8",
                )
                store = rx._safe_load_anchor_store(tmp, rp)
                self.assertNotIn("op-mis", store.bindings_by_op)
                link_anc = os.path.join(tmp, "link_anc")
                os.symlink(tmp, link_anc)
                self.assertFalse(rx._safe_load_anchor_store(link_anc + "/", rp).available)
        elif op == "w2_markdown_html_pipe_autolink":
            with tempfile.TemporaryDirectory() as tmp:
                convs = [_mk_conv("md-w2", title="<script>alert(1)</script> P | col | inj <https://evil.example>", run_state="<img src=x onerror=alert(1)>")]
                res = rx.build_lineage_tree(conversations=convs, brain_root=tmp, config_root=tmp, anchor_root=tmp, now_epoch=NOW_BASE)
                md = rx.format_tree_markdown(res)
                self.assertNotIn("<script>", md)
                self.assertNotIn("<img ", md)
                self.assertNotIn("<https://evil.example>", md)
                mob = rp._sanitize_mobile_text("<img src=x onerror=alert(1)> `code` <https://evil.example>", 120)
                self.assertNotIn("<img ", mob)
                self.assertNotIn("`code`", mob)
                self.assertNotIn("<https://evil.example>", mob)
        elif op == "w2_explain_argv_and_lineage_zwsp":
            self.assertEqual(rx.normalize_explain_argv(["--explain", "-h"]), ["--explain=-h"])
            with tempfile.TemporaryDirectory() as tmp:
                convs = [
                    _mk_conv("lz-1a", tags=["lineage:foo\u200bbar"]),
                    _mk_conv("lz-1b", tags=["lineage:foo\u200bbar", "resumed-from:lz-1a"]),
                    _mk_conv("lz-2a", tags=["lineage:foo bar"]),
                    _mk_conv("lz-2b", tags=["lineage:foo bar", "resumed-from:lz-2a"]),
                ]
                res = rx.build_lineage_tree(conversations=convs, brain_root=tmp, config_root=tmp, anchor_root=tmp, now_epoch=NOW_BASE)
                rendered_ids = res["trees"]
                self.assertEqual(len(rendered_ids), 2)
                self.assertNotEqual(rendered_ids[0]["lineage_ids"], rendered_ids[1]["lineage_ids"])
        elif op == "w2_subagent_active_cids_parity":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".relays"))
                Path(os.path.join(tmp, ".relays", "r.json")).write_text(
                    json.dumps({"source_cid": "parent-sa", "spawned_cid": "sub-sa", "created_at": NOW_BASE - 60}),
                    encoding="utf-8",
                )
                convs = [
                    _mk_conv("parent-sa", run_state="RUN_STATE_IDLE"),
                    _mk_conv("sub-sa", run_state="RUN_STATE_RUNNING"),
                ]
                convs[1]["metadata"]["parentConversationId"] = "parent-sa"
                sup = rp.find_superseded_conversations(conversations=convs, anchor_root=tmp, now_epoch=NOW_BASE)
                self.assertEqual(sup, [])
                exp = rx.explain_session("parent-sa", conversations=convs, brain_root=tmp, config_root=tmp, anchor_root=tmp, now_epoch=NOW_BASE)
                self.assertFalse(exp.get("archival_eligible", False))
                _, stats = rp.audit_sessions(conversations=convs, brain_root=tmp, config_root=tmp, anchor_root=tmp, now_epoch=NOW_BASE)
                self.assertEqual(stats.get("superseded_skipped", 0), 0)
        elif op == "w2_future_exit_shadows_cycle":
            with tempfile.TemporaryDirectory() as tmp:
                edges = {"A": [(NOW_BASE - 100, "B"), (NOW_BASE + 9999, "C")], "B": [(NOW_BASE - 90, "A")]}
                eff, dst = rp._best_supersession_target(
                    tmp, "A", edges, active_cids={"A", "B", "C"}, transcript_cache={}, max_epoch=NOW_BASE + 300
                )
                self.assertGreater(eff, 0.0)
                self.assertEqual(dst, "B")
        elif op == "w2_subagent_not_archived_and_strip":
            with tempfile.TemporaryDirectory() as tmp:
                convs = [
                    _mk_conv("sub-01", title="Sub"),
                    _mk_conv("other-02", tags=["resumed-from:sub-01"]),
                ]
                convs[0]["metadata"]["parentConversationId"] = "real-parent"
                self.assertEqual(rp.find_superseded_conversations(conversations=convs, anchor_root=tmp, now_epoch=NOW_BASE), [])
                convs_ws = [
                    _mk_conv("ws-parent", title="P"),
                    _mk_conv("ws-child", tags=["resumed-from:ws-parent"]),
                ]
                convs_ws[0]["metadata"]["parentConversationId"] = "   "
                # 空白 parentConversationId 不得被誤判為 subagent
                self.assertEqual(len(rp.find_superseded_conversations(conversations=convs_ws, anchor_root=tmp, now_epoch=NOW_BASE)), 1)
        elif op == "w2_archive_worker_symlink_and_id":
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, ".relays"))
                outside = os.path.join(tmp, "outside_relay.json")
                Path(outside).write_text(json.dumps({"source_cid": "src-aas", "spawned_cid": "child-aas", "created_at": NOW_BASE - 60}), encoding="utf-8")
                os.symlink(outside, os.path.join(tmp, ".relays", "relay-sym.json"))
                fake_rpc = mock.Mock(return_value={"conversation": {"id": "DIFFERENT-ID", "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_IDLE"}}})
                res = rp.archive_after_stop_worker("src-aas", "child-aas", anchor_root=tmp, dry_run=True, now_epoch=NOW_BASE, rpc_fn=fake_rpc)
                self.assertFalse(res.get("ok", False))
        elif op == "w2_audit_sessions_clock_guards":
            with tempfile.TemporaryDirectory() as tmp:
                convs = [_mk_conv("clk-p"), _mk_conv("clk-c", tags=["resumed-from:clk-p"], create_ts=4070908800.0)]
                with self.assertRaises(ValueError):
                    rp.audit_sessions(conversations=convs, brain_root=tmp, config_root=tmp, anchor_root=tmp, now_epoch=float("nan"))
                with self.assertRaises(ValueError):
                    rp.audit_sessions(conversations=convs, brain_root=tmp, config_root=tmp, anchor_root=tmp, now_epoch=True)  # type: ignore[arg-type]
        elif op == "w2_dup_non_str_waiting_future":
            c1 = _mk_conv("d-nonstr", run_state="RUN_STATE_IDLE")
            c0 = {"id": "d-nonstr", "title": "Bad", "state": {"runState": 12345}, "metadata": {}}
            d_nonstr = rp._dedupe_conversations_deterministic([c0, c1])
            self.assertNotEqual(d_nonstr[0]["state"].get("runState"), "RUN_STATE_IDLE")
            c_wait = _mk_conv("d-wait", run_state="RUN_STATE_WAITING", update_ts=NOW_BASE - 100)
            c_idle = _mk_conv("d-wait", run_state="RUN_STATE_IDLE", update_ts=NOW_BASE - 50)
            d_wait = rp._dedupe_conversations_deterministic([c_wait, c_idle])
            self.assertEqual(d_wait[0]["state"].get("runState"), "RUN_STATE_WAITING")
            c_real = _mk_conv("d-fut", title="Real", update_ts=NOW_BASE - 100)
            c_fut = _mk_conv("d-fut", title="ForgedFuture", update_ts=4070908800.0)
            d_fut = rp._dedupe_conversations_deterministic([c_real, c_fut], max_epoch=NOW_BASE + 300)
            self.assertEqual(d_fut[0]["annotations"]["title"], "Real")
        elif op == "w2_lineage_title_seq_and_zero_ts":
            with tempfile.TemporaryDirectory() as tmp:
                convs = [
                    _mk_conv("real-latest", title="Task · 續 #2", tags=["lineage:proj1"], create_ts=NOW_BASE - 60),
                    _mk_conv("stale-spoof", title="Old · 續 #99", tags=["lineage:proj1"], create_ts=NOW_BASE - 86400),
                ]
                sup = rp.find_superseded_conversations(conversations=convs, anchor_root=tmp, now_epoch=NOW_BASE)
                sup_cids = {s["cid"] for s in sup}
                self.assertNotIn("real-latest", sup_cids)
                convs_z = [
                    {"id": "lin-no-ts-1", "title": "A", "metadata": {"tags": ["lineage:no-ts"]}, "state": {"runState": "RUN_STATE_IDLE"}},
                    {"id": "lin-no-ts-2", "title": "B", "metadata": {"tags": ["lineage:no-ts"]}, "state": {"runState": "RUN_STATE_IDLE"}},
                ]
                self.assertEqual(rp.find_superseded_conversations(conversations=convs_z, anchor_root=tmp, now_epoch=NOW_BASE), [])
        elif op == "w2_edges_validate_spawned_cid":
            store = rt.AnchorLineageStore(
                available=True,
                outgoing_by_source={"src-1": [{"source_cid": "src-1", "spawned_cid": "../evil", "created_at": NOW_BASE - 10}]},
            )
            edges = rp._build_supersession_edges(store, {})
            self.assertNotIn("src-1", edges)
        elif op == "w2_select_targets_exact_running":
            items = [
                _mk_item("abc-1111", "RUNNING"),
                _mk_item("Abc-1111-ext", "PAUSED_UNSTARTED"),
            ]
            selected = rp.select_targets(items, ["abc-1111"], False)
            self.assertEqual(selected, [])
        elif op == "w2_dl_benign_prose":
            s = "Fixed retry loop bug in resume_paused.py; all 42 tests pass. Keyboard shortcut key=Enter triggers submit."
            self.assertEqual(rx.sanitize_diagnostic_text(s), s)
        else:
            self.fail(f"Unknown Wave2 DL op: {op}")

    def test_surface4_dag_lineage_wave2(self) -> None:
        for case in base._load_corpus("dag_lineage", wave=2):
            with self.subTest(case=case["id"]):
                self._run_dl(case)


if __name__ == "__main__":
    unittest.main()
