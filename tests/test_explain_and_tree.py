#!/usr/bin/env python3
"""
檔案用途：驗證 radar_explain.py 與 resume_paused.py (--explain / --tree) 的六態規則追蹤、撞碼 fail-closed、憑證脫敏與多代交棒家譜 DAG 視覺化。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import radar_explain as rx  # noqa: E402
import resume_paused as rp  # noqa: E402


def _write_transcript(brain_root: str, cid: str, lines: list) -> None:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    tf = os.path.join(log_dir, "transcript.jsonl")
    with open(tf, "w", encoding="utf-8") as f:
        for item in lines:
            if isinstance(item, str):
                f.write(item + "\n")
            else:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")


class ExplainAndLineageTreeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1798280000.0
        self.iso_old = "2026-12-26T07:00:00Z"
        self.iso_recent = "2026-12-26T10:00:00Z"

    def _init_roots(self, tmp: str) -> tuple[str, str, str, str]:
        brain = os.path.join(tmp, "brain")
        cfg = os.path.join(tmp, "config")
        anc = os.path.join(tmp, "anchors")
        ws = os.path.join(tmp, "workspaces", "example-service")
        os.makedirs(os.path.join(cfg, "projects"), exist_ok=True)
        os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
        os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)
        os.makedirs(os.path.join(anc, ".operations"), exist_ok=True)
        os.makedirs(ws, exist_ok=True)
        with open(os.path.join(cfg, "projects", "p1.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "id": "proj-example",
                    "name": "example-service",
                    "projectResources": {"resources": [{"folderUri": f"file://{ws}"}]},
                },
                f,
            )
        return brain, cfg, anc, ws

    def test_explain_all_six_states_and_section5_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain, cfg, anc, ws = self._init_roots(tmp)

            # 1. RUNNING：第 1 步即短路命中，後續步驟皆為 SKIP
            _write_transcript(
                brain,
                "c1-running-0001",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": self.iso_recent, "content": "Run suite"}],
            )

            # 2. PAUSED_PENDING_RELAY：.operations 未完成交易命中第 2 步
            with open(os.path.join(anc, ".operations", "cid-pending.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "c2-pending-op-0002",
                        "operation_id": "op-half",
                        "phase": "dispatching",
                        "updated_at": self.now - 30,
                    },
                    f,
                )

            # 3a. PAUSED_UNSTARTED（純空白新對話）
            # 3b. Idle handoff Section-5 覆寫為 BLOCKED_GATE（驗證優先讀不可變 snapshot_path 而非遭竄改的 anchor_path）
            snap_gate = os.path.join(tmp, "snap-gate.md")
            mut_anchor = os.path.join(tmp, "mutable-anchor.md")
            with open(snap_gate, "w", encoding="utf-8") as f:
                f.write("## 1. Goal\nShip.\n## 5. Next steps\nUpon owner approval, deploy release.\n")
            with open(mut_anchor, "w", encoding="utf-8") as f:
                f.write("## 5. Next steps\nContinue coding immediately.\n")
            with open(os.path.join(anc, ".relays", "r-sec5-gate.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "parent-retired-0000",
                        "spawned_cid": "c3b-sec5-gate-0003",
                        "operation_id": "op-sec5-gate",
                        "created_at": self.now - 120,
                        "snapshot_path": snap_gate,
                        "anchor_path": mut_anchor,
                        "workspace_path": ws,
                    },
                    f,
                )
            with open(os.path.join(anc, ".bindings", "b-sec5-gate.json"), "w", encoding="utf-8") as f:
                json.dump({"operation_id": "op-sec5-gate", "delivery_state": "pending", "consumed_at": 0}, f)

            # 3c. Idle handoff Section-5 覆寫為 DONE（100% 完成）
            snap_done = os.path.join(tmp, "snap-done.md")
            with open(snap_done, "w", encoding="utf-8") as f:
                f.write("## 5. Next steps\nAll authorized steps are complete. 100% complete.\n")
            with open(os.path.join(anc, ".relays", "r-sec5-done.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "parent-retired-0099",
                        "spawned_cid": "c3c-sec5-done-0003",
                        "operation_id": "op-sec5-done",
                        "created_at": self.now - 100,
                        "snapshot_path": snap_done,
                    },
                    f,
                )

            # 4. PAUSED_INTERRUPTED（含 1 行損毀 JSON 驗證 malformed_lines 統計）
            _write_transcript(
                brain,
                "c4-interrupted-0004",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": self.iso_recent, "content": "<USER_REQUEST>Fix parser</USER_REQUEST>"},
                    "{corrupt-json-line",
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "Checking..."},
                    {"type": "GENERIC", "status": "DONE", "content": "tool exit 1"},
                ],
            )

            # 5. BLOCKED_GATE（命中 codex-review/current）
            _write_transcript(
                brain,
                "c5-blocked-gate-0005",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": self.iso_recent, "content": "Check PR"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "CI green; awaiting codex-review/current before merge."},
                ],
            )

            # 6. WAITING_USER（Option A / Option B）
            _write_transcript(
                brain,
                "c6-waiting-opt-0006",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": self.iso_recent, "content": "Design cache"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "- Option A: LRU\n- Option B: LFU\nWhich option should I implement?"},
                ],
            )

            # 7. DONE（含 ### Done 節內文件說明行內反引號 `codex-review/current` 豁免驗證）
            _write_transcript(
                brain,
                "c7-done-exempt-0007",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": self.iso_recent, "content": "Document regex"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "model": "example-model-v1",
                        "content": "### Done\n- Updated docs explaining `codex-review/current` regex pattern.\n\n### Git\n- Pull Request URL: https://example.com/org/repo/pull/10",
                    },
                ],
            )

            convs = [
                {
                    "id": "c1-running-0001",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Running Task"},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": self.iso_recent},
                },
                {
                    "id": "c2-pending-op-0002",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Pending Relay Task"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
                {
                    "id": "c3a-unstarted-0003",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Fresh Unstarted Task"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
                {
                    "id": "c3b-sec5-gate-0003",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Idle Handoff Gate"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
                {
                    "id": "c3c-sec5-done-0003",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Idle Handoff Completed"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
                {
                    "id": "c4-interrupted-0004",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Interrupted Task"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
                {
                    "id": "c5-blocked-gate-0005",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Blocked Gate Task"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
                {
                    "id": "c6-waiting-opt-0006",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Waiting User Task"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
                {
                    "id": "c7-done-exempt-0007",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": "Done Task"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                },
            ]

            def _explain(prefix: str) -> dict:
                return rx.explain_session(
                    prefix,
                    caller_cid="caller-self",
                    brain_root=brain,
                    config_root=cfg,
                    anchor_root=anc,
                    conversations=convs,
                    now_epoch=self.now,
                )

            r1 = _explain("c1-run")
            self.assertEqual(r1["effective_status"], "RUNNING")
            self.assertEqual(r1["rule_trace"][1]["verdict"], "MATCH")
            self.assertEqual(r1["rule_trace"][2]["verdict"], "SKIP")

            r2 = _explain("c2-pend")
            self.assertEqual(r2["effective_status"], "PAUSED_PENDING_RELAY")
            self.assertTrue(r2["pending_relay_check"]["has_pending_op"])
            self.assertEqual(r2["pending_relay_check"]["phase"], "dispatching")
            self.assertEqual(r2["rule_trace"][2]["verdict"], "MATCH")

            r3a = _explain("c3a-unst")
            self.assertEqual(r3a["effective_status"], "PAUSED_UNSTARTED")
            self.assertEqual(r3a["matched_rule"]["rule_id"], "unstarted_no_planner_steps")

            r3b = _explain("c3b-sec5")
            self.assertEqual(r3b["effective_status"], "BLOCKED_GATE")
            self.assertEqual(r3b["anchor_section5"]["source_key"], "snapshot_path")
            self.assertEqual(r3b["matched_rule"]["rule_id"], "section5_owner_approval_gate")

            r3c = _explain("c3c-sec5")
            self.assertEqual(r3c["effective_status"], "DONE")
            self.assertEqual(r3c["matched_rule"]["rule_id"], "section5_idle_completed_100pct")

            r4 = _explain("c4-inter")
            self.assertEqual(r4["effective_status"], "PAUSED_INTERRUPTED")
            self.assertEqual(r4["transcript"]["event_counts"]["malformed_lines"], 1)
            self.assertEqual(r4["transcript"]["event_counts"]["user_explicit_count"], 1)
            self.assertEqual(r4["transcript"]["event_counts"]["planner_response_count"], 1)
            self.assertEqual(r4["transcript"]["event_counts"]["other_event_count"], 1)

            r5 = _explain("c5-block")
            self.assertEqual(r5["effective_status"], "BLOCKED_GATE")
            self.assertEqual(r5["matched_rule"]["rule_id"], "codex_review_gate")
            md5 = rx.format_explain_markdown(r5)
            self.assertIn("codex_review_gate", md5)
            self.assertIn("#### 3. Deterministic Precedence Trace", md5)

            r6 = _explain("c6-wait")
            self.assertEqual(r6["effective_status"], "WAITING_USER")
            self.assertEqual(r6["matched_rule"]["rule_id"], "option_a_b_choice")

            r7 = _explain("c7-done")
            self.assertEqual(r7["effective_status"], "DONE")
            self.assertIn("doc_note_inline_exempted=True", r7["rule_trace"][5]["detail"])

    def test_explain_supersession_and_reactivation_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain, cfg, anc, ws = self._init_roots(tmp)
            # sup-parent 已交棒給 sup-child，無後續使用者輸入 -> SUPERSEDED
            _write_transcript(
                brain,
                "sup-parent-1111",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T08:00:00Z", "content": "init"}],
            )
            _write_transcript(
                brain,
                "sup-child-2222",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T09:00:00Z", "content": "continue"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "Done."},
                ],
            )
            # react-parent 交棒給 react-child 後 +45 秒使用者又回到父視窗發言 -> REACTIVATED_BY_USER
            child_user_iso = "2026-12-26T09:10:00Z"
            parent_return_iso = "2026-12-26T09:10:45Z"
            _write_transcript(
                brain,
                "react-parent-3333",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": parent_return_iso, "content": "Wait, fix one more thing here"}],
            )
            _write_transcript(
                brain,
                "react-child-4444",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": child_user_iso, "content": "child turn"}],
            )
            relay_ts = rp.parse_iso_epoch("2026-12-26T09:05:00Z")
            for idx, (src, dst) in enumerate(
                [("sup-parent-1111", "sup-child-2222"), ("react-parent-3333", "react-child-4444")],
                1,
            ):
                with open(os.path.join(anc, ".relays", f"r{idx}.json"), "w", encoding="utf-8") as f:
                    json.dump({"source_cid": src, "spawned_cid": dst, "operation_id": f"op-{idx}", "created_at": relay_ts, "workspace_path": ws}, f)

            convs = [
                {"id": "sup-parent-1111", "metadata": {"projectId": "proj-example", "createTime": self.iso_old}, "annotations": {"title": "Superseded Parent"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                {"id": "sup-child-2222", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Active Child"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "react-parent-3333", "metadata": {"projectId": "proj-example", "createTime": self.iso_old}, "annotations": {"title": "Reactivated Parent"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "react-child-4444", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Child 2"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
            ]

            rep_sup = rx.explain_session(
                "sup-parent",
                caller_cid="caller-self",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=self.now,
            )
            self.assertEqual(rep_sup["effective_status"], "SUPERSEDED")
            self.assertTrue(rep_sup["supersession"]["is_superseded"])
            self.assertTrue(rep_sup["supersession"]["archival_eligible"])
            self.assertEqual(rep_sup["supersession"]["superseded_by"], "sup-child-2222")
            self.assertEqual(rep_sup["supersession"]["retention_code"], "SUPERSEDED_PENDING_ARCHIVE")

            rep_react = rx.explain_session(
                "react-parent",
                caller_cid="caller-self",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=self.now,
            )
            self.assertEqual(rep_react["effective_status"], "PAUSED_UNSTARTED")
            self.assertFalse(rep_react["supersession"]["is_superseded"])
            self.assertTrue(rep_react["supersession"]["reactivated_by_user"])
            self.assertEqual(rep_react["supersession"]["retention_code"], "REACTIVATED_BY_USER")
            self.assertAlmostEqual(rep_react["supersession"]["delta_after_supersession_sec"], 45.0, places=1)
            md_react = rx.format_explain_markdown(rep_react)
            self.assertIn("REACTIVATED_BY_USER", md_react)
            self.assertIn("+45.0s", md_react)

    def test_explain_ambiguous_cid_fail_closed_missing_and_flag_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain, cfg, anc, _ = self._init_roots(tmp)
            convs = [
                {"id": "ambig001-alpha", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Alpha"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "ambig001-beta", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Beta"}, "state": {"runState": "RUN_STATE_RUNNING", "updateTime": self.iso_recent}},
                {"id": "exact", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Short Exact"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "exact-longer", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Longer Prefix Peer"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
            ]

            # 即使其中一筆為 RUNNING，--explain 前綴撞碼仍必須拋出 rp.AmbiguousCidError
            with self.assertRaises(rp.AmbiguousCidError) as ctx_err:
                rx.explain_session(
                    "ambig001",
                    brain_root=brain,
                    config_root=cfg,
                    anchor_root=anc,
                    conversations=convs,
                    now_epoch=self.now,
                )
            self.assertEqual([m.cid for m in ctx_err.exception.matches], ["ambig001-alpha", "ambig001-beta"])

            # 完整 CID 精確命中應優先於前綴，不誤判為撞碼
            rep_exact = rx.explain_session(
                "exact",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=self.now,
            )
            self.assertEqual(rep_exact["cid"], "exact")

            # CLI 層驗證：AMBIGUOUS_CID (exit 2)、CID_NOT_FOUND (exit 1)、空白與混用寫入旗標 (exit 2)
            env_roots = {
                "AGY_SESSION_RADAR_BRAIN_ROOT": brain,
                "AGY_SESSION_RADAR_CONFIG_ROOT": cfg,
                "AGY_SESSION_RADAR_ANCHOR_ROOT": anc,
                "ANTIGRAVITY_CONVERSATION_ID": "caller-cli",
            }
            with (
                mock.patch.dict(os.environ, env_roots, clear=False),
                mock.patch.object(rp, "list_recent_conversations", return_value=convs),
            ):
                buf_amb = io.StringIO()
                with contextlib.redirect_stdout(buf_amb):
                    rc_amb = rp.main(["--explain", "ambig001", "--json"])
                self.assertEqual(rc_amb, 2)
                p_amb = json.loads(buf_amb.getvalue())
                self.assertFalse(p_amb["ok"])
                self.assertEqual(p_amb["error_code"], "AMBIGUOUS_CID")
                self.assertEqual(p_amb["matches"], ["ambig001-alpha", "ambig001-beta"])

                err_amb_txt = io.StringIO()
                with contextlib.redirect_stderr(err_amb_txt):
                    rc_amb_txt = rp.main(["--explain", "ambig001"])
                self.assertEqual(rc_amb_txt, 2)
                self.assertIn("ERROR [AMBIGUOUS_CID]:", err_amb_txt.getvalue())

                buf_miss = io.StringIO()
                with contextlib.redirect_stdout(buf_miss):
                    rc_miss = rp.main(["--explain", "missing-9999", "--json"])
                self.assertEqual(rc_miss, 1)
                p_miss = json.loads(buf_miss.getvalue())
                self.assertFalse(p_miss["ok"])
                self.assertEqual(p_miss["error_code"], "CID_NOT_FOUND")
                self.assertEqual(p_miss["query"], "missing-9999")

                for bad_argv in (
                    ["--explain", "   ", "--json"],
                    ["--explain", "exact", "--tree", "--json"],
                    ["--explain", "exact", "--resume", "--json"],
                    ["--tree", "--archive-superseded", "--json"],
                ):
                    buf_bad = io.StringIO()
                    with contextlib.redirect_stdout(buf_bad):
                        rc_bad = rp.main(bad_argv)
                    self.assertEqual(rc_bad, 2, msg=f"expected exit 2 for {bad_argv}")
                    self.assertEqual(json.loads(buf_bad.getvalue())["error_code"], "INVALID_ARGS")

    def test_credential_redaction_and_bounded_output_against_huge_transcript(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain, cfg, anc, _ = self._init_roots(tmp)
            live_csrf = "csrf-live-secret-value-887766"
            secrets = [
                live_csrf,
                "header-csrf-token-554433",
                "sk-live-abcdefghijklmnopqrstuv1234",
                "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
                "sk-ant-api03-secretvalue1234567890",
                "hunter2password",
                "super_secret_api_key_9999",
                "json_csrf_secret_7788",
                "my secret phrase with spaces",
                "MIIBOgIBAAJBALfakePrivateKeyBody",
            ]
            huge_filler = "padding-log-entry " * 6000  # >100 KB 原始長文
            tail_with_secrets = (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                f"{huge_filler}\n"
                "MIIBOgIBAAJBALfakePrivateKeyBody\n-----END RSA PRIVATE KEY-----\n"
                f"csrf={live_csrf} x-antigravity-csrf-token: header-csrf-token-554433\n"
                '{"ANTIGRAVITY_CSRF_TOKEN": "json_csrf_secret_7788", "password": "my secret phrase with spaces"}\n'
                "Authorization: Bearer sk-live-abcdefghijklmnopqrstuv1234\n"
                "token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 anthropic=sk-ant-api03-secretvalue1234567890\n"
                "url=https://deploy:hunter2password@example.com/hook api_key='super_secret_api_key_9999'\n"
                "Upon owner approval, deploy."
            )
            _write_transcript(
                brain,
                "sec-audit-0001",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": self.iso_recent, "content": f"Use password=hunter2password and {live_csrf}"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": tail_with_secrets},
                ],
            )
            convs = [
                {
                    "id": "sec-audit-0001",
                    "metadata": {"projectId": "proj-example", "createTime": self.iso_recent},
                    "annotations": {"title": f"Deploy api_key=super_secret_api_key_9999 {live_csrf}"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent},
                }
            ]
            with mock.patch.dict(os.environ, {"ANTIGRAVITY_CSRF_TOKEN": live_csrf}, clear=False):
                rep = rx.explain_session(
                    "sec-audit-0001",
                    brain_root=brain,
                    config_root=cfg,
                    anchor_root=anc,
                    conversations=convs,
                    now_epoch=self.now,
                )
                raw_json = json.dumps(rep, ensure_ascii=False)
                raw_md = rx.format_explain_markdown(rep)

            for secret in secrets:
                self.assertNotIn(secret, raw_json)
                self.assertNotIn(secret, raw_md)
            self.assertLessEqual(len(rep["transcript"]["sanitized_tail_snippet"]), rx.MAX_TAIL_SNIPPET_CHARS)
            self.assertLessEqual(len(rep["transcript"]["sanitized_last_user_snippet"]), rx.MAX_USER_SNIPPET_CHARS)
            self.assertLess(len(raw_json), 6000)
            self.assertLess(len(raw_md), 6000)

    def test_tree_six_generation_dag_and_all_parent_retention_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain, cfg, anc, ws = self._init_roots(tmp)

            # 建立 6 代混合交棒鏈：
            # gen1 (ARCHIVED) --relay--> gen2 (IDLE 未封存 -> SUPERSEDED_PENDING_ARCHIVE)
            #   --binding--> gen3 (使用者重啟 -> RETAINED:REACTIVATED_BY_USER, fork:2)
            #     ├── gen4a (RUNNING, lineage:lin-six -> RETAINED:ACTIVE_FORK_PROTECTION)
            #     └── gen4b (ARCHIVED, resumed-from:gen3) --relay--> gen5 (RPC 未列出歷史節點) --relay--> gen6 (BLOCKED_GATE, lineage:lin-six, seq=6)
            t_base = self.now - 7200
            with open(os.path.join(anc, ".relays", "r-g1-g2.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "gen1-arch-0001", "spawned_cid": "gen2-pend-0002", "operation_id": "op-g1", "created_at": t_base + 100, "lineage_id": "lin-six", "seq": 2, "workspace_path": ws}, f)
            # gen2 -> gen3 同时寫入 relay 與 binding；gen3 在子對話之後 +90s 有新 USER_EXPLICIT 發言
            with open(os.path.join(anc, ".relays", "r-g2-g3.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "gen2-pend-0002", "spawned_cid": "gen3-react-0003", "operation_id": "op-g2", "created_at": t_base + 200, "lineage_id": "lin-six", "seq": 3, "workspace_path": ws}, f)
            with open(os.path.join(anc, ".bindings", "b-g2-g3.json"), "w", encoding="utf-8") as f:
                json.dump({"parent_cid": "gen2-pend-0002", "spawned_cid": "gen3-react-0003", "operation_id": "op-g2", "delivery_state": "acknowledged", "created_at": t_base + 200}, f)
            with open(os.path.join(anc, ".relays", "r-g3-g4a.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "gen3-react-0003", "spawned_cid": "gen4a-fork-0004", "operation_id": "op-g4a", "created_at": t_base + 300, "lineage_id": "lin-six", "seq": 4}, f)
            with open(os.path.join(anc, ".relays", "r-g4b-g5.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "gen4b-arch-0004", "spawned_cid": "gen5-unlisted-0005", "operation_id": "op-g5", "created_at": t_base + 500, "lineage_id": "lin-six", "seq": 5}, f)
            with open(os.path.join(anc, ".relays", "r-g5-g6.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "gen5-unlisted-0005", "spawned_cid": "gen6-tip-0006", "operation_id": "op-g6", "created_at": t_base + 600, "lineage_id": "lin-six", "seq": 6}, f)

            # gen3 在所有後續子世代與 lineage tip (10:00:00Z) 之後的 10:05:00Z 又有新 USER_EXPLICIT 發言 -> 真正觸發 REACTIVATED_BY_USER
            gen3_return_iso = "2026-12-26T10:05:00Z"
            _write_transcript(
                brain,
                "gen3-react-0003",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": gen3_return_iso, "content": "Back to gen3"},
                    {"type": "GENERIC", "status": "DONE", "content": "tool interrupted"},
                ],
            )
            _write_transcript(
                brain,
                "gen6-tip-0006",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": self.iso_old, "content": "Ship gen6"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "Upon owner approval, merge release."},
                ],
            )

            # 額外保護情境：
            # A) 所有子對話皆已封存 -> NO_ACTIVE_SUCCESSOR
            with open(os.path.join(anc, ".relays", "r-noact.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "ret-noact-parent", "spawned_cid": "ret-noact-archchild", "created_at": t_base + 100}, f)
            # B) 純封閉循環 cycle-1 <-> cycle-2 -> SINK_CYCLE_PROTECTED 且不無限遞迴
            with open(os.path.join(anc, ".relays", "r-cyc1.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "cycle-node-1111", "spawned_cid": "cycle-node-2222", "created_at": t_base + 100}, f)
            with open(os.path.join(anc, ".relays", "r-cyc2.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "cycle-node-2222", "spawned_cid": "cycle-node-1111", "created_at": t_base + 110}, f)
            # C) 鑽石匯流 DAG d-root -> (d-left, d-right) -> d-leaf -> SHARED_DAG_NODE O(V+E) 去重
            for idx_d, (ds, dd) in enumerate(
                [("diam-root", "diam-left"), ("diam-root", "diam-right"), ("diam-left", "diam-leaf"), ("diam-right", "diam-leaf")],
                1,
            ):
                with open(os.path.join(anc, ".relays", f"r-diam-{idx_d}.json"), "w", encoding="utf-8") as f:
                    json.dump({"source_cid": ds, "spawned_cid": dd, "created_at": t_base + 50 * idx_d}, f)
            # D) 未來時鐘偏差 (> now + 300s) -> FUTURE_TIMESTAMP_REJECTED
            with open(os.path.join(anc, ".relays", "r-fut.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "fut-parent-1111", "spawned_cid": "fut-child-2222", "created_at": self.now + 900}, f)
            # E) 畸形 RPC state/annotations -> MALFORMED_RPC_STATE fail-closed 保留
            with open(os.path.join(anc, ".relays", "r-mal.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "mal-parent-1111", "spawned_cid": "mal-child-2222", "created_at": t_base + 100}, f)

            convs = [
                {"id": "gen1-arch-0001", "metadata": {"projectId": "proj-example", "createTime": self.iso_old, "tags": ["lineage:lin-six"]}, "annotations": {"title": "Gen 1 Root", "archived": True}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                {"id": "gen2-pend-0002", "metadata": {"projectId": "proj-example", "createTime": self.iso_old, "tags": ["lineage:lin-six"]}, "annotations": {"title": "Gen 2 Pending Archive"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                {"id": "gen3-react-0003", "metadata": {"projectId": "proj-example", "createTime": self.iso_old}, "annotations": {"title": "Gen 3 Reactivated"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "gen4a-fork-0004", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent, "tags": ["lineage:lin-six"]}, "annotations": {"title": "Gen 4a Active Fork"}, "state": {"runState": "RUN_STATE_RUNNING", "updateTime": self.iso_recent}},
                {"id": "gen4b-arch-0004", "metadata": {"projectId": "proj-example", "createTime": self.iso_old, "tags": ["resumed-from:gen3-react-0003", "lineage:lin-six"]}, "annotations": {"title": "Gen 4b Archived", "archived": True}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                # gen5-unlisted-0005 故意不放入 convs，模擬已被擠出 RPC 清單的歷史世代，仍須由 .relays 串起 6 代鏈
                {"id": "gen6-tip-0006", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent, "tags": ["lineage:lin-six"]}, "annotations": {"title": "Gen 6 Tip"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "ret-noact-parent", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "No Active Child Parent"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "ret-noact-archchild", "metadata": {"projectId": "proj-example", "createTime": self.iso_old}, "annotations": {"title": "Archived Successor", "archived": True}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                {"id": "cycle-node-1111", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Cycle A"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "cycle-node-2222", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Cycle B"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "diam-root", "metadata": {"projectId": "proj-example", "createTime": self.iso_old}, "annotations": {"title": "Diamond Root", "archived": True}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                {"id": "diam-left", "metadata": {"projectId": "proj-example", "createTime": self.iso_old}, "annotations": {"title": "Diamond Left", "archived": True}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                {"id": "diam-right", "metadata": {"projectId": "proj-example", "createTime": self.iso_old}, "annotations": {"title": "Diamond Right", "archived": True}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_old}},
                {"id": "diam-leaf", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Diamond Leaf"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "fut-parent-1111", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Future Skew Parent"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "fut-child-2222", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Future Skew Child"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "mal-parent-1111", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": "corrupt-non-dict", "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "mal-child-2222", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent}, "annotations": {"title": "Valid Child"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "standalone-9999", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent, "tags": ["lineage:lone-lin"]}, "annotations": {"title": "Standalone Chat"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
                {"id": "subagent-lone-9999", "metadata": {"projectId": "proj-example", "createTime": self.iso_recent, "parentConversationId": "standalone-9999", "tags": ["lineage:lone-lin"]}, "annotations": {"title": "Subagent · 續 #9"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": self.iso_recent}},
            ]

            tree_rep = rx.build_lineage_tree(
                caller_cid="caller-self",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=self.now,
            )
            self.assertTrue(tree_rep["ok"])
            self.assertEqual(tree_rep["stats"]["standalone_sessions"], 1)
            self.assertEqual(tree_rep["stats"]["lineage_trees"], 6)

            nodes_by_cid = {
                n["cid"]: n
                for t in tree_rep["trees"]
                for n in t["nodes"]
            }
            six_gen_tree = next(t for t in tree_rep["trees"] if "gen1-arch-0001" in t["root_cids"])
            self.assertEqual(six_gen_tree["max_depth"], 6)
            self.assertEqual(six_gen_tree["node_count"], 7)

            self.assertEqual(nodes_by_cid["gen1-arch-0001"]["effective_status"], "ARCHIVED")
            self.assertEqual(nodes_by_cid["gen2-pend-0002"]["retention_code"], "SUPERSEDED_PENDING_ARCHIVE")
            self.assertEqual(nodes_by_cid["gen3-react-0003"]["retention_code"], "REACTIVATED_BY_USER")
            self.assertEqual(nodes_by_cid["gen4a-fork-0004"]["retention_code"], "ACTIVE_FORK_PROTECTION")
            self.assertEqual(nodes_by_cid["gen5-unlisted-0005"]["effective_status"], "ARCHIVED_OR_UNLISTED")
            self.assertEqual(nodes_by_cid["gen6-tip-0006"]["effective_status"], "BLOCKED_GATE")
            self.assertEqual(nodes_by_cid["ret-noact-parent"]["retention_code"], "NO_ACTIVE_SUCCESSOR")
            self.assertEqual(nodes_by_cid["cycle-node-1111"]["retention_code"], "SINK_CYCLE_PROTECTED")
            self.assertEqual(nodes_by_cid["fut-parent-1111"]["retention_code"], "FUTURE_TIMESTAMP_REJECTED")
            self.assertEqual(nodes_by_cid["mal-parent-1111"]["retention_code"], "MALFORMED_RPC_STATE")

            md_tree = rx.format_tree_markdown(tree_rep)
            self.assertIn("(binding+relay)", md_tree)
            self.assertIn("(resumed-from)", md_tree)
            self.assertIn("RETAINED:REACTIVATED_BY_USER", md_tree)
            self.assertIn("RETAINED:ACTIVE_FORK_PROTECTION", md_tree)
            self.assertIn("RETAINED:NO_ACTIVE_SUCCESSOR", md_tree)
            self.assertIn("RETAINED:SINK_CYCLE_PROTECTED", md_tree)
            self.assertIn("RETAINED:FUTURE_TIMESTAMP_REJECTED", md_tree)
            self.assertIn("CYCLE_BACK_EDGE", md_tree)
            self.assertIn("SHARED_DAG_NODE", md_tree)

            # 驗證 CLI --tree --json 不夾帶內部渲染列且 JSON 結構完整
            env_roots = {
                "AGY_SESSION_RADAR_BRAIN_ROOT": brain,
                "AGY_SESSION_RADAR_CONFIG_ROOT": cfg,
                "AGY_SESSION_RADAR_ANCHOR_ROOT": anc,
            }
            with (
                mock.patch.dict(os.environ, env_roots, clear=False),
                mock.patch.object(rp, "list_recent_conversations", return_value=convs),
            ):
                buf_json = io.StringIO()
                with contextlib.redirect_stdout(buf_json):
                    rc_tree = rp.main(["--tree", "--json"])
                self.assertEqual(rc_tree, 0)
                parsed_tree = json.loads(buf_json.getvalue())
                self.assertTrue(parsed_tree["ok"])
                self.assertEqual(parsed_tree["mode"], "tree")
                self.assertTrue(all("rendered_lines" not in t for t in parsed_tree["trees"]))

            # --limit 0 不得發送額外 RPC
            with (
                mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_ANCHOR_ROOT": os.path.join(tmp, "empty-anc")}, clear=False),
                mock.patch.object(rp, "list_recent_conversations", side_effect=AssertionError("must not call RPC on limit<=0")),
                mock.patch.object(rp, "call_conversation_rpc", side_effect=AssertionError("must not call RPC on limit<=0")),
            ):
                buf_zero = io.StringIO()
                with contextlib.redirect_stdout(buf_zero):
                    rc_zero = rp.main(["--tree", "--limit", "0", "--json"])
                self.assertEqual(rc_zero, 0)
                self.assertEqual(json.loads(buf_zero.getvalue())["trees"], [])

    def test_standalone_install_copies_radar_explain_and_subprocess_cli_runs(self) -> None:
        with tempfile.TemporaryDirectory() as fake_home:
            install_sh = os.path.join(REPO_ROOT, "scripts", "install.sh")
            env = {**os.environ, "HOME": fake_home}
            proc = subprocess.run(
                ["/bin/sh", install_sh, "--standalone"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Installed standalone resume-paused skill", proc.stdout)
            installed_dir = os.path.join(fake_home, ".gemini", "config", "skills", "resume-paused", "scripts")
            installed_explain = os.path.join(installed_dir, "radar_explain.py")
            installed_main = os.path.join(installed_dir, "resume_paused.py")
            self.assertTrue(os.path.isfile(installed_explain))
            self.assertTrue(os.access(installed_explain, os.X_OK))

            # 以獨立子行程直接執行已安裝的 resume_paused.py，確認無 __main__ 模組分裂或漏複製檔案
            bad_flag_proc = subprocess.run(
                [sys.executable, installed_main, "--explain", "abc", "--resume", "--json"],
                env={**env, "ANTIGRAVITY_CSRF_TOKEN": ""},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_flag_proc.returncode, 2)
            self.assertEqual(json.loads(bad_flag_proc.stdout)["error_code"], "INVALID_ARGS")


if __name__ == "__main__":
    unittest.main()
