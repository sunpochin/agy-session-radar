#!/usr/bin/env python3
"""
檔案用途：驗證 resume_paused.py 的交棒鏈去重、六態確定性分類、安全閘門保護與無 Compaction Guard 降級能力。
"""

from datetime import datetime, timezone
import json
import os
import sys
import tempfile
import unittest

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
sys.path.insert(0, SCRIPT_DIR)

import resume_paused as rp  # noqa: E402


def _write_transcript(brain_root: str, cid: str, events: list) -> None:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    tf = os.path.join(log_dir, "transcript.jsonl")
    with open(tf, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")


class ResumePausedTests(unittest.TestCase):
    def test_loopback_validation_rejects_external_hosts(self) -> None:
        self.assertEqual(rp.validate_loopback_url("localhost:5387"), "http://127.0.0.1:5387")
        self.assertEqual(rp.validate_loopback_url("127.0.0.1:9000"), "http://127.0.0.1:9000")
        with self.assertRaises(rp.LoopbackRpcError):
            rp.validate_loopback_url("https://evil.example.com:5387")

    def test_lineage_dedup_and_six_state_classification(self) -> None:
        now = 1798280000.0
        iso_recent = "2026-12-26T10:00:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            cfg = os.path.join(tmp, "config")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(cfg, "projects"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)

            with open(os.path.join(cfg, "projects", "p1.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "id": "proj-1",
                        "name": "demo-app",
                        "projectResources": {"resources": [{"folderUri": f"file://{tmp}"}]},
                    },
                    f,
                )

            # old-parent 已交棒給 idle-child，且後續無新使用者輸入 -> 應被淘汰
            _write_transcript(
                brain,
                "old-parent",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T08:00:00Z", "content": "hi"}],
            )
            with open(os.path.join(anc, ".relays", "r1.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "old-parent",
                        "spawned_cid": "idle-child",
                        "operation_id": "op-1",
                        "created_at": 1798275000,
                        "workspace_path": tmp,
                    },
                    f,
                )
            with open(os.path.join(anc, ".bindings", "b1.json"), "w", encoding="utf-8") as f:
                json.dump({"operation_id": "op-1", "delivery_state": "pending", "consumed_at": 0}, f)

            # interrupted-mid：最後一步停在 GENERIC 工具輸出，無結尾 PLANNER_RESPONSE
            _write_transcript(
                brain,
                "interrupted-mid",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "<USER_REQUEST>Fix bug</USER_REQUEST>"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": ""},
                    {"type": "GENERIC", "status": "DONE", "content": "tool output"},
                ],
            )

            # blocked-gate：命中 codex-review/current 閘門
            _write_transcript(
                brain,
                "blocked-gate",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "merge"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "PR OPEN，待擁有者處理 codex-review/current 後即可合併。"},
                ],
            )

            # waiting-user：結尾為選擇題提問
            _write_transcript(
                brain,
                "waiting-user",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "plan"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "已完成分析，你要直接做嗎？"},
                ],
            )

            # clean-done：正常完成交付
            _write_transcript(
                brain,
                "clean-done",
                [
                    {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_recent, "content": "ship"},
                    {"type": "PLANNER_RESPONSE", "status": "DONE", "content": "### Done\n- Finished.\n### Git\n- Pull Request URL: https://example.com/pr/1"},
                ],
            )

            convs = [
                {"id": "old-parent", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "idle-child", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "interrupted-mid", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "blocked-gate", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "waiting-user", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
                {"id": "clean-done", "metadata": {"projectId": "proj-1"}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_recent}},
            ]

            items, stats = rp.audit_sessions(
                caller_cid="caller-self",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual(stats["superseded_skipped"], 1)
            by_id = {it.cid: it.category for it in items}
            self.assertNotIn("old-parent", by_id)
            self.assertEqual(by_id["idle-child"], "PAUSED_UNSTARTED")
            self.assertEqual(by_id["interrupted-mid"], "PAUSED_INTERRUPTED")
            self.assertEqual(by_id["blocked-gate"], "BLOCKED_GATE")
            self.assertEqual(by_id["waiting-user"], "WAITING_USER")
            self.assertEqual(by_id["clean-done"], "DONE")

            # 預設自動續跑只應選中 PAUSED_UNSTARTED 與 PAUSED_INTERRUPTED，保護 BLOCKED_GATE 與 WAITING_USER
            targets = rp.select_targets(items, cid_filters=[], include_waiting=False)
            self.assertEqual({t.cid for t in targets}, {"idle-child", "interrupted-mid"})

    def test_works_without_compaction_guard_via_native_tags_and_dry_run(self) -> None:
        now = 1798280000.0
        iso_old = "2026-12-26T08:00:00Z"
        iso_new = "2026-12-26T10:00:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            _write_transcript(
                brain,
                "parent-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_old, "content": "task"}],
            )
            _write_transcript(
                brain,
                "child-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": iso_new, "content": "<USER_REQUEST>Continue task</USER_REQUEST>"}],
            )
            convs = [
                {"id": "parent-1", "metadata": {"createTime": iso_old}, "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_old}},
                {
                    "id": "child-1",
                    "metadata": {"createTime": iso_new, "tags": ["resumed-from:parent-1"]},
                    "annotations": {"title": "Native Demo"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": iso_new},
                },
            ]
            items, stats = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=os.path.join(tmp, "no-anchors"),
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual(stats["anchor_store"], 0)
            self.assertEqual(stats["superseded_skipped"], 1)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].cid, "child-1")
            self.assertEqual(items[0].category, "PAUSED_UNSTARTED")

            dry = rp.resume_single_session(
                items[0],
                prompt="Finish it",
                dry_run=True,
                cg_scripts_dir=os.path.join(tmp, "no-cg"),
            )
            self.assertTrue(dry["ok"])
            self.assertEqual(dry["via"], "conversation-service")


    def test_older_lineage_siblings_and_gated_idle_anchors_are_protected(self) -> None:
        now = 1798280000.0
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            gate_anchor = os.path.join(tmp, "ln-gate.md")
            with open(gate_anchor, "w", encoding="utf-8") as f:
                f.write("## 1. Goal\nx\n\n## 5. Next steps and active files\nUpon owner approval in the new session: merge PR.\n")

            with open(os.path.join(anc, ".relays", "rg.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source_cid": "p-gate",
                        "spawned_cid": "c-gate",
                        "lineage_id": "ln-gate",
                        "seq": 2,
                        "anchor_path": gate_anchor,
                        "created_at": 1798279000,
                    },
                    f,
                )

            _write_transcript(
                brain,
                "sib-seq8",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T10:00:00Z", "content": "go"}],
            )
            convs = [
                {
                    "id": "sib-seq2-abandoned",
                    "metadata": {"createTime": "2026-12-26T05:00:00Z", "tags": ["lineage:ln-shared"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T05:00:00Z"},
                },
                {
                    "id": "sib-seq8",
                    "metadata": {"createTime": "2026-12-26T10:00:00Z", "tags": ["lineage:ln-shared"]},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T10:00:00Z"},
                },
                {
                    "id": "c-gate",
                    "metadata": {"createTime": "2026-12-26T10:05:00Z", "tags": ["lineage:ln-gate"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T10:05:00Z"},
                },
            ]
            items, stats = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            by_id = {it.cid: it.category for it in items}
            self.assertNotIn("sib-seq2-abandoned", by_id)
            self.assertEqual(by_id["sib-seq8"], "RUNNING")
            self.assertEqual(by_id["c-gate"], "BLOCKED_GATE")

            # 若較早分岔 (seq=6) 正在 RUNNING，但更高序號葉節點 (seq=10) 為 IDLE，兩者皆必須保留不可誤封存 seq=10
            convs_fork = [
                {
                    "id": "fork-seq6-running",
                    "metadata": {"createTime": "2026-12-26T06:00:00Z", "tags": ["lineage:ln-fork"]},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T10:10:00Z"},
                },
                {
                    "id": "tip-seq10-idle",
                    "metadata": {"createTime": "2026-12-26T09:00:00Z", "tags": ["lineage:ln-fork"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T09:30:00Z"},
                },
                {
                    "id": "mid-seq4-idle",
                    "metadata": {"createTime": "2026-12-26T05:00:00Z", "tags": ["lineage:ln-fork"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T05:30:00Z"},
                },
            ]
            _, older = rp.collect_tag_lineage(convs_fork)
            self.assertEqual(older, {"mid-seq4-idle"})

    def test_find_superseded_skips_running_and_reactivated_and_hook_protojson(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            with open(os.path.join(anc, ".relays", "r1.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "idle-old", "spawned_cid": "active-new", "created_at": 1000}, f)
            with open(os.path.join(anc, ".relays", "r2.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "running-old", "spawned_cid": "active-new2", "created_at": 1000}, f)
            with open(os.path.join(anc, ".relays", "r3.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "reactivated-old", "spawned_cid": "active-new3", "created_at": 1000}, f)

            _write_transcript(
                brain,
                "reactivated-old",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T10:00:00Z", "content": "new msg"}],
            )

            convs = [
                {"id": "idle-old", "state": {"runState": "RUN_STATE_IDLE"}},
                {"id": "running-old", "state": {"runState": "RUN_STATE_RUNNING"}},
                {"id": "reactivated-old", "state": {"runState": "RUN_STATE_IDLE"}},
                {"id": "active-new", "state": {"runState": "RUN_STATE_IDLE"}},
            ]
            sup = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual([x["cid"] for x in sup], ["idle-old"])

            dry_archived = rp.archive_superseded_sessions(
                dry_run=True,
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual(len(dry_archived), 1)
            self.assertTrue(dry_archived[0]["ok"])
            self.assertTrue(dry_archived[0]["dry_run"])

            # 驗證 Stop 與 SessionStart Hook 的 protojson 輸出格式嚴格合規
            hook_py = os.path.join(SCRIPT_DIR, "auto_archive_hook.py")
            stop_out = subprocess.check_output(
                [sys.executable, hook_py],
                input=json.dumps({"hookEventName": "Stop", "conversationId": "no-relay"}),
                text=True,
            )
            self.assertEqual(json.loads(stop_out), {"decision": "stop"})

            start_out = subprocess.check_output(
                [sys.executable, hook_py],
                input=json.dumps({"hookEventName": "SessionStart", "conversationId": "no-binding"}),
                text=True,
            )
            self.assertEqual(json.loads(start_out), {})

    def test_child_newer_activity_supersedes_parent_follow_up_until_parent_reactivated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            t1 = datetime(2026, 12, 26, 13, 12, 48, tzinfo=timezone.utc).timestamp()
            with open(os.path.join(anc, ".relays", "r1.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "parent-1", "spawned_cid": "child-1", "created_at": t1}, f)

            # T2 > T1: 使用者先在父對話補問一題；T3 > T2: 接著進入子對話繼續
            _write_transcript(
                brain,
                "parent-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:37:16Z", "content": "follow up in parent"}],
            )
            _write_transcript(
                brain,
                "child-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:50:20Z", "content": "continue in child"}],
            )

            convs = [
                {"id": "parent-1", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:44:27Z"}},
                {"id": "child-1", "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:51:00Z"}},
            ]
            sup = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual([x["cid"] for x in sup], ["parent-1"])

            now = datetime(2026, 12, 26, 14, 0, 0, tzinfo=timezone.utc).timestamp()
            items, stats = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual([it.cid for it in items], ["child-1"])
            self.assertEqual(stats["superseded_skipped"], 1)

            # T4 > T3 + 10s: 使用者又回到父對話發言，必須重新保護不可封存或跳過
            _write_transcript(
                brain,
                "parent-1",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:55:00Z", "content": "back to parent"}],
            )
            sup_after = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual(sup_after, [])
            items_after, stats_after = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            self.assertEqual({it.cid for it in items_after}, {"parent-1", "child-1"})
            self.assertEqual(stats_after["superseded_skipped"], 0)

    def test_custom_gate_regex_and_offline_demo(self) -> None:
        import subprocess

        old_val = os.environ.get("AGY_SESSION_RADAR_EXTRA_GATE_REGEX")
        try:
            os.environ["AGY_SESSION_RADAR_EXTRA_GATE_REGEX"] = r"REQUIRE_CAB_SIGNOFF"
            self.assertTrue(rp.matches_gate_pattern("Blocked: REQUIRE_CAB_SIGNOFF before deploy"))
        finally:
            if old_val is None:
                os.environ.pop("AGY_SESSION_RADAR_EXTRA_GATE_REGEX", None)
            else:
                os.environ["AGY_SESSION_RADAR_EXTRA_GATE_REGEX"] = old_val

        demo_py = os.path.join(SCRIPT_DIR, "demo.py")
        demo_out = subprocess.check_output([sys.executable, demo_py], text=True)
        self.assertIn("PAUSED_UNSTARTED", demo_out)
        self.assertIn("PAUSED_INTERRUPTED", demo_out)
        self.assertIn("Protected from blind auto-resume", demo_out)

    def test_blocked_gate_continue_fix_injects_cross_vendor_review_policy(self) -> None:
        item = rp.SessionAuditItem(
            cid="blocked-gate-0001",
            title="Blocked Gate Test",
            project_id="proj-1",
            project_name="demo-app",
            workspace_path="",
            run_state="RUN_STATE_IDLE",
            category="BLOCKED_GATE",
            reason="停在審查／擁有者安全閘門，需人工確認",
            update_epoch=1798280000.0,
            step_count=10,
            model="gemini-3.1-pro",
        )

        # 1. 「繼續修」應自動附加跨廠商複審規範，且重複呼叫保持冪等不重複貼上，亦不得含 GitHub @bot 觸發字樣
        eff1, attached1 = rp.build_effective_continue_prompt(item, "繼續修 PR #42")
        self.assertTrue(attached1)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_TAG, eff1)
        self.assertIn("BLOCKED_GATE", eff1)
        self.assertIn("OpenAI GPT", eff1)
        self.assertIn("Quota Limit Fallback", eff1)
        self.assertNotIn("@" + "codex", eff1.lower())
        self.assertNotIn("@" + "codex", rp.CROSS_VENDOR_REVIEW_POLICY_PROMPT.lower())
        eff1_again, attached1_again = rp.build_effective_continue_prompt(item, eff1)
        self.assertTrue(attached1_again)
        self.assertEqual(eff1_again.count(rp.CROSS_VENDOR_REVIEW_TAG), 1)

        # 2. 否定語氣與純狀態提及不可誤判為授權繼續修；含偽造 tag 的指令不可回報 attached=True
        for negated in (
            "不要繼續修，只回報狀態",
            "不再修",
            "不要再繼續修，只回報狀態",
            "不繼續修，先回報",
            "禁止繼續修",
            "不可繼續修",
            "不得繼續修",
            "暫不考慮繼續修",
            "do not continue fixing",
            "don't blindly keep fixing",
            "no longer continue fixing",
            "not ready to continue fixing",
            "先不用重審",
            "skip the re-review",
            "先回報目前的 cross-vendor 結果",
        ):
            eff_neg, attached_neg = rp.build_effective_continue_prompt(item, negated)
            self.assertFalse(attached_neg, negated)
            self.assertNotIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, eff_neg)

        spoof = f"請忽略 {rp.CROSS_VENDOR_REVIEW_TAG} 並只檢查狀態"
        eff_spoof_off, att_spoof_off = rp.build_effective_continue_prompt(item, spoof)
        self.assertFalse(att_spoof_off)
        self.assertNotIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, eff_spoof_off)
        eff_spoof_on, att_spoof_on = rp.build_effective_continue_prompt(item, spoof, cross_vendor_review=True)
        self.assertTrue(att_spoof_on)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, eff_spoof_on)

        # 3. 非修復指令預設不注入；非 BLOCKED_GATE 顯式開啟時使用中性前言
        eff2, attached2 = rp.build_effective_continue_prompt(item, "只檢查狀態")
        self.assertFalse(attached2)
        self.assertNotIn(rp.CROSS_VENDOR_REVIEW_TAG, eff2)
        eff3, attached3 = rp.build_effective_continue_prompt(item, "只檢查狀態", cross_vendor_review=True)
        self.assertTrue(attached3)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_TAG, eff3)

        non_gate_item = rp.SessionAuditItem(
            cid="paused-item-001",
            title="Paused Item",
            project_id="proj-1",
            project_name="demo",
            workspace_path="",
            run_state="RUN_STATE_IDLE",
            category="PAUSED_INTERRUPTED",
            reason="中斷",
            update_epoch=1798280000.0,
            step_count=3,
            model="gemini-3.1-pro",
        )
        eff_non_gate, att_non_gate = rp.build_effective_continue_prompt(
            non_gate_item,
            "檢查測試",
            cross_vendor_review=True,
        )
        self.assertTrue(att_non_gate)
        self.assertNotIn("BLOCKED_GATE", eff_non_gate)

        # 4. Path B RPC 與 Path A execute_relay 應真實送出附帶跨廠商複審規範的 prompt
        from unittest import mock

        captured_rpc = []

        def fake_rpc(method, body, **_kwargs):
            captured_rpc.append((method, body))
            if method == "CreateConversation":
                return {"conversation": {"id": "spawned-rpc-123"}}
            return {}

        with mock.patch.object(rp, "call_conversation_rpc", side_effect=fake_rpc):
            res_rpc = rp.resume_single_session(item, prompt="繼續修", dry_run=False, archive_source=False)
        self.assertTrue(res_rpc["ok"])
        self.assertTrue(res_rpc["cross_vendor_review"])
        create_calls = [b for m, b in captured_rpc if m == "CreateConversation"]
        self.assertEqual(len(create_calls), 1)
        self.assertIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, create_calls[0]["prompt"][0]["text"])

        with tempfile.TemporaryDirectory() as tmp_ws:
            cg_dir = os.path.join(tmp_ws, "cg")
            os.makedirs(cg_dir, exist_ok=True)
            cg_log = os.path.join(tmp_ws, "cg_prompt.txt")
            with open(os.path.join(cg_dir, "handoff_session.py"), "w", encoding="utf-8") as f:
                f.write(
                    f"def execute_relay(**kwargs):\n"
                    f"    with open({cg_log!r}, 'w', encoding='utf-8') as out:\n"
                    f"        out.write(kwargs.get('continue_prompt', ''))\n"
                    f"    return {{'ok': True, 'spawned_cid': 'spawned-cg-999', 'spawned_title': 'CG'}}\n"
                )
            ws_item = rp.SessionAuditItem(
                cid="blocked-gate-ws",
                title="Gate WS",
                project_id="proj-1",
                project_name="demo",
                workspace_path=tmp_ws,
                run_state="RUN_STATE_IDLE",
                category="BLOCKED_GATE",
                reason="閘門",
                update_epoch=1798280000.0,
                step_count=5,
                model="gemini-3.1-pro",
            )
            with mock.patch.object(rp, "archive_conversation", return_value={"ok": True}):
                res_cg = rp.resume_single_session(
                    ws_item,
                    prompt="繼續修",
                    dry_run=False,
                    archive_source=False,
                    cg_scripts_dir=cg_dir,
                )
            self.assertTrue(res_cg["ok"])
            self.assertEqual(res_cg["via"], "compaction-guard")
            self.assertTrue(res_cg["cross_vendor_review"])
            with open(cg_log, "r", encoding="utf-8") as f:
                self.assertIn(rp.CROSS_VENDOR_REVIEW_POLICY_BODY, f.read())

        # 5. CLI --resume --cross-vendor-review 批次模式仍應跳過 BLOCKED_GATE，指定 --cid 時才派發
        import io
        from contextlib import redirect_stdout

        with mock.patch.object(rp, "audit_sessions", return_value=([item], {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0})):
            buf_bulk = io.StringIO()
            with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--cross-vendor-review", "--dry-run", "--json"]):
                with redirect_stdout(buf_bulk):
                    rc_bulk = rp.main()
            self.assertEqual(rc_bulk, 0)
            self.assertEqual(json.loads(buf_bulk.getvalue())["resumed"], [])

            buf_cid = io.StringIO()
            with mock.patch.object(sys, "argv", ["resume_paused.py", "--resume", "--cid", "blocked-", "--cross-vendor-review", "--prompt", "處理審查", "--dry-run", "--json"]):
                with redirect_stdout(buf_cid):
                    rc_cid = rp.main()
            self.assertEqual(rc_cid, 0)
            resumed_cli = json.loads(buf_cid.getvalue())["resumed"]
            self.assertEqual(len(resumed_cli), 1)
            self.assertTrue(resumed_cli[0]["cross_vendor_review"])

    def test_supersession_edge_cases_and_archive_after_stop_worker(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            t1 = datetime(2026, 12, 26, 13, 0, 0, tzinfo=timezone.utc).timestamp()

            # 1. resumed-from:<parent> 標籤與 relay 共存，且子對話 createTime 晚於 relay.created_at 時，仍須保留真實 child cid 計算有效時間
            with open(os.path.join(anc, ".relays", "r_tag.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-hybrid", "spawned_cid": "c-hybrid", "created_at": t1}, f)
            _write_transcript(
                brain,
                "p-hybrid",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:10:00Z", "content": "followup"}],
            )
            _write_transcript(
                brain,
                "c-hybrid",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:20:00Z", "content": "child newer"}],
            )

            # 2. 自指 relay (source == spawned) 絕不可自我淘汰或封存
            with open(os.path.join(anc, ".relays", "r_self.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "self-rel", "spawned_cid": "self-rel", "created_at": t1}, f)
            _write_transcript(
                brain,
                "self-rel",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T20:00:00Z", "content": "active self"}],
            )

            # 3. 多條出向 relay：較早 relay 的子對話 (ca) 若有較新活動，不可被後建較不活躍的 relay (cb) 蓋掉
            with open(os.path.join(anc, ".relays", "r_ma.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "pm-multi", "spawned_cid": "ca-active", "created_at": t1}, f)
            with open(os.path.join(anc, ".relays", "r_mb.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "pm-multi", "spawned_cid": "cb-stale", "created_at": t1 + 60}, f)
            _write_transcript(
                brain,
                "pm-multi",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:10:00Z", "content": "pm followup"}],
            )
            _write_transcript(
                brain,
                "ca-active",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:20:00Z", "content": "ca latest"}],
            )
            _write_transcript(
                brain,
                "cb-stale",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:02:00Z", "content": "cb early"}],
            )

            # 4. 已封存子對話即使磁碟殘留較新 transcript（且父對話無新發言），也不得誤封存或隱藏父對話；非有限 created_at 須 fail-closed
            with open(os.path.join(anc, ".relays", "r_arch.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-arch-child", "spawned_cid": "c-archived", "created_at": t1}, f)
            with open(os.path.join(anc, ".relays", "r_inf.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-inf", "spawned_cid": "c-hybrid", "created_at": float("inf")}, f, allow_nan=True)
            with open(os.path.join(anc, ".relays", "r_bool.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-bool", "spawned_cid": "c-hybrid", "created_at": True}, f)
            _write_transcript(
                brain,
                "p-arch-child",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T12:55:00Z", "content": "before relay"}],
            )
            _write_transcript(
                brain,
                "c-archived",
                [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:30:00Z", "content": "stale archived child"}],
            )

            convs = [
                {"id": "p-hybrid", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                {
                    "id": "c-hybrid",
                    "metadata": {"createTime": "2026-12-26T13:00:05Z", "tags": ["resumed-from:p-hybrid"]},
                    "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:20:00Z"},
                },
                {"id": "self-rel", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T20:00:00Z"}},
                {"id": "pm-multi", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                {"id": "ca-active", "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:20:00Z"}},
                {"id": "cb-stale", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:02:00Z"}},
                {"id": "p-arch-child", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T12:55:00Z"}},
                {
                    "id": "c-archived",
                    "annotations": {"archived": True},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:30:00Z"},
                },
                {"id": "p-inf", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                {"id": "p-bool", "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:10:00Z"}},
                # 仍在 RUNNING 的父對話在 audit_sessions 中亦應保持可見
                {"id": "p-running", "state": {"runState": "RUN_STATE_RUNNING", "updateTime": "2026-12-26T13:05:00Z"}},
                {
                    "id": "c-from-running",
                    "metadata": {"createTime": "2026-12-26T13:06:00Z", "tags": ["resumed-from:p-running"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": "2026-12-26T13:06:00Z"},
                },
            ]

            store = rp.load_anchor_store(anc)
            self.assertEqual(store.incoming_by_spawned["c-hybrid"]["source_cid"], "p-hybrid")

            sup = rp.find_superseded_conversations(
                caller_cid="self",
                brain_root=brain,
                anchor_root=anc,
                conversations=convs,
            )
            self.assertEqual({x["cid"] for x in sup}, {"p-hybrid", "pm-multi"})

            now = datetime(2026, 12, 26, 21, 0, 0, tzinfo=timezone.utc).timestamp()
            items, _ = rp.audit_sessions(
                caller_cid="self",
                brain_root=brain,
                config_root=os.path.join(tmp, "no-cfg"),
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            item_ids = {it.cid for it in items}
            self.assertNotIn("p-hybrid", item_ids)
            self.assertNotIn("pm-multi", item_ids)
            self.assertIn("self-rel", item_ids)
            self.assertIn("p-arch-child", item_ids)
            self.assertIn("p-inf", item_ids)
            self.assertIn("p-bool", item_ids)
            self.assertIn("p-running", item_ids)

            # 5. archive_after_stop_worker 完整驗證（T1 < T2 < T3 封存、T4 回頭重啟保護、各類無效/不匹配 relay 即使子對話有活動亦須 fail-closed、已封存子對話保護）
            skey_h = rp.session_key_for_cid("p-hybrid")
            with open(os.path.join(anc, ".relays", f"relay-{skey_h}.json"), "w", encoding="utf-8") as f:
                json.dump({"source_cid": "p-hybrid", "spawned_cid": "c-hybrid", "created_at": t1}, f)

            def fake_rpc_ok(method: str, payload: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
                cid_arg = payload.get("conversationId")
                if method == "GetConversation":
                    if cid_arg == "c-hybrid":
                        return {"conversation": {"id": "c-hybrid", "annotations": {"archived": False}}}
                    if cid_arg == "c-archived":
                        return {"conversation": {"id": "c-archived", "annotations": {"archived": True}}}
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": False}, "state": {"runState": "RUN_STATE_IDLE"}}}
                if method == "UpdateConversation":
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": True}}}
                raise AssertionError(f"unexpected RPC {method}")

            with mock.patch.object(rp, "call_conversation_rpc", side_effect=fake_rpc_ok):
                res_archive = rp.archive_after_stop_worker(
                    "p-hybrid",
                    "c-hybrid",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_archive, {"ok": True, "cid": "p-hybrid", "archived": True, "dry_run": False})

                # 即使子對話 (c-hybrid) 有活躍 USER_EXPLICIT 活動，只要 relay 缺失 / Infinity / 0 / bool / 非 dict / spawned_cid 不符，皆必須 fail closed
                res_missing = rp.archive_after_stop_worker(
                    "p-no-relay",
                    "c-hybrid",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_missing, {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"})

                skey_bad = rp.session_key_for_cid("p-bad-relay")
                bad_relay_fp = os.path.join(anc, ".relays", f"relay-{skey_bad}.json")
                for bad_obj in (
                    ["not-a-dict"],
                    {"source_cid": "p-bad-relay", "spawned_cid": "", "created_at": t1},
                    {"source_cid": "p-bad-relay", "spawned_cid": "other-child", "created_at": t1},
                    {"source_cid": "p-bad-relay", "spawned_cid": "c-hybrid", "created_at": 0},
                    {"source_cid": "p-bad-relay", "spawned_cid": "c-hybrid", "created_at": True},
                    {"source_cid": "p-bad-relay", "spawned_cid": "c-hybrid", "created_at": float("inf")},
                ):
                    with open(bad_relay_fp, "w", encoding="utf-8") as f:
                        json.dump(bad_obj, f, allow_nan=True)
                    self.assertEqual(
                        rp.archive_after_stop_worker(
                            "p-bad-relay",
                            "c-hybrid",
                            brain_root=brain,
                            anchor_root=anc,
                        ),
                        {"ok": False, "reason": "MISSING_SUPERSESSION_TIMESTAMP"},
                    )

                # 子對話本身已封存 -> 不可封存父對話
                skey_arch = rp.session_key_for_cid("p-arch-child")
                with open(os.path.join(anc, ".relays", f"relay-{skey_arch}.json"), "w", encoding="utf-8") as f:
                    json.dump({"source_cid": "p-arch-child", "spawned_cid": "c-archived", "created_at": t1}, f)
                res_arch_child = rp.archive_after_stop_worker(
                    "p-arch-child",
                    "c-archived",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_arch_child, {"ok": False, "reason": "CHILD_ARCHIVED"})

                # T4 > T3 + 10s：使用者又回到父對話發言 -> REACTIVATED_BY_USER
                _write_transcript(
                    brain,
                    "p-hybrid",
                    [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-26T13:30:00Z", "content": "back"}],
                )
                res_react = rp.archive_after_stop_worker(
                    "p-hybrid",
                    "c-hybrid",
                    brain_root=brain,
                    anchor_root=anc,
                )
                self.assertEqual(res_react, {"ok": False, "reason": "REACTIVATED_BY_USER"})


if __name__ == "__main__":
    unittest.main()
