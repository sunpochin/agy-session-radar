#!/usr/bin/env python3
"""
檔案用途：驗證 radar_telemetry.py 與 resume_paused.py --stats 的零個資白名單、0o600 權限、2,000 筆 / 512 KB 輪替上限、防呆靜默降級與時間視窗統計。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import radar_telemetry as rt  # noqa: E402
import resume_paused as rp  # noqa: E402


def _make_item(
    cid: str,
    category: str,
    *,
    title: str = "Synthetic Task",
    project_name: str = "example-proj",
    workspace_path: str = "/tmp/example-workspace",
    step_count: int = 2,
) -> rp.SessionAuditItem:
    return rp.SessionAuditItem(
        cid=cid,
        title=title,
        project_id="proj-synthetic",
        project_name=project_name,
        workspace_path=workspace_path,
        run_state="RUN_STATE_IDLE",
        category=category,
        reason="synthetic_reason",
        update_epoch=1798280000.0,
        step_count=step_count,
        last_user_text="Sensitive prompt token=example_secret_123",
        last_reply_tail="Sensitive reply tail",
    )


class LocalOpsTelemetryTests(unittest.TestCase):
    def test_zero_pii_schema_and_adversarial_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tf = os.path.join(tmp, "telemetry.jsonl")
            sensitive_items = [
                _make_item(
                    "cid-secret-alpha-9999",
                    "PAUSED_INTERRUPTED",
                    title="Confidential Acquisition Plan",
                    project_name="stealth-project",
                    workspace_path="/tmp/example/secret-worktree-alpha",
                ),
                _make_item(
                    "cid-secret-beta-8888",
                    "BLOCKED_GATE",
                    title="Production Token Rotation",
                    project_name="vault-project",
                    workspace_path="/tmp/example/secret-worktree-beta",
                ),
                # 惡意篡改 category 企圖夾帶路徑或 CID 時，白名單過濾器必須直接丟棄
                _make_item(
                    "cid-tampered-7777",
                    "/tmp/example/injected-category-path",
                    title="Injected Category",
                ),
            ]

            self.assertTrue(
                rt.record_from_scan(
                    sensitive_items,
                    123.456,
                    telemetry_file=tf,
                    now_epoch=1798280000.123,
                )
            )
            self.assertTrue(
                rt.record_from_resume(
                    sensitive_items,
                    [
                        {
                            "ok": True,
                            "source_cid": "cid-secret-alpha-9999",
                            "spawned_cid": "cid-spawned-secret",
                            "title": "Confidential Acquisition Plan",
                            "source_archived": True,
                        },
                        {
                            "ok": False,
                            "source_cid": "cid-failed-secret",
                            "error": "RPC error on /tmp/example/secret-worktree-alpha",
                        },
                    ],
                    [
                        {
                            "cid": "cid-skipped-secret",
                            "title": "Skipped Secret Title",
                            "workspace_path": "/tmp/example/secret-worktree-alpha",
                            "skipped_reason": "CONFLICT_RUNNING_WORKTREE",
                        }
                    ],
                    210.5,
                    telemetry_file=tf,
                    now_epoch=1798280010.0,
                )
            )
            self.assertTrue(
                rt.record_from_archive_superseded(
                    [{"cid": "cid-old-parent", "title": "Old Secret Parent", "ok": True}],
                    35.2,
                    telemetry_file=tf,
                    now_epoch=1798280020.0,
                )
            )
            self.assertTrue(
                rt.record_from_archive_after_stop(
                    {"cid": "cid-hook-parent", "ok": True},
                    14.8,
                    telemetry_file=tf,
                    now_epoch=1798280030.0,
                )
            )

            with open(tf, "r", encoding="utf-8") as f:
                raw_content = f.read()

            for forbidden in (
                "cid-secret",
                "cid-spawned",
                "cid-failed",
                "cid-skipped",
                "cid-old-parent",
                "cid-hook-parent",
                "Confidential",
                "stealth-project",
                "vault-project",
                "secret-worktree",
                "injected-category-path",
                "example_secret_123",
                "Skipped Secret",
            ):
                self.assertNotIn(forbidden, raw_content)

            lines = raw_content.strip().splitlines()
            self.assertEqual(len(lines), 4)
            for ln in lines:
                ev = json.loads(ln)
                self.assertEqual(set(ev.keys()), rt.ALLOWED_EVENT_KEYS)
                self.assertIn(ev["action"], rt.ALLOWED_ACTIONS)
                self.assertTrue(set(ev["category_counts"].keys()).issubset(rt.ALLOWED_CATEGORIES))

            # 嚴格拒絕非法 action、bool 偽裝整數、非有限浮點數與負數計數
            with self.assertRaises(ValueError):
                rt.build_telemetry_event("unknown_action", elapsed_ms=10.0, epoch=100.0)
            with self.assertRaises(ValueError):
                rt.build_telemetry_event("scan", elapsed_ms=True, epoch=100.0)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                rt.build_telemetry_event("scan", elapsed_ms=float("nan"), epoch=100.0)
            with self.assertRaises(ValueError):
                rt.build_telemetry_event("scan", elapsed_ms=10.0, resumed_count=-1, epoch=100.0)
            with self.assertRaises(ValueError):
                rt.build_telemetry_event("scan", elapsed_ms=10.0, resumed_count=True, epoch=100.0)  # type: ignore[arg-type]

    def test_permissions_default_home_override_and_symlink_defense(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = os.path.join(tmp, "synthetic-home")
            os.makedirs(fake_home, exist_ok=True)

            # 1. 驗證預設路徑 ~/.antigravity-anchors/.radar-telemetry.jsonl 與 0o600 權限（即使呼叫端 umask=0）
            with mock.patch.dict(
                os.environ,
                {"HOME": fake_home, "USERPROFILE": fake_home},
                clear=False,
            ):
                os.environ.pop(rt.ENV_TELEMETRY_FILE, None)
                os.environ.pop(rt.ENV_NO_TELEMETRY, None)
                old_umask = os.umask(0)
                try:
                    ok = rt.record_event("scan", elapsed_ms=55.0, epoch=1798280000.0)
                finally:
                    os.umask(old_umask)
                self.assertTrue(ok)
                default_fp = os.path.join(fake_home, ".antigravity-anchors", ".radar-telemetry.jsonl")
                self.assertTrue(os.path.isfile(default_fp))
                mode = stat.S_IMODE(os.lstat(default_fp).st_mode)
                self.assertEqual(mode, 0o600)

                # 若既有檔案被外部放寬為 0o644，下次附加寫入必須自動收緊回 0o600
                os.chmod(default_fp, 0o644)
                self.assertTrue(rt.record_event("scan", elapsed_ms=60.0, epoch=1798280005.0))
                self.assertEqual(stat.S_IMODE(os.lstat(default_fp).st_mode), 0o600)

            # 2. 驗證符號連結防禦：目標檔或鎖檔若為 symlink，必須拒絕寫入與讀取，絕不覆寫受害檔案
            victim = os.path.join(tmp, "victim.txt")
            with open(victim, "w", encoding="utf-8") as vf:
                vf.write("KEEP_SAFE\n")
            sym_target = os.path.join(tmp, "symlink-telemetry.jsonl")
            os.symlink(victim, sym_target)

            self.assertFalse(
                rt.record_event("scan", elapsed_ms=12.0, epoch=1798280010.0, telemetry_file=sym_target)
            )
            with open(victim, "r", encoding="utf-8") as vf:
                self.assertEqual(vf.read(), "KEEP_SAFE\n")
            sym_summary = rt.summarize_telemetry(sym_target, days=7.0, now_epoch=1798280020.0)
            self.assertEqual(sym_summary["total_events"], 0)
            self.assertFalse(sym_summary["telemetry_file_exists"])

    def test_opt_out_env_and_dry_run_never_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tf = os.path.join(tmp, "sub", "telemetry.jsonl")
            sample = [_make_item("aaaa1111", "PAUSED_UNSTARTED")]

            # 1. AGY_SESSION_RADAR_NO_TELEMETRY=1 停用時不建立目錄或檔案
            with mock.patch.dict(
                os.environ,
                {rt.ENV_TELEMETRY_FILE: tf, rt.ENV_NO_TELEMETRY: "1"},
            ):
                self.assertFalse(rt.record_from_scan(sample, 40.0, now_epoch=1798280000.0))
                self.assertFalse(os.path.exists(tf))

            # 2. CLI --dry-run 於 --scan / --resume / --archive-superseded / --archive-after-stop 皆不寫入指標亦不建立鎖目錄
            lock_sub = os.path.join(tmp, "dry-locks")
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        rt.ENV_TELEMETRY_FILE: tf,
                        rt.ENV_NO_TELEMETRY: "0",
                        "AGY_SESSION_RADAR_LOCK_DIR": lock_sub,
                    },
                ),
                mock.patch.object(rp, "audit_sessions", return_value=(sample, {"listed": 1, "superseded_skipped": 0})),
                mock.patch.object(rp, "archive_superseded_sessions", return_value=[{"cid": "p1", "title": "Old", "reason": "relay", "ok": True, "dry_run": True}]),
                mock.patch.object(rp, "archive_after_stop_worker", return_value={"ok": True, "cid": "p1", "archived": True, "dry_run": True}) as mock_hook_dry,
            ):
                for argv in (
                    ["--scan", "--dry-run", "--json"],
                    ["--resume", "--dry-run", "--json"],
                    ["--archive-superseded", "--dry-run", "--json"],
                    ["--archive-after-stop", "p1", "--verify-child", "c1", "--dry-run", "--json"],
                ):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = rp.main(argv)
                    self.assertEqual(rc, 0)
                mock_hook_dry.assert_called_once_with("p1", "c1", dry_run=True)
                self.assertFalse(os.path.exists(tf))
                self.assertFalse(os.path.exists(lock_sub))

    def test_bounded_rotation_events_bytes_and_self_healing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. 筆數上限（MAX_TELEMETRY_EVENTS = 2,000）：預先寫入 1,999 筆再連寫 51 筆，驗證精確保留最新 2,000 筆
            tf_count = os.path.join(tmp, "count-cap.jsonl")
            base_epoch = 1798200000.0
            seed_lines = []
            for idx in range(1999):
                ev = rt.build_telemetry_event("scan", elapsed_ms=float(idx), epoch=base_epoch + idx)
                seed_lines.append(json.dumps(ev, separators=(",", ":")) + "\n")
            with open(tf_count, "w", encoding="utf-8") as f:
                f.writelines(seed_lines)
            os.chmod(tf_count, 0o644)

            for idx in range(1999, 2050):
                self.assertTrue(
                    rt.record_event(
                        "scan",
                        elapsed_ms=float(idx),
                        epoch=base_epoch + idx,
                        telemetry_file=tf_count,
                    )
                )

            self.assertEqual(stat.S_IMODE(os.lstat(tf_count).st_mode), 0o600)
            self.assertLessEqual(os.path.getsize(tf_count), rt.MAX_TELEMETRY_BYTES)
            with open(tf_count, "r", encoding="utf-8") as f:
                kept_lines = f.read().splitlines()
            self.assertEqual(len(kept_lines), rt.MAX_TELEMETRY_EVENTS)
            first_kept = json.loads(kept_lines[0])
            last_kept = json.loads(kept_lines[-1])
            self.assertEqual(first_kept["elapsed_ms"], 50.0)
            self.assertEqual(last_kept["elapsed_ms"], 2049.0)

            # 2. 位元組上限（512 KB = 524,288 bytes）：塞滿接近 512 KB 的長分類紀錄後再寫入，驗證絕不超過 512 KB 且每行皆為完整 JSON
            tf_bytes = os.path.join(tmp, "byte-cap.jsonl")
            rich_cats = {cat: 9999 for cat in rt.ALLOWED_CATEGORIES}
            sample_ev = rt.build_telemetry_event("resume", elapsed_ms=188.88, category_counts=rich_cats, resumed_count=9, archived_count=9, guardrail_skip_count=9, epoch=base_epoch)
            sample_line = (json.dumps(sample_ev, separators=(",", ":")) + "\n").encode("utf-8")
            # 以合成大計數行填滿略超過 512 KB（同時將 max_events 放寬以單獨驗證 512 KB 位元組門檻）
            target_seed_count = (rt.MAX_TELEMETRY_BYTES // len(sample_line)) + 5
            with open(tf_bytes, "wb") as bf:
                for i in range(target_seed_count):
                    ev_i = rt.build_telemetry_event(
                        "resume",
                        elapsed_ms=float(i),
                        category_counts=rich_cats,
                        resumed_count=1,
                        epoch=base_epoch + i,
                    )
                    bf.write((json.dumps(ev_i, separators=(",", ":")) + "\n").encode("utf-8"))

            self.assertGreater(os.path.getsize(tf_bytes), rt.MAX_TELEMETRY_BYTES)
            self.assertTrue(
                rt.record_event(
                    "resume",
                    elapsed_ms=9999.0,
                    category_counts=rich_cats,
                    resumed_count=2,
                    epoch=base_epoch + 99999,
                    telemetry_file=tf_bytes,
                    max_events=10000,
                    max_bytes=rt.MAX_TELEMETRY_BYTES,
                )
            )
            final_size = os.path.getsize(tf_bytes)
            self.assertLessEqual(final_size, rt.MAX_TELEMETRY_BYTES)
            self.assertEqual(stat.S_IMODE(os.lstat(tf_bytes).st_mode), 0o600)
            with open(tf_bytes, "r", encoding="utf-8") as f:
                byte_lines = f.read().splitlines()
            self.assertGreater(len(byte_lines), 100)
            parsed_all = [json.loads(ln) for ln in byte_lines]
            self.assertEqual(parsed_all[-1]["elapsed_ms"], 9999.0)

            # 3. 殘缺尾行（未換行）與污染欄位自我修復
            tf_heal = os.path.join(tmp, "self-heal.jsonl")
            valid_one = json.dumps(rt.build_telemetry_event("scan", elapsed_ms=11.0, epoch=base_epoch))
            tainted = json.dumps({"epoch": base_epoch + 1, "action": "scan", "elapsed_ms": 12.0, "cid": "leaked"})
            truncated_tail = '{"epoch": 1798200005.0, "action": "scan"'  # 模擬前次崩潰未寫完且無換行
            with open(tf_heal, "w", encoding="utf-8") as f:
                f.write(valid_one + "\n" + tainted + "\n" + truncated_tail)

            self.assertTrue(
                rt.record_event("scan", elapsed_ms=22.0, epoch=base_epoch + 10, telemetry_file=tf_heal)
            )
            with open(tf_heal, "r", encoding="utf-8") as f:
                healed_text = f.read()
            self.assertNotIn("leaked", healed_text)
            healed_rows = [json.loads(ln) for ln in healed_text.splitlines()]
            self.assertEqual([r["elapsed_ms"] for r in healed_rows], [11.0, 22.0])

    def test_telemetry_failure_never_crashes_cli_flows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blocker_file = os.path.join(tmp, "not-a-directory")
            with open(blocker_file, "w", encoding="utf-8") as f:
                f.write("regular file blocking makedirs")
            impossible_tf = os.path.join(blocker_file, "nested", "telemetry.jsonl")
            lock_dir = os.path.join(tmp, "locks")
            ws = os.path.join(tmp, "ws")
            os.makedirs(ws, exist_ok=True)
            item = _make_item("paus-0001", "PAUSED_UNSTARTED", workspace_path=ws)
            stats_stub = {"listed": 1, "superseded_skipped": 0, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}

            with mock.patch.dict(
                os.environ,
                {
                    rt.ENV_TELEMETRY_FILE: impossible_tf,
                    rt.ENV_NO_TELEMETRY: "0",
                    "AGY_SESSION_RADAR_LOCK_DIR": lock_dir,
                },
            ):
                # --scan
                with mock.patch.object(rp, "audit_sessions", return_value=([item], stats_stub)):
                    buf_scan = io.StringIO()
                    with contextlib.redirect_stdout(buf_scan):
                        self.assertEqual(rp.main(["--scan", "--json"]), 0)
                    self.assertTrue(json.loads(buf_scan.getvalue())["ok"])

                # --resume
                with (
                    mock.patch.object(rp, "audit_sessions", return_value=([item], stats_stub)),
                    mock.patch.object(
                        rp,
                        "resume_single_session",
                        return_value={
                            "ok": True,
                            "source_cid": "paus-0001",
                            "spawned_cid": "child-0001",
                            "spawned_title": "Synthetic Task · 續",
                            "project": "example-proj",
                            "via": "conversation-service",
                            "source_archived": True,
                        },
                    ),
                ):
                    buf_res = io.StringIO()
                    with contextlib.redirect_stdout(buf_res):
                        self.assertEqual(rp.main(["--resume", "--dispatch-cooldown-sec", "0", "--json"]), 0)
                    self.assertTrue(json.loads(buf_res.getvalue())["ok"])

                # --archive-superseded
                with mock.patch.object(
                    rp,
                    "archive_superseded_sessions",
                    return_value=[{"cid": "old-1", "title": "Old", "reason": "relay", "ok": True}],
                ):
                    buf_arc = io.StringIO()
                    with contextlib.redirect_stdout(buf_arc):
                        self.assertEqual(rp.main(["--archive-superseded", "--json"]), 0)
                    self.assertTrue(json.loads(buf_arc.getvalue())["ok"])

                # --archive-after-stop
                with mock.patch.object(rp, "archive_after_stop_worker", return_value={"ok": True, "cid": "old-1"}):
                    buf_hook = io.StringIO()
                    with contextlib.redirect_stdout(buf_hook):
                        self.assertEqual(
                            rp.main(["--archive-after-stop", "old-1", "--verify-child", "new-1", "--json"]),
                            0,
                        )
                    self.assertTrue(json.loads(buf_hook.getvalue())["ok"])

    def test_cli_recording_and_stats_reporting_windows_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tf = os.path.join(tmp, "ops-telemetry.jsonl")
            lock_dir = os.path.join(tmp, "locks")
            ws_a = os.path.join(tmp, "ws-a")
            ws_b = os.path.join(tmp, "ws-b")
            ws_shared = os.path.join(tmp, "ws-shared")
            for d in (ws_a, ws_b, ws_shared):
                os.makedirs(d, exist_ok=True)

            fixed_now = 1798280000.0
            # 先寫入 15 天前（僅 30d 視窗可見）、45 天前（過期）與未來異常偏移（應過濾）的歷史紀錄
            rt.record_event(
                "scan",
                elapsed_ms=300.0,
                category_counts={"DONE": 10},
                epoch=fixed_now - 15 * 86400.0,
                telemetry_file=tf,
            )
            rt.record_event(
                "scan",
                elapsed_ms=900.0,
                category_counts={"DONE": 10},
                epoch=fixed_now - 45 * 86400.0,
                telemetry_file=tf,
            )
            rt.record_event(
                "scan",
                elapsed_ms=999.0,
                category_counts={"DONE": 10},
                epoch=fixed_now + 86400.0,
                telemetry_file=tf,
            )

            scan_items = [
                _make_item("run-1", "RUNNING", workspace_path=os.path.join(tmp, "ws-run")),
                _make_item("paus-a", "PAUSED_UNSTARTED", workspace_path=ws_a),
                _make_item("paus-b", "PAUSED_INTERRUPTED", workspace_path=ws_b),
                _make_item("sh-1", "PAUSED_UNSTARTED", workspace_path=ws_shared),
                _make_item("sh-2", "PAUSED_INTERRUPTED", workspace_path=ws_shared),
                _make_item("gate-1", "BLOCKED_GATE"),
                _make_item("done-1", "DONE"),
            ]
            stats_stub = {"listed": 7, "superseded_skipped": 2, "age_skipped": 0, "subagent_skipped": 0, "anchor_store": 0}

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        rt.ENV_TELEMETRY_FILE: tf,
                        rt.ENV_NO_TELEMETRY: "0",
                        "AGY_SESSION_RADAR_LOCK_DIR": lock_dir,
                    },
                ),
                mock.patch("radar_telemetry.time.time", return_value=fixed_now),
            ):
                # 1. 執行兩次真實 CLI --scan
                with mock.patch.object(rp, "audit_sessions", return_value=(scan_items, stats_stub)):
                    for _ in range(2):
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf):
                            self.assertEqual(rp.main(["--scan", "--json"]), 0)

                # 2. 執行一次真實 CLI --resume：paus-a / paus-b 成功續跑（其中 1 筆封存父對話），sh-1 / sh-2 被同目錄防撞攔截
                def _fake_resume_single(item: rp.SessionAuditItem, **kwargs: object) -> dict:
                    return {
                        "ok": True,
                        "source_cid": item.cid,
                        "spawned_cid": f"spawned-{item.cid}",
                        "spawned_title": f"{item.title} · 續",
                        "project": item.project_name,
                        "via": "conversation-service",
                        "source_archived": item.cid == "paus-a",
                    }

                with (
                    mock.patch.object(rp, "audit_sessions", return_value=(scan_items, stats_stub)),
                    mock.patch.object(rp, "resume_single_session", side_effect=_fake_resume_single),
                ):
                    buf_r = io.StringIO()
                    with contextlib.redirect_stdout(buf_r):
                        self.assertEqual(rp.main(["--resume", "--dispatch-cooldown-sec", "0", "--json"]), 0)
                    res_out = json.loads(buf_r.getvalue())
                    self.assertEqual(len(res_out["resumed"]), 2)
                    self.assertEqual(len(res_out["skipped"]), 2)

                # 3. 執行一次 --archive-superseded（3 筆成功、1 筆失敗）
                with mock.patch.object(
                    rp,
                    "archive_superseded_sessions",
                    return_value=[
                        {"cid": "sup-1", "title": "S1", "reason": "relay", "ok": True},
                        {"cid": "sup-2", "title": "S2", "reason": "relay", "ok": True},
                        {"cid": "sup-3", "title": "S3", "reason": "tag", "ok": True},
                        {"cid": "sup-4", "title": "S4", "reason": "tag", "ok": False, "error": "offline"},
                    ],
                ):
                    buf_a = io.StringIO()
                    with contextlib.redirect_stdout(buf_a):
                        self.assertEqual(rp.main(["--archive-superseded", "--json"]), 0)

                # 4. 執行兩次 --archive-after-stop：第一次實際封存，第二次 SessionStart 雙重檢查回報 already_archived=True 不得重複計數
                with mock.patch.object(
                    rp,
                    "archive_after_stop_worker",
                    side_effect=[
                        {"ok": True, "cid": "hook-1"},
                        {"ok": True, "cid": "hook-1", "already_archived": True},
                    ],
                ):
                    for _ in range(2):
                        buf_h = io.StringIO()
                        with contextlib.redirect_stdout(buf_h):
                            self.assertEqual(
                                rp.main(["--archive-after-stop", "hook-1", "--verify-child", "child-1", "--json"]),
                                0,
                            )

                # 5. 驗證預設 7.0 天 --stats --json
                buf_s7 = io.StringIO()
                with contextlib.redirect_stdout(buf_s7):
                    self.assertEqual(rp.main(["--stats", "--json"]), 0)
                s7 = json.loads(buf_s7.getvalue())
                self.assertTrue(s7["ok"])
                self.assertEqual(s7["window_days"], 7.0)
                self.assertEqual(s7["total_scans"], 2)
                self.assertEqual(s7["total_events"], 6)
                self.assertEqual(s7["paused_sessions_recovered"], 2)
                self.assertEqual(s7["superseded_parents_archived"], 1 + 3 + 1)
                self.assertEqual(s7["guardrail_saves"], 2)
                self.assertGreaterEqual(s7["scan_latency_p95_ms"], s7["scan_latency_p50_ms"])
                expected_pass_tokens = rt.estimate_avoided_discovery_tokens(len(scan_items))
                self.assertEqual(s7["estimated_discovery_tokens_avoided"], expected_pass_tokens * 3)

                # 6. 驗證 30.0 天 --stats --stats-days 30.0 --json（納入 15 天前紀錄，排除 45 天前與未來紀錄）
                buf_s30 = io.StringIO()
                with contextlib.redirect_stdout(buf_s30):
                    self.assertEqual(rp.main(["--stats", "--stats-days", "30.0", "--json"]), 0)
                s30 = json.loads(buf_s30.getvalue())
                self.assertEqual(s30["window_days"], 30.0)
                self.assertEqual(s30["total_scans"], 3)
                self.assertEqual(s30["total_events"], 7)

                # 7. 驗證人類可讀 Markdown 輸出且不含任何本機絕對路徑
                buf_md = io.StringIO()
                with contextlib.redirect_stdout(buf_md):
                    self.assertEqual(rp.main(["--stats"]), 0)
                md_out = buf_md.getvalue()
                self.assertIn("Local Operational Stats (Last 7d)", md_out)
                self.assertIn("Paused Sessions Recovered", md_out)
                self.assertIn("Superseded Parents Archived", md_out)
                self.assertIn("Guardrail Collision / Lock Saves", md_out)
                self.assertIn("Est. Multi-Turn Discovery Tokens Avoided (Modeled)", md_out)
                self.assertNotIn(tmp, md_out)

                # 8. 驗證非法 / 非有限 / 非正數 --stats-days 與衝突旗標皆回傳 exit code 2 INVALID_ARGS
                for bad_days in ("0", "-1", "-7.0", "nan", "inf", "-inf", "abc", "", "1e308"):
                    buf_bad = io.StringIO()
                    with contextlib.redirect_stdout(buf_bad):
                        rc_bad = rp.main(["--stats", "--stats-days", bad_days, "--json"])
                    self.assertEqual(rc_bad, 2, msg=f"expected exit 2 for --stats-days={bad_days!r}")
                    self.assertEqual(json.loads(buf_bad.getvalue())["error_code"], "INVALID_ARGS")

                    buf_err = io.StringIO()
                    with contextlib.redirect_stderr(buf_err):
                        rc_bad_txt = rp.main(["--stats", "--stats-days", bad_days])
                    self.assertEqual(rc_bad_txt, 2)
                    self.assertIn("INVALID_ARGS", buf_err.getvalue())

                for conflict_argv in (
                    ["--stats", "--resume", "--json"],
                    ["--stats", "--archive-superseded", "--json"],
                    ["--stats", "--archive-after-stop", "cid-1", "--json"],
                    ["--stats", "--watch", "5", "--json"],
                    ["--stats", "--since-last", "--json"],
                ):
                    buf_conf = io.StringIO()
                    with contextlib.redirect_stdout(buf_conf):
                        self.assertEqual(rp.main(conflict_argv), 2)
                    self.assertEqual(json.loads(buf_conf.getvalue())["error_code"], "INVALID_ARGS")

    def test_percentile_and_35_turn_token_model_calibration(self) -> None:
        self.assertEqual(rt._percentile_sorted([], 0.50), 0.0)
        self.assertEqual(rt._percentile_sorted([42.5], 0.95), 42.5)
        self.assertEqual(rt._percentile_sorted([10.0, 30.0], 0.50), 20.0)
        self.assertEqual(rt._percentile_sorted([10.0, 20.0, 100.0], 0.50), 20.0)
        self.assertEqual(rt._percentile_sorted([10.0, 20.0, 100.0], 0.95), 92.0)

        # 驗證 T=35 輪推估與 TECHNICAL.md 第 1 節 ~5.12M 基準一致，且極端值受 80 輪上限保護
        self.assertEqual(rt.estimate_avoided_discovery_tokens(35), 5_124_000)
        self.assertGreater(rt.estimate_avoided_discovery_tokens(0), 0)
        self.assertEqual(
            rt.estimate_avoided_discovery_tokens(9999),
            rt.estimate_avoided_discovery_tokens(rt.MAX_MODELED_TURNS_PER_PASS),
        )

    def test_concurrent_writes_preserve_integrity_and_bounds(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as tmp:
            tf = os.path.join(tmp, "concurrent.jsonl")
            base_epoch = 1798280000.0

            def _writer(i: int) -> bool:
                return rt.record_event(
                    "scan",
                    elapsed_ms=float(10 + i),
                    category_counts={"PAUSED_INTERRUPTED": 1, "DONE": 4},
                    epoch=base_epoch + i,
                    telemetry_file=tf,
                    max_events=40,
                )

            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(_writer, range(80)))

            self.assertGreaterEqual(sum(1 for ok in outcomes if ok), 40)
            self.assertEqual(stat.S_IMODE(os.lstat(tf).st_mode), 0o600)
            with open(tf, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
            self.assertLessEqual(len(lines), 40)
            for ln in lines:
                parsed = rt.parse_telemetry_event(ln)
                self.assertIsNotNone(parsed)

    def test_standalone_install_copies_radar_telemetry(self) -> None:
        repo_root = os.path.dirname(SCRIPT_DIR)
        install_sh = os.path.join(SCRIPT_DIR, "install.sh")
        with tempfile.TemporaryDirectory() as tmp_home:
            env = {
                **os.environ,
                "HOME": tmp_home,
                "USERPROFILE": tmp_home,
            }
            proc_inst = subprocess.run(
                ["/bin/sh", install_sh, "--standalone"],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Installed standalone resume-paused skill", proc_inst.stdout)
            installed_scripts = os.path.join(tmp_home, ".gemini", "config", "skills", "resume-paused", "scripts")
            self.assertTrue(os.path.isfile(os.path.join(installed_scripts, "radar_telemetry.py")))
            installed_rp = os.path.join(installed_scripts, "resume_paused.py")

            proc_stats = subprocess.run(
                [sys.executable, installed_rp, "--stats", "--json"],
                cwd=tmp_home,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc_stats.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["total_scans"], 0)

    def test_concurrent_archival_workers_deduplicate_transition_and_recovery(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        import threading
        import time

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            tf = os.path.join(tmp, "telemetry.jsonl")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)

            now = 1798280000.0
            t_rel = now - 120.0
            parent_cid = "parent-secret-race-001"
            child_cid = "child-secret-race-001"
            skey = rp.session_key_for_cid(parent_cid)
            with open(os.path.join(anc, ".relays", f"relay-{skey}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {"source_cid": parent_cid, "spawned_cid": child_cid, "created_at": t_rel},
                    f,
                )

            # 1. 重現 Stop + SessionStart 並發競爭：UpdateConversation 延遲切換狀態，驗證僅唯一 worker 完成轉換並計數 1 次
            state_guard = threading.Lock()
            archived_flag = {"val": False, "updates": 0}

            def stateful_slow_rpc(method: str, payload: dict, **kwargs: object) -> dict:
                cid_arg = payload.get("conversationId")
                if method == "GetConversation":
                    if cid_arg == child_cid:
                        return {"conversation": {"id": child_cid, "annotations": {"archived": False}}}
                    with state_guard:
                        is_arch = archived_flag["val"]
                    return {
                        "conversation": {
                            "id": cid_arg,
                            "annotations": {"archived": is_arch},
                            "state": {"runState": "RUN_STATE_IDLE"},
                        }
                    }
                if method == "UpdateConversation":
                    time.sleep(0.06)
                    with state_guard:
                        archived_flag["val"] = True
                        archived_flag["updates"] += 1
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": True}}}
                raise AssertionError(f"unexpected RPC {method}")

            start_barrier = threading.Barrier(4)

            def _run_worker(_idx: int) -> dict:
                start_barrier.wait(timeout=5.0)
                res = rp.archive_after_stop_worker(
                    parent_cid,
                    child_cid,
                    brain_root=brain,
                    anchor_root=anc,
                    now_epoch=now,
                )
                rt.record_from_archive_after_stop(
                    res,
                    12.5,
                    telemetry_file=tf,
                    now_epoch=now + _idx,
                )
                return res

            with mock.patch.object(rp, "call_conversation_rpc", side_effect=stateful_slow_rpc):
                with ThreadPoolExecutor(max_workers=4) as pool:
                    worker_results = list(pool.map(_run_worker, range(4)))

            self.assertEqual(archived_flag["updates"], 1)
            transition_winners = [
                r for r in worker_results if r.get("ok") and not r.get("already_archived")
            ]
            already_followers = [
                r for r in worker_results if r.get("ok") and r.get("already_archived") is True
            ]
            self.assertEqual(len(transition_winners), 1)
            self.assertEqual(len(already_followers), 3)

            summary = rt.summarize_telemetry(tf, days=7.0, now_epoch=now + 10.0)
            self.assertEqual(summary["action_counts"]["archive_after_stop"], 4)
            self.assertEqual(summary["superseded_parents_archived"], 1)

            # 驗證鎖檔與指標檔皆維持零個資（不含原始 parent_cid / child_cid）且權限為 0o600
            lock_dir = os.path.join(anc, ".radar-locks")
            lock_files = os.listdir(lock_dir)
            self.assertEqual(len(lock_files), 1)
            lock_fp = os.path.join(lock_dir, lock_files[0])
            self.assertEqual(stat.S_IMODE(os.lstat(lock_fp).st_mode), 0o600)
            with open(lock_fp, "r", encoding="utf-8") as lf:
                lock_raw = lf.read()
            self.assertNotIn(parent_cid, lock_raw)
            self.assertNotIn(child_cid, lock_raw)
            self.assertNotIn(parent_cid, lock_files[0])

            # 驗證鎖檔若遭置換為符號連結，ParentArchiveLock 必須 fail-closed 拒絕封存亦不覆寫受害檔
            sym_parent = "parent-sym-race-003"
            sym_skey = rp.session_key_for_cid(sym_parent)
            with open(os.path.join(anc, ".relays", f"relay-{sym_skey}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {"source_cid": sym_parent, "spawned_cid": child_cid, "created_at": t_rel},
                    f,
                )
            victim_fp = os.path.join(tmp, "lock-victim.txt")
            with open(victim_fp, "w", encoding="utf-8") as vf:
                vf.write("UNTOUCHED\n")
            sym_lock_fp = os.path.join(lock_dir, f"archive-{rp.rg._lock_key_for_cid(sym_parent)}.lock")
            os.symlink(victim_fp, sym_lock_fp)
            with mock.patch.object(rp, "call_conversation_rpc", side_effect=stateful_slow_rpc):
                res_sym = rp.archive_after_stop_worker(
                    sym_parent,
                    child_cid,
                    brain_root=brain,
                    anchor_root=anc,
                    now_epoch=now,
                )
            self.assertFalse(res_sym["ok"])
            self.assertEqual(res_sym["reason"], "UNSAFE_ARCHIVE_LOCK")
            with open(victim_fp, "r", encoding="utf-8") as vf:
                self.assertEqual(vf.read(), "UNTOUCHED\n")

            # 2. 若第一個 worker 的 UpdateConversation 暫時失敗，不得誤寫轉換收據，後續並發 worker 必須能接手完成唯一一次封存
            retry_parent = "parent-retry-race-002"
            retry_child = "child-retry-race-002"
            retry_skey = rp.session_key_for_cid(retry_parent)
            with open(os.path.join(anc, ".relays", f"relay-{retry_skey}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {"source_cid": retry_parent, "spawned_cid": retry_child, "created_at": t_rel},
                    f,
                )
            attempt_box = {"n": 0, "archived": False}

            def flaky_once_rpc(method: str, payload: dict, **kwargs: object) -> dict:
                cid_arg = payload.get("conversationId")
                if method == "GetConversation":
                    is_arch = attempt_box["archived"] if cid_arg == retry_parent else False
                    return {
                        "conversation": {
                            "id": cid_arg,
                            "annotations": {"archived": is_arch},
                            "state": {"runState": "RUN_STATE_IDLE"},
                        }
                    }
                if method == "UpdateConversation":
                    attempt_box["n"] += 1
                    if attempt_box["n"] == 1:
                        raise rp.LoopbackRpcError("TRANSIENT_503", "synthetic transient error")
                    attempt_box["archived"] = True
                    return {"conversation": {"id": cid_arg, "annotations": {"archived": True}}}
                raise AssertionError(f"unexpected RPC {method}")

            with mock.patch.object(rp, "call_conversation_rpc", side_effect=flaky_once_rpc):
                r1 = rp.archive_after_stop_worker(
                    retry_parent, retry_child, brain_root=brain, anchor_root=anc, now_epoch=now
                )
                r2 = rp.archive_after_stop_worker(
                    retry_parent, retry_child, brain_root=brain, anchor_root=anc, now_epoch=now
                )
            self.assertFalse(r1["ok"])
            self.assertEqual(r2, {"ok": True, "cid": retry_parent, "archived": True, "dry_run": False})

    def test_concurrent_archival_subprocesses_over_loopback_count_parent_once(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        import time

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            tf = os.path.join(tmp, "subproc-telemetry.jsonl")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(brain, exist_ok=True)

            now = time.time()
            parent_cid = "subproc-parent-secret-777"
            child_cid = "subproc-child-secret-888"
            skey = rp.session_key_for_cid(parent_cid)
            with open(os.path.join(anc, ".relays", f"relay-{skey}.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {"source_cid": parent_cid, "spawned_cid": child_cid, "created_at": now - 30.0},
                    f,
                )

            srv_lock = threading.Lock()
            srv_state = {"archived": False, "update_calls": 0}

            class _FakeLsHandler(BaseHTTPRequestHandler):
                def log_message(self, fmt: str, *args: object) -> None:
                    return

                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length") or "0")
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                    cid_arg = body.get("conversationId", "")
                    if self.path.endswith("/GetConversation"):
                        with srv_lock:
                            is_arch = srv_state["archived"] if cid_arg == parent_cid else False
                        resp_obj = {
                            "conversation": {
                                "id": cid_arg,
                                "annotations": {"archived": is_arch},
                                "state": {"runState": "RUN_STATE_IDLE"},
                            }
                        }
                    elif self.path.endswith("/UpdateConversation"):
                        # 刻意拉開 TOCTOU 視窗，確保未加跨行程鎖時兩個子行程都會讀到 archived=False
                        time.sleep(0.08)
                        with srv_lock:
                            srv_state["archived"] = True
                            srv_state["update_calls"] += 1
                        resp_obj = {
                            "conversation": {
                                "id": cid_arg,
                                "annotations": {"archived": True},
                            }
                        }
                    else:
                        self.send_response(404)
                        self.end_headers()
                        return
                    raw = json.dumps(resp_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeLsHandler)
            port = server.server_address[1]
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
            try:
                rp_script = os.path.join(SCRIPT_DIR, "resume_paused.py")
                env = {
                    **os.environ,
                    "ANTIGRAVITY_LS_ADDRESS": f"http://127.0.0.1:{port}",
                    "ANTIGRAVITY_CSRF_TOKEN": "synthetic-csrf-token",
                    "COMPACTION_GUARD_ANCHOR_ROOT": anc,
                    "ANTIGRAVITY_BRAIN_ROOT": brain,
                    rt.ENV_TELEMETRY_FILE: tf,
                    rt.ENV_NO_TELEMETRY: "0",
                }
                env.pop("AGY_SESSION_RADAR_LOCK_DIR", None)
                cmd = [
                    sys.executable,
                    rp_script,
                    "--archive-after-stop",
                    parent_cid,
                    "--verify-child",
                    child_cid,
                    "--json",
                ]
                p1 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
                p2 = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
                out1, err1 = p1.communicate(timeout=15)
                out2, err2 = p2.communicate(timeout=15)
            finally:
                server.shutdown()
                server.server_close()

            self.assertEqual(p1.returncode, 0, msg=err1)
            self.assertEqual(p2.returncode, 0, msg=err2)
            j1 = json.loads(out1)
            j2 = json.loads(out2)
            self.assertEqual(srv_state["update_calls"], 1)
            flags = sorted([bool(j1.get("already_archived")), bool(j2.get("already_archived"))])
            self.assertEqual(flags, [False, True])

            summary = rt.summarize_telemetry(tf, days=7.0)
            self.assertEqual(summary["action_counts"]["archive_after_stop"], 2)
            self.assertEqual(summary["superseded_parents_archived"], 1)
            with open(tf, "r", encoding="utf-8") as f:
                raw_tf = f.read()
            self.assertNotIn(parent_cid, raw_tf)
            self.assertNotIn(child_cid, raw_tf)
            self.assertNotIn("synthetic-csrf-token", raw_tf)


if __name__ == "__main__":
    unittest.main()
