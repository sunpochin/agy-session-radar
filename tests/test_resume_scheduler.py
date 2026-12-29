#!/usr/bin/env python3
"""
檔案用途：驗證 radar_scheduler.py 與 resume_paused.py 的確定性優先序排序、--max-resume 上限、--max-workers 夾限與 --stagger-ms 單調節流。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import radar_scheduler as rs  # noqa: E402
import resume_paused as rp  # noqa: E402


def _make_item(
    cid: str,
    category: str,
    *,
    update_epoch: float = 1000.0,
    workspace_path: str = "",
    project_name: str = "example-proj",
    title: str = "Synthetic Session",
) -> rp.SessionAuditItem:
    return rp.SessionAuditItem(
        cid=cid,
        title=f"{title} ({cid})",
        project_id="proj-example",
        project_name=project_name,
        workspace_path=workspace_path,
        run_state="RUN_STATE_IDLE",
        category=category,
        reason=f"synthetic-{category.lower()}",
        update_epoch=update_epoch,
        step_count=3,
    )


class ResumeSchedulerTests(unittest.TestCase):
    def test_priority_ordering_and_tie_breakers_are_permutation_invariant(self) -> None:
        items = [
            _make_item("cid-gate-b", "BLOCKED_GATE", update_epoch=500.0),
            _make_item("cid-gate-a", "BLOCKED_GATE", update_epoch=500.0),
            _make_item("cid-wait-old", "WAITING_USER", update_epoch=300.0),
            _make_item("cid-wait-new", "WAITING_USER", update_epoch=400.0),
            _make_item("cid-unst-b", "PAUSED_UNSTARTED", update_epoch=200.0),
            _make_item("cid-unst-a", "PAUSED_UNSTARTED", update_epoch=200.0),
            _make_item("cid-unst-newer", "PAUSED_UNSTARTED", update_epoch=250.0),
            _make_item("cid-intr-old", "PAUSED_INTERRUPTED", update_epoch=100.0),
            _make_item("cid-intr-new", "PAUSED_INTERRUPTED", update_epoch=900.0),
            _make_item("cid-relay-b", "PAUSED_PENDING_RELAY", update_epoch=50.0),
            _make_item("cid-relay-a", "PAUSED_PENDING_RELAY", update_epoch=50.0),
            _make_item("cid-relay-newest", "PAUSED_PENDING_RELAY", update_epoch=60.0),
        ]
        expected = [
            "cid-relay-newest",
            "cid-relay-a",
            "cid-relay-b",
            "cid-intr-new",
            "cid-intr-old",
            "cid-unst-newer",
            "cid-unst-a",
            "cid-unst-b",
            "cid-wait-new",
            "cid-wait-old",
            "cid-gate-a",
            "cid-gate-b",
        ]

        rng = random.Random(24)
        for _ in range(15):
            shuffled = list(items)
            rng.shuffle(shuffled)
            ordered = rs.order_resume_targets(shuffled)
            self.assertEqual([it.cid for it in ordered], expected)

        # select_targets 在 bulk（含 --include-waiting）與顯式 --cid 模式皆維持一致優先序
        bulk_opt_in = rp.select_targets(items, cid_filters=[], include_waiting=True)
        self.assertEqual([it.cid for it in bulk_opt_in], expected[:-2])

        explicit_all = rp.select_targets(
            items,
            cid_filters=["cid-gate-b", "cid-unst-a", "cid-relay-b", "cid-wait-old", "cid-intr-old"],
            include_waiting=False,
        )
        self.assertEqual(
            [it.cid for it in explicit_all],
            ["cid-relay-b", "cid-intr-old", "cid-unst-a", "cid-wait-old", "cid-gate-b"],
        )

    def test_non_finite_and_bool_update_epoch_do_not_break_total_order(self) -> None:
        bad_nan = _make_item("cid-nan", "PAUSED_INTERRUPTED", update_epoch=float("nan"))
        bad_inf = _make_item("cid-inf", "PAUSED_INTERRUPTED", update_epoch=float("inf"))
        bad_bool = _make_item("cid-bool", "PAUSED_INTERRUPTED", update_epoch=1.0)
        bad_bool.update_epoch = True  # type: ignore[assignment]
        valid = _make_item("cid-valid", "PAUSED_INTERRUPTED", update_epoch=123.0)

        ordered = rs.order_resume_targets([bad_nan, bad_inf, bad_bool, valid])
        self.assertEqual([it.cid for it in ordered], ["cid-valid", "cid-bool", "cid-inf", "cid-nan"])

    def test_max_resume_cap_and_post_collision_ordering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_running = os.path.join(tmp, "ws-running")
            ws_shared = os.path.join(tmp, "ws-shared")
            ws_clean_1 = os.path.join(tmp, "ws-clean-1")
            ws_clean_2 = os.path.join(tmp, "ws-clean-2")
            ws_clean_3 = os.path.join(tmp, "ws-clean-3")
            for p in (ws_running, ws_shared, ws_clean_1, ws_clean_2, ws_clean_3):
                os.makedirs(p, exist_ok=True)

            # 1. 最高優先序的 relay-conflict 被 RUNNING worktree 擋下時，不應消耗 --max-resume 2 的有效名額
            items = [
                _make_item("run-occupant", "RUNNING", update_epoch=999.0, workspace_path=ws_running),
                _make_item("relay-conflict", "PAUSED_PENDING_RELAY", update_epoch=900.0, workspace_path=ws_running),
                _make_item("unst-old", "PAUSED_UNSTARTED", update_epoch=100.0, workspace_path=ws_clean_3),
                _make_item("intr-top", "PAUSED_INTERRUPTED", update_epoch=500.0, workspace_path=ws_clean_1),
                _make_item("unst-new", "PAUSED_UNSTARTED", update_epoch=300.0, workspace_path=ws_clean_2),
            ]
            with mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 5, "superseded_skipped": 0})):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = rp.main(["--resume", "--dry-run", "--max-resume", "2", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual([r["source_cid"] for r in payload["resumed"]], ["intr-top", "unst-new"])
            skipped_by_cid = {s["cid"]: s["skipped_reason"] for s in payload["skipped"]}
            self.assertEqual(
                skipped_by_cid,
                {
                    "relay-conflict": "CONFLICT_RUNNING_WORKTREE",
                    "unst-old": "MAX_RESUME_CAP",
                },
            )

            # 2. 兩筆共用同一 worktree 的待續跑對話，不可因 --max-resume 1 先截斷而繞過 CONFLICT_SHARED_WORKTREE
            shared_items = [
                _make_item("shared-1", "PAUSED_PENDING_RELAY", update_epoch=800.0, workspace_path=ws_shared),
                _make_item("shared-2", "PAUSED_INTERRUPTED", update_epoch=700.0, workspace_path=ws_shared),
            ]
            with mock.patch.object(
                rp, "audit_sessions", return_value=(shared_items, {"listed": 2, "superseded_skipped": 0})
            ):
                buf_sh = io.StringIO()
                with contextlib.redirect_stdout(buf_sh):
                    rc_sh = rp.main(["--resume", "--dry-run", "--max-resume", "1", "--json"])
            self.assertEqual(rc_sh, 0)
            payload_sh = json.loads(buf_sh.getvalue())
            self.assertEqual(payload_sh["resumed"], [])
            self.assertEqual(
                {s["skipped_reason"] for s in payload_sh["skipped"]},
                {"CONFLICT_SHARED_WORKTREE"},
            )

            # 3. --max-resume 0 代表無上限，全數放行且無 MAX_RESUME_CAP
            clean_only = [it for it in items if it.workspace_path != ws_running]
            kept_zero, skipped_zero = rs.apply_max_resume_cap(clean_only, 0)
            self.assertEqual([it.cid for it in kept_zero], ["intr-top", "unst-new", "unst-old"])
            self.assertEqual(skipped_zero, [])

    def test_invalid_cli_and_api_arguments_return_exit_code_2_invalid_args(self) -> None:
        bad_argvs = [
            ["--resume", "--max-resume", "-1"],
            ["--resume", "--max-resume", "-99"],
            ["--resume", "--max-resume", "nan"],
            ["--resume", "--max-resume", "inf"],
            ["--resume", "--max-resume", "1.5"],
            ["--resume", "--max-resume", "abc"],
            ["--resume", "--stagger-ms", "-0.1"],
            ["--resume", "--stagger-ms", "-50"],
            ["--resume", "--stagger-ms", "nan"],
            ["--resume", "--stagger-ms", "inf"],
            ["--resume", "--stagger-ms=-inf"],
            ["--resume", "--stagger-ms", "300000.1"],
            ["--resume", "--stagger-ms", "1e14"],
            ["--resume", "--stagger-ms", "1e300"],
            ["--resume", "--stagger-ms", "abc"],
            ["--resume", "--max-workers", "nan"],
            ["--resume", "--max-workers", "2.5"],
            ["--resume", "--max-workers", "abc"],
        ]
        # 不應觸發任何本機 RPC 呼叫即可在參數解析層立即以 exit code 2 攔截
        with mock.patch.object(rp, "audit_sessions", side_effect=AssertionError("RPC should not run on INVALID_ARGS")):
            for argv in bad_argvs:
                buf_json = io.StringIO()
                with contextlib.redirect_stdout(buf_json):
                    rc_json = rp.main([*argv, "--json"])
                self.assertEqual(rc_json, 2, msg=f"expected exit 2 for {argv}")
                err_obj = json.loads(buf_json.getvalue())
                self.assertFalse(err_obj["ok"])
                self.assertEqual(err_obj["error_code"], "INVALID_ARGS")

                buf_err = io.StringIO()
                with contextlib.redirect_stderr(buf_err):
                    rc_text = rp.main(argv)
                self.assertEqual(rc_text, 2, msg=f"expected text exit 2 for {argv}")
                self.assertIn("INVALID_ARGS", buf_err.getvalue())

        # 邊界上限值（300000 ms）必須可通過驗證並正規化
        self.assertEqual(rs.parse_schedule_config(stagger_ms=rs.MAX_STAGGER_MS).stagger_ms, rs.MAX_STAGGER_MS)
        self.assertEqual(rs.parse_schedule_config(stagger_ms=0).stagger_ms, 0.0)
        self.assertEqual(rs.parse_schedule_config(stagger_ms=-0.0).stagger_ms, 0.0)

        # Python API 亦須拒絕 bool 型別混充 int/float
        for bad_bool in (True, False):
            with self.assertRaises(rs.ScheduleConfigError):
                rs.parse_schedule_config(max_resume=bad_bool)
            with self.assertRaises(rs.ScheduleConfigError):
                rs.parse_schedule_config(max_workers=bad_bool)
            with self.assertRaises(rs.ScheduleConfigError):
                rs.parse_schedule_config(stagger_ms=bad_bool)

    def test_max_workers_clamping_bounds_concurrency(self) -> None:
        self.assertEqual(rs.clamp_max_workers(-10), 1)
        self.assertEqual(rs.clamp_max_workers(0), 1)
        self.assertEqual(rs.clamp_max_workers(1), 1)
        self.assertEqual(rs.clamp_max_workers(6), 6)
        self.assertEqual(rs.clamp_max_workers(16), 16)
        self.assertEqual(rs.clamp_max_workers(99), 16)

        targets = [_make_item(f"work-{i:02d}", "PAUSED_INTERRUPTED", update_epoch=float(100 - i)) for i in range(24)]

        def _measure_peak(raw_workers: int) -> int:
            lock = threading.Lock()
            active = 0
            peak = 0

            def _task(it: rp.SessionAuditItem) -> dict:
                nonlocal active, peak
                with lock:
                    active += 1
                    if active > peak:
                        peak = active
                time.sleep(0.015)
                with lock:
                    active -= 1
                return {"ok": True, "source_cid": it.cid, "spawned_cid": f"sp-{it.cid}", "project": "example", "via": "test"}

            results, skipped = rs.execute_scheduled_dispatches(
                targets,
                _task,
                max_workers=raw_workers,
                stagger_ms=0.0,
                dry_run=False,
            )
            self.assertEqual(skipped, [])
            self.assertEqual([r["source_cid"] for r in results], [t.cid for t in targets])
            return peak

        # 傳入 0 應夾限為單執行緒串行（峰值 == 1）；傳入 64 應夾限不超過 16
        self.assertEqual(_measure_peak(0), 1)
        peak_high = _measure_peak(64)
        self.assertGreater(peak_high, 1)
        self.assertLessEqual(peak_high, 16)

    def test_stagger_ms_monotonic_pacing_and_zero_sleep_on_dry_run(self) -> None:
        targets = [_make_item(f"pace-{i:02d}", "PAUSED_UNSTARTED", update_epoch=float(50 - i)) for i in range(4)]

        # 1. 使用模擬單調時鐘驗證精準補償與零初始延遲（max_workers=1 下模擬單調時鐘完全確定性）
        fake_now = [100.0]
        slept_durations = []
        launch_timestamps = []

        def _fake_clock() -> float:
            return fake_now[0]

        def _fake_sleep(sec: float) -> None:
            slept_durations.append(round(sec, 6))
            fake_now[0] += sec

        def _paced_task(it: rp.SessionAuditItem) -> dict:
            launch_timestamps.append(round(fake_now[0], 6))
            # 模擬第 1 筆耗時 0.03s（下一筆僅需補睡 0.07s），第 2 筆耗時 0.15s（超過 0.10s 間隔故下一筆 0 睡眠）
            if it.cid == "pace-00":
                fake_now[0] += 0.03
            elif it.cid == "pace-01":
                fake_now[0] += 0.15
            return {"ok": True, "source_cid": it.cid, "spawned_cid": f"sp-{it.cid}", "project": "example", "via": "test"}

        results, _ = rs.execute_scheduled_dispatches(
            targets,
            _paced_task,
            max_workers=1,
            stagger_ms=100.0,
            dry_run=False,
            clock_fn=_fake_clock,
            sleep_fn=_fake_sleep,
        )
        self.assertEqual([r["source_cid"] for r in results], [t.cid for t in targets])
        self.assertEqual(launch_timestamps, [100.0, 100.1, 100.25, 100.35])
        # pace-00 為首筆不睡、pace-02 已耗時 0.15s >= 0.10s 不睡，僅 pace-01 (0.07s) 與 pace-03 (0.10s) 觸發 sleep
        self.assertEqual(slept_durations, [0.07, 0.1])

        # 2. 多執行緒跨波次飽和測試：以協調器 submit 時戳驗證節流，避免 CI 高負載下 worker 排程喚醒抖動造成誤判
        wave_targets = [_make_item(f"wave-{i:02d}", "PAUSED_INTERRUPTED", update_epoch=float(90 - i)) for i in range(4)]
        barrier = threading.Barrier(2)
        submit_events = []
        orig_submit = rs.ThreadPoolExecutor.submit

        def _spy_submit(pool_self: object, fn: object, *args: object, **kwargs: object) -> object:
            # _run_with_slot 接收單一位置參數 item
            if args and hasattr(args[0], "cid"):
                submit_events.append((args[0].cid, time.monotonic()))
            return orig_submit(pool_self, fn, *args, **kwargs)

        def _wave_task(it: rp.SessionAuditItem) -> dict:
            if it.cid in ("wave-00", "wave-01"):
                barrier.wait(timeout=2.0)
                time.sleep(0.06)
            return {"ok": True, "source_cid": it.cid, "spawned_cid": f"sp-{it.cid}", "project": "example", "via": "test"}

        with mock.patch.object(rs.ThreadPoolExecutor, "submit", _spy_submit):
            rs.execute_scheduled_dispatches(
                wave_targets,
                _wave_task,
                max_workers=2,
                stagger_ms=45.0,
                dry_run=False,
            )
        self.assertEqual([cid for cid, _ in submit_events], ["wave-00", "wave-01", "wave-02", "wave-03"])
        for idx in range(1, len(submit_events)):
            delta_ms = (submit_events[idx][1] - submit_events[idx - 1][1]) * 1000.0
            self.assertGreaterEqual(delta_ms, 40.0, msg=f"submit {idx} delta too small: {delta_ms:.2f}ms")

        # 3. --dry-run 期間不論 stagger-ms 設多大，sleep 呼叫次數必須嚴格為 0
        with (
            mock.patch.object(rp, "audit_sessions", return_value=(targets, {"listed": 4, "superseded_skipped": 0})),
            mock.patch("time.sleep") as m_sleep,
        ):
            buf_dry = io.StringIO()
            with contextlib.redirect_stdout(buf_dry):
                rc_dry = rp.main(["--resume", "--dry-run", "--stagger-ms", "5000", "--json"])
        self.assertEqual(rc_dry, 0)
        m_sleep.assert_not_called()
        dry_payload = json.loads(buf_dry.getvalue())
        self.assertEqual(len(dry_payload["resumed"]), 4)

    def test_dispatch_handles_skipped_outcomes_exceptions_and_markdown_cap_output(self) -> None:
        targets = [
            _make_item("disp-ok", "PAUSED_PENDING_RELAY", update_epoch=300.0),
            _make_item("disp-skip", "PAUSED_INTERRUPTED", update_epoch=200.0),
            _make_item("disp-boom", "PAUSED_UNSTARTED", update_epoch=100.0),
        ]

        def _mixed_dispatch(it: rp.SessionAuditItem) -> dict:
            if it.cid == "disp-skip":
                return {
                    "_skipped": True,
                    "cid": it.cid,
                    "title": it.title,
                    "project": it.project_name,
                    "workspace_path": it.workspace_path,
                    "category": it.category,
                    "skipped_reason": "ALREADY_DISPATCHING",
                    "reason": "synthetic lock contention",
                }
            if it.cid == "disp-boom":
                raise RuntimeError("synthetic worker failure")
            return {
                "ok": True,
                "source_cid": it.cid,
                "spawned_cid": "sp-ok",
                "spawned_title": it.title,
                "project": it.project_name,
                "via": "native-rpc",
            }

        results, lock_skipped = rs.execute_scheduled_dispatches(targets, _mixed_dispatch, max_workers=2)
        self.assertEqual([r["source_cid"] for r in results], ["disp-ok", "disp-boom"])
        self.assertTrue(results[0]["ok"])
        self.assertFalse(results[1]["ok"])
        self.assertIn("synthetic worker failure", results[1]["error"])
        self.assertEqual(len(lock_skipped), 1)
        self.assertNotIn("_skipped", lock_skipped[0])
        self.assertEqual(lock_skipped[0]["skipped_reason"], "ALREADY_DISPATCHING")

        # Markdown CLI 輸出亦須清楚列出 MAX_RESUME_CAP 略過項目
        with mock.patch.object(rp, "audit_sessions", return_value=(targets, {"listed": 3, "superseded_skipped": 0})):
            buf_md = io.StringIO()
            with contextlib.redirect_stdout(buf_md):
                rc_md = rp.main(["--resume", "--dry-run", "--max-resume", "1"])
        self.assertEqual(rc_md, 0)
        md_out = buf_md.getvalue()
        self.assertIn("DRY-RUN Resumed 1 Session(s)", md_out)
        self.assertIn("Skipped by Guardrails (2)", md_out)
        self.assertIn("[`MAX_RESUME_CAP`]", md_out)

    def test_install_standalone_copies_radar_scheduler_and_runs_cleanly(self) -> None:
        repo_root = os.path.dirname(SCRIPT_DIR)
        install_sh = os.path.join(SCRIPT_DIR, "install.sh")
        with tempfile.TemporaryDirectory() as fake_home:
            env = dict(os.environ, HOME=fake_home)
            proc = subprocess.run(
                ["/bin/sh", install_sh, "--standalone"],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Installed standalone resume-paused skill", proc.stdout)
            installed_scripts = os.path.join(fake_home, ".gemini", "config", "skills", "resume-paused", "scripts")
            installed_scheduler = os.path.join(installed_scripts, "radar_scheduler.py")
            installed_main = os.path.join(installed_scripts, "resume_paused.py")
            self.assertTrue(os.path.isfile(installed_scheduler))
            self.assertTrue(os.access(installed_scheduler, os.X_OK))

            # 獨立安裝目錄必須能直接匯入 radar_scheduler 並執行參數驗證
            check_proc = subprocess.run(
                [sys.executable, installed_main, "--resume", "--max-resume", "-1", "--json"],
                cwd=fake_home,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(check_proc.returncode, 2)
            self.assertEqual(json.loads(check_proc.stdout)["error_code"], "INVALID_ARGS")


    def test_none_attributes_serialize_as_empty_strings(self) -> None:
        from types import SimpleNamespace

        items = [
            SimpleNamespace(cid="ok-1", title="Top", project_name="p", workspace_path="/tmp/a", category="PAUSED_PENDING_RELAY", update_epoch=2.0),
            SimpleNamespace(cid=None, title=None, project_name=None, workspace_path=None, category=None, update_epoch=None),
        ]
        kept, skipped = rs.apply_max_resume_cap(items, 1)
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(skipped), 1)
        for field in ("cid", "title", "project", "workspace_path", "category"):
            self.assertEqual(skipped[0][field], "")

        def _boom(_it: object) -> dict:
            raise RuntimeError("boom")

        results, _ = rs.execute_scheduled_dispatches([items[1]], _boom, max_workers=1)
        self.assertEqual(results[0]["source_cid"], "")
        self.assertEqual(results[0]["title"], "")
        self.assertEqual(results[0]["project"], "")

    def test_symlink_invocation_resolves_real_scripts_dir_under_safepath(self) -> None:
        real_main = os.path.join(SCRIPT_DIR, "resume_paused.py")
        with tempfile.TemporaryDirectory() as link_dir:
            link_path = os.path.join(link_dir, "resume-paused")
            os.symlink(real_main, link_path)
            env = dict(os.environ, PYTHONSAFEPATH="1")
            # Python 3.9/3.10 尚無 -P，退回 -I 同樣會移除腳本目錄避免隱含 sys.path[0]
            safepath_flag = "-P" if sys.version_info >= (3, 11) else "-I"
            proc = subprocess.run(
                [sys.executable, safepath_flag, link_path, "--resume", "--stagger-ms", "1e14", "--json"],
                cwd=link_dir,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, msg=proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["error_code"], "INVALID_ARGS")


    def test_stalled_loop_does_not_consume_max_resume_quota(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_stalled = os.path.join(tmp, "ws-stalled")
            ws_healthy_1 = os.path.join(tmp, "ws-healthy-1")
            ws_healthy_2 = os.path.join(tmp, "ws-healthy-2")
            for p in (ws_stalled, ws_healthy_1, ws_healthy_2):
                os.makedirs(p, exist_ok=True)

            stalled = _make_item("stalled-top", "PAUSED_PENDING_RELAY", update_epoch=999.0, workspace_path=ws_stalled)
            stalled.retry_depth = 3
            stalled.stalled_loop = True
            healthy_1 = _make_item("healthy-1", "PAUSED_INTERRUPTED", update_epoch=500.0, workspace_path=ws_healthy_1)
            healthy_2 = _make_item("healthy-2", "PAUSED_UNSTARTED", update_epoch=100.0, workspace_path=ws_healthy_2)

            items = [stalled, healthy_1, healthy_2]
            with mock.patch.object(rp, "audit_sessions", return_value=(items, {"listed": 3, "superseded_skipped": 0})):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = rp.main(["--resume", "--dry-run", "--max-retries", "3", "--max-resume", "1", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual([r["source_cid"] for r in payload["resumed"]], ["healthy-1"])
            skipped_by_cid = {s["cid"]: s["skipped_reason"] for s in payload["skipped"]}
            self.assertEqual(
                skipped_by_cid,
                {
                    "stalled-top": "RETRY_BUDGET_EXCEEDED",
                    "healthy-2": "MAX_RESUME_CAP",
                },
            )


if __name__ == "__main__":
    unittest.main()
