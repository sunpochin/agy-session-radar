#!/usr/bin/env python3
"""
檔案用途：驗證自動續跑重試預算（Retry Budget）與 STALLED_LOOP 斷路器（radar_circuit_breaker.py）。
涵蓋三源家譜回溯（.relays / .bindings / resumed-from:<cid>）、真人 USER_EXPLICIT 介入重置、
自動接力預設種子提示詞辨識、健康交棒免誤傷、圖循環與毀損資料防禦、CLI 參數驗證、
批次 --resume 攔截、--cid + --allow-stalled-loop 單點覆寫與 standalone 安裝完整性。
所有對話 ID、路徑與內容皆為合成測試資料。
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import radar_circuit_breaker as rcb  # noqa: E402
import resume_paused as rp  # noqa: E402


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_json(path: str, payload: object, *, allow_nan: bool = False) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, allow_nan=allow_nan)


def _write_transcript(brain_root: str, cid: str, events: list) -> None:
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    os.makedirs(log_dir, exist_ok=True)
    with open(os.path.join(log_dir, "transcript.jsonl"), "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")


class RetryCircuitBreakerTests(unittest.TestCase):
    def test_validate_max_retries_cli_and_api_boundaries(self) -> None:
        self.assertEqual(rcb.validate_max_retries(0), 0)
        self.assertEqual(rcb.validate_max_retries("0"), 0)
        self.assertEqual(rcb.validate_max_retries(3), 3)
        self.assertEqual(rcb.validate_max_retries(" 4 "), 4)
        self.assertEqual(rcb.validate_max_retries("+2"), 2)
        self.assertEqual(rcb.validate_max_retries(5.0), 5)

        for invalid in (
            -1,
            "-1",
            "-99",
            float("nan"),
            float("inf"),
            float("-inf"),
            "nan",
            "NaN",
            "inf",
            "-inf",
            "Infinity",
            1.5,
            "1.5",
            "abc",
            "",
            "   ",
            True,
            False,
            None,
        ):
            with self.assertRaises(rcb.InvalidMaxRetriesError, msg=f"should reject {invalid!r}"):
                rcb.validate_max_retries(invalid)

        # CLI 必須在發出任何 RPC 前以 exit code 2 (INVALID_ARGS) 乾淨拒絕負數與非有限值
        with mock.patch.object(rp, "audit_sessions") as m_audit:
            for bad_arg in ("-1", "nan", "inf", "-inf", "2.5", "bad"):
                out_json = io.StringIO()
                with contextlib.redirect_stdout(out_json):
                    rc_j = rp.main(["--scan", "--json", "--max-retries", bad_arg])
                self.assertEqual(rc_j, 2)
                payload = json.loads(out_json.getvalue())
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error_code"], "INVALID_ARGS")

                err_txt = io.StringIO()
                with contextlib.redirect_stderr(err_txt):
                    rc_t = rp.main(["--resume", "--max-retries", bad_arg])
                self.assertEqual(rc_t, 2)
                self.assertIn("INVALID_ARGS", err_txt.getvalue())
            m_audit.assert_not_called()

    def test_lineage_walk_across_relays_bindings_tags_and_archived_ancestors(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        base = now - 3600

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            cfg = os.path.join(tmp, "config")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)

            convs = []

            # A. 純 .relays 鏈（g0..g2 皆已封存且甚至將 g0 從 ListConversations 省略，測試磁碟回溯）
            for idx in range(4):
                cid = f"rel-loop-{idx}"
                ts = base + idx * 60
                if idx == 0:
                    _write_transcript(
                        brain,
                        cid,
                        [
                            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "Run migration"},
                            {"type": "GENERIC", "status": "ERROR", "content": "permission denied"},
                        ],
                    )
                else:
                    _write_transcript(
                        brain,
                        cid,
                        [{"type": "GENERIC", "status": "ERROR", "content": "permission denied"}],
                    )
                    prev_cid = f"rel-loop-{idx - 1}"
                    _write_json(
                        os.path.join(anc, ".relays", f"relay-{rcb.session_key_for_cid(prev_cid)}.json"),
                        {"source_cid": prev_cid, "spawned_cid": cid, "created_at": ts},
                    )
                # 故意不把 g0 放入 convs，且 g1/g2 標為 archived=True，模擬真實自動封存後狀態
                if idx > 0:
                    convs.append(
                        {
                            "id": cid,
                            "metadata": {"createTime": _iso(ts)},
                            "annotations": {"title": f"Relay Loop {idx}", "archived": idx < 3},
                            "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                        }
                    )

            # B. 純 .bindings 鏈：混合顯式 spawned_cid 與僅靠檔名 binding-cid-<24hex>.json 隱式關聯
            for idx in range(4):
                cid = f"bnd-loop-{idx}"
                ts = base + idx * 60
                if idx == 0:
                    _write_transcript(
                        brain,
                        cid,
                        [
                            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "Sync bucket"},
                            {"type": "PLANNER_RESPONSE", "status": "DONE", "content": ""},
                        ],
                    )
                elif idx < 3:
                    # 無 transcript -> PAUSED_UNSTARTED
                    pass
                else:
                    _write_transcript(
                        brain,
                        cid,
                        [{"type": "GENERIC", "status": "ERROR", "content": "timeout"}],
                    )
                if idx == 1:
                    _write_json(
                        os.path.join(anc, ".bindings", "custom-binding-1.json"),
                        {"parent_cid": "bnd-loop-0", "spawned_cid": cid, "created_at": ts},
                    )
                elif idx >= 2:
                    # 省略內文 spawned_cid 與 created_at（模擬 pending binding 僅靠檔名雜湊關聯）
                    ckey = rcb.session_key_for_cid(cid)
                    _write_json(
                        os.path.join(anc, ".bindings", f"binding-{ckey}.json"),
                        {"parent_cid": f"bnd-loop-{idx - 1}", "delivery_state": "pending", "consumed_at": 0},
                    )
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts)},
                        "annotations": {"title": f"Binding Loop {idx}", "archived": idx < 3},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            # C. 純 resumed-from:<cid> 原生標籤鏈（僅 2 次重試 < max_retries=3，尚未觸發斷路器）
            for idx in range(3):
                cid = f"tag-chain-{idx}"
                ts = base + idx * 60
                tags = [f"resumed-from:tag-chain-{idx - 1}"] if idx > 0 else []
                events = (
                    [
                        {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": "Lint project"},
                        {"type": "GENERIC", "status": "ERROR", "content": "crash"},
                    ]
                    if idx == 0
                    else [{"type": "GENERIC", "status": "ERROR", "content": "crash"}]
                )
                _write_transcript(brain, cid, events)
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "annotations": {"title": f"Tag Chain {idx}"},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            # D. 混合三源 + 三種 PAUSED_* 狀態（PAUSED_PENDING_RELAY -> PAUSED_UNSTARTED -> PAUSED_INTERRUPTED -> PAUSED_PENDING_RELAY）
            _write_json(
                os.path.join(anc, ".operations", f"{rcb.session_key_for_cid('mix-0')}.json"),
                {"source_cid": "mix-0", "operation_id": "op-stuck-0", "phase": "writing", "updated_at": base},
            )
            _write_json(
                os.path.join(anc, ".operations", f"{rcb.session_key_for_cid('mix-3')}.json"),
                {"source_cid": "mix-3", "operation_id": "op-stuck-3", "phase": "dispatching", "updated_at": base + 180},
            )
            _write_transcript(brain, "mix-2", [{"type": "GENERIC", "status": "ERROR", "content": "io err"}])
            _write_json(
                os.path.join(anc, ".relays", "r-mix-1.json"),
                {"source_cid": "mix-0", "spawned_cid": "mix-1", "created_at": base + 60},
            )
            _write_json(
                os.path.join(anc, ".bindings", f"binding-{rcb.session_key_for_cid('mix-2')}.json"),
                {"parent_cid": "mix-1", "delivery_state": "pending", "consumed_at": 0},
            )
            for idx in range(4):
                cid = f"mix-{idx}"
                ts = base + idx * 60
                tags = ["resumed-from:mix-2"] if idx == 3 else []
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "annotations": {"title": f"Mixed {idx}", "archived": idx < 3},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            shuffled = list(convs)
            random.Random(42).shuffle(shuffled)

            items_a, stats_a = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            items_b, stats_b = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=shuffled,
                now_epoch=now,
            )
            self.assertEqual(stats_a, stats_b)
            self.assertEqual(stats_a["stalled_loops"], 3)

            by_id = {it.cid: it for it in items_b}
            self.assertEqual(by_id["rel-loop-3"].retry_depth, 3)
            self.assertTrue(by_id["rel-loop-3"].stalled_loop)

            self.assertEqual(by_id["bnd-loop-3"].retry_depth, 3)
            self.assertTrue(by_id["bnd-loop-3"].stalled_loop)

            self.assertEqual(by_id["tag-chain-2"].retry_depth, 2)
            self.assertFalse(by_id["tag-chain-2"].stalled_loop)

            self.assertEqual(by_id["mix-3"].category, "PAUSED_PENDING_RELAY")
            self.assertEqual(by_id["mix-3"].retry_depth, 3)
            self.assertTrue(by_id["mix-3"].stalled_loop)

    def test_healthy_compaction_handoffs_and_gated_ancestors_do_not_trip(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        base = now - 7200

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            cfg = os.path.join(tmp, "config")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            convs = []

            # 6 代健康 Compaction Guard 交棒（前 5 代皆正常完成 PLANNER_RESPONSE:DONE，僅第 6 代首次中斷）
            for gen in range(6):
                cid = f"healthy-cg-{gen}"
                ts = base + gen * 120
                if gen < 5:
                    _write_transcript(
                        brain,
                        cid,
                        [
                            {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": f"Step {gen}"},
                            {"type": "PLANNER_RESPONSE", "status": "DONE", "content": f"Completed phase {gen}; relaying cleanly."},
                        ],
                    )
                else:
                    _write_transcript(
                        brain,
                        cid,
                        [{"type": "GENERIC", "status": "ERROR", "content": "transient network reset"}],
                    )
                if gen > 0:
                    prev_cid = f"healthy-cg-{gen - 1}"
                    _write_json(
                        os.path.join(anc, ".relays", f"r-cg-{gen}.json"),
                        {"source_cid": prev_cid, "spawned_cid": cid, "created_at": ts, "automatic": True},
                    )
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts)},
                        "annotations": {"title": f"Healthy CG {gen}", "archived": gen < 5},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            # Section-5 停在安全閘門的祖先不得被誤算為 PAUSED_UNSTARTED 失敗重試世代
            anchor_gate_md = os.path.join(tmp, "gate-anchor.md")
            with open(anchor_gate_md, "w", encoding="utf-8") as f:
                f.write("# Handoff\n## 5. Next steps\nAwaiting owner approval before production migration.\n")
            _write_json(
                os.path.join(anc, ".relays", "r-gate-anc.json"),
                {"source_cid": "gate-root", "spawned_cid": "gate-anc", "created_at": base + 60, "snapshot_path": anchor_gate_md},
            )
            _write_json(
                os.path.join(anc, ".relays", "r-gate-leaf.json"),
                {"source_cid": "gate-anc", "spawned_cid": "gate-leaf", "created_at": base + 120},
            )
            convs.append(
                {
                    "id": "gate-leaf",
                    "metadata": {"createTime": _iso(base + 120)},
                    "annotations": {"title": "Post-Gate Leaf"},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base + 120)},
                }
            )

            items, stats = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
                max_retries=1,
            )
            self.assertEqual(stats["stalled_loops"], 0)
            by_id = {it.cid: it for it in items}
            self.assertEqual(by_id["healthy-cg-5"].retry_depth, 0)
            self.assertFalse(by_id["healthy-cg-5"].stalled_loop)
            self.assertEqual(by_id["gate-leaf"].retry_depth, 0)
            self.assertFalse(by_id["gate-leaf"].stalled_loop)

    def test_user_explicit_intervention_resets_streak_while_auto_seed_counts(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        base = now - 3600

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            cfg = os.path.join(tmp, "config")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            convs = []

            # 1. 真實 CreateConversation 路徑會在子對話首筆寫入 DEFAULT_CONTINUE_PROMPT + Handoff Summary（source=USER_EXPLICIT）
            #    此為系統自動接力種子，無真人新決策，必須累積 retry_depth=3 並觸發 STALLED_LOOP
            for idx in range(4):
                cid = f"seed-loop-{idx}"
                ts = base + idx * 60
                if idx == 0:
                    prompt_text = "Deploy staging worker"
                elif idx == 1:
                    prompt_text = f"{rp.DEFAULT_CONTINUE_PROMPT}\n\n---\n### Handoff Summary (from `seed-loo`)\nSummary"
                elif idx == 2:
                    prompt_text = f"<USER_REQUEST>{rp.DEFAULT_CONTINUE_PROMPT}</USER_REQUEST>"
                else:
                    prompt_text = f"{rp.DEFAULT_CONTINUE_PROMPT}\n\n{rp.CROSS_VENDOR_REVIEW_POLICY_PROMPT}"
                _write_transcript(
                    brain,
                    cid,
                    [
                        {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": prompt_text},
                        {"type": "GENERIC", "status": "ERROR", "content": "missing env var"},
                    ],
                )
                tags = [f"resumed-from:seed-loop-{idx - 1}"] if idx > 0 else []
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "annotations": {"title": f"Seed Loop {idx}", "archived": idx < 3},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            # 2. 中間世代（mid-2）真人輸入新 USER_EXPLICIT 指示 -> 回溯在 mid-2 截斷，mid-3 僅計 1 次重試
            for idx in range(4):
                cid = f"mid-reset-{idx}"
                ts = base + idx * 60
                if idx in (0, 2):
                    events = [
                        {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": f"Human fix {idx}"},
                        {"type": "GENERIC", "status": "ERROR", "content": "still failing"},
                    ]
                else:
                    events = [{"type": "GENERIC", "status": "ERROR", "content": "still failing"}]
                _write_transcript(brain, cid, events)
                tags = [f"resumed-from:mid-reset-{idx - 1}"] if idx > 0 else []
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "annotations": {"title": f"Mid Reset {idx}", "archived": idx < 3},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            # 3. 最末葉節點（leaf-reset-3）在自動接力種子後真人又補發第 2 則 USER_EXPLICIT -> retry_depth 歸零
            for idx in range(4):
                cid = f"leaf-reset-{idx}"
                ts = base + idx * 60
                events = [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts), "content": rp.DEFAULT_CONTINUE_PROMPT}]
                if idx == 0 or idx == 3:
                    events.append(
                        {"type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": _iso(ts + 10), "content": "Fixed token, retry now"}
                    )
                events.append({"type": "GENERIC", "status": "ERROR", "content": "transient err"})
                _write_transcript(brain, cid, events)
                tags = [f"resumed-from:leaf-reset-{idx - 1}"] if idx > 0 else []
                convs.append(
                    {
                        "id": cid,
                        "metadata": {"createTime": _iso(ts), "tags": tags},
                        "annotations": {"title": f"Leaf Reset {idx}", "archived": idx < 3},
                        "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(ts)},
                    }
                )

            items, _ = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            by_id = {it.cid: it for it in items}

            self.assertEqual(by_id["seed-loop-3"].retry_depth, 3)
            self.assertTrue(by_id["seed-loop-3"].stalled_loop)

            self.assertEqual(by_id["mid-reset-3"].retry_depth, 1)
            self.assertFalse(by_id["mid-reset-3"].stalled_loop)

            self.assertEqual(by_id["leaf-reset-3"].retry_depth, 0)
            self.assertFalse(by_id["leaf-reset-3"].stalled_loop)

    def test_cycles_self_edges_and_corrupt_metadata_terminate_safely(self) -> None:
        now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        base = now - 1800

        with tempfile.TemporaryDirectory() as tmp:
            brain = os.path.join(tmp, "brain")
            anc = os.path.join(tmp, "anchors")
            cfg = os.path.join(tmp, "config")
            os.makedirs(os.path.join(anc, ".relays"), exist_ok=True)
            os.makedirs(os.path.join(anc, ".bindings"), exist_ok=True)

            # 建立 3 節點循環 cyc-a -> cyc-b -> cyc-c -> cyc-a、自指 relay、錯置 binding 與毀損時間戳
            for s_cid, d_cid, idx in (("cyc-a", "cyc-b", 1), ("cyc-b", "cyc-c", 2), ("cyc-c", "cyc-a", 3)):
                _write_json(
                    os.path.join(anc, ".relays", f"r-cyc-{idx}.json"),
                    {"source_cid": s_cid, "spawned_cid": d_cid, "created_at": base + idx * 10},
                )
            _write_json(
                os.path.join(anc, ".relays", "r-self.json"),
                {"source_cid": "self-node", "spawned_cid": "self-node", "created_at": base},
            )
            _write_json(
                os.path.join(anc, ".relays", "r-nan.json"),
                {"source_cid": "corrupt-parent", "spawned_cid": "self-node", "created_at": float("nan")},
                allow_nan=True,
            )
            _write_json(
                os.path.join(anc, ".relays", "r-future.json"),
                {"source_cid": "corrupt-parent", "spawned_cid": "self-node", "created_at": now + 99999},
            )
            # 檔名雜湊對應 self-node，但內文 spawned_cid 卻寫 other-node -> 必須拒絕採信
            wrong_key = rcb.session_key_for_cid("self-node")
            _write_json(
                os.path.join(anc, ".bindings", f"binding-{wrong_key}.json"),
                {"parent_cid": "corrupt-parent", "spawned_cid": "other-node", "created_at": base},
            )

            convs = [
                {"id": "cyc-a", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base)}},
                {"id": "cyc-b", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base)}},
                {"id": "cyc-c", "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base)}},
                {
                    "id": "self-node",
                    "metadata": {"tags": ["resumed-from:self-node"]},
                    "state": {"runState": "RUN_STATE_IDLE", "updateTime": _iso(base)},
                },
            ]

            items, _ = rp.audit_sessions(
                caller_cid="synth-caller",
                brain_root=brain,
                config_root=cfg,
                anchor_root=anc,
                conversations=convs,
                now_epoch=now,
            )
            by_id = {it.cid: it for it in items}
            # 3 節點純循環最多只拜訪另外 2 個不重複祖先即終止，絕不陷入無窮迴圈
            for cid in ("cyc-a", "cyc-b", "cyc-c"):
                self.assertEqual(by_id[cid].retry_depth, 2)
                self.assertFalse(by_id[cid].stalled_loop)
            self.assertEqual(by_id["self-node"].retry_depth, 0)
            self.assertFalse(by_id["self-node"].stalled_loop)

    def test_scan_json_resume_skip_override_and_worktree_interaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_shared = os.path.join(tmp, "ws-example")
            lock_dir = os.path.join(tmp, "locks")
            os.makedirs(ws_shared, exist_ok=True)

            stalled_item = rp.SessionAuditItem(
                "deadbeef-stalled-03",
                "Broken Env Task",
                "proj-1",
                "example-api",
                ws_shared,
                "RUN_STATE_IDLE",
                "PAUSED_INTERRUPTED",
                "執行中途停住 (last=GENERIC:ERROR)",
                100.0,
                2,
                retry_depth=3,
                stalled_loop=True,
            )
            healthy_sibling = rp.SessionAuditItem(
                "cafe1234-healthy-00",
                "Healthy Sibling Task",
                "proj-1",
                "example-api",
                ws_shared,
                "RUN_STATE_IDLE",
                "PAUSED_INTERRUPTED",
                "執行中途停住 (last=GENERIC:DONE)",
                110.0,
                4,
                retry_depth=1,
                stalled_loop=False,
            )
            stats_stub = {
                "listed": 5,
                "superseded_skipped": 3,
                "age_skipped": 0,
                "subagent_skipped": 0,
                "anchor_store": 1,
                "stalled_loops": 1,
            }

            with mock.patch.dict(os.environ, {"AGY_SESSION_RADAR_LOCK_DIR": lock_dir}):
                # 1. --scan Markdown 與 --scan --json 皆須清楚揭露 retry_depth 與 STALLED_LOOP
                with mock.patch.object(rp, "audit_sessions", return_value=([stalled_item, healthy_sibling], stats_stub)):
                    scan_md = io.StringIO()
                    with contextlib.redirect_stdout(scan_md):
                        self.assertEqual(rp.main(["--scan"]), 0)
                    md_text = scan_md.getvalue()
                    self.assertIn("STALLED_LOOP", md_text)
                    self.assertIn("retries=3", md_text)
                    self.assertIn("retries=1", md_text)

                    scan_json_buf = io.StringIO()
                    with contextlib.redirect_stdout(scan_json_buf):
                        self.assertEqual(rp.main(["--scan", "--json"]), 0)
                    scan_payload = json.loads(scan_json_buf.getvalue())
                    self.assertEqual(scan_payload["stats"]["stalled_loops"], 1)
                    sess_by_cid = {s["cid"]: s for s in scan_payload["sessions"]}
                    self.assertEqual(sess_by_cid["deadbeef-stalled-03"]["retry_depth"], 3)
                    self.assertTrue(sess_by_cid["deadbeef-stalled-03"]["stalled_loop"])
                    self.assertEqual(sess_by_cid["deadbeef-stalled-03"]["circuit_breaker"], "STALLED_LOOP")
                    self.assertEqual(sess_by_cid["cafe1234-healthy-00"]["retry_depth"], 1)
                    self.assertFalse(sess_by_cid["cafe1234-healthy-00"]["stalled_loop"])
                    self.assertEqual(sess_by_cid["cafe1234-healthy-00"]["circuit_breaker"], "CLOSED")

                # 2. 批次 --resume：stalled_item 以 RETRY_BUDGET_EXCEEDED 略過，且不會誤將同目錄的 healthy_sibling 卡死在 CONFLICT_SHARED_WORKTREE
                def fake_resume(it, **kwargs):
                    return {
                        "ok": True,
                        "source_cid": it.cid,
                        "title": it.title,
                        "project": it.project_name,
                        "via": "conversation-service",
                        "spawned_cid": f"spawned-from-{it.cid[:8]}",
                        "spawned_title": f"{it.title} · 續",
                    }

                with mock.patch.object(rp, "audit_sessions", return_value=([stalled_item, healthy_sibling], stats_stub)), \
                     mock.patch.object(rp, "resume_single_session", side_effect=fake_resume) as m_resume:
                    res_buf = io.StringIO()
                    with contextlib.redirect_stdout(res_buf):
                        rc = rp.main(["--resume", "--dry-run", "--json"])
                    self.assertEqual(rc, 0)
                    res_payload = json.loads(res_buf.getvalue())
                    self.assertEqual([r["source_cid"] for r in res_payload["resumed"]], ["cafe1234-healthy-00"])
                    self.assertEqual(len(res_payload["skipped"]), 1)
                    self.assertEqual(res_payload["skipped"][0]["cid"], "deadbeef-stalled-03")
                    self.assertEqual(res_payload["skipped"][0]["skipped_reason"], "RETRY_BUDGET_EXCEEDED")
                    self.assertEqual(m_resume.call_count, 1)

                # 3. 單獨傳 --cid 但未傳 --allow-stalled-loop，或批次傳 --allow-stalled-loop 卻未指定 --cid，皆必須維持攔截
                for blocked_argv in (
                    ["--resume", "--dry-run", "--json", "--cid", "deadbeef"],
                    ["--resume", "--dry-run", "--json", "--allow-stalled-loop"],
                ):
                    with mock.patch.object(rp, "audit_sessions", return_value=([stalled_item], stats_stub)), \
                         mock.patch.object(rp, "resume_single_session", side_effect=fake_resume) as m_resume:
                        b_buf = io.StringIO()
                        with contextlib.redirect_stdout(b_buf):
                            self.assertEqual(rp.main(blocked_argv), 0)
                        b_payload = json.loads(b_buf.getvalue())
                        self.assertEqual(b_payload["resumed"], [])
                        self.assertEqual(b_payload["skipped"][0]["skipped_reason"], "RETRY_BUDGET_EXCEEDED")
                        m_resume.assert_not_called()

                # 4. 顯式同時傳入 --cid <prefix> 與 --allow-stalled-loop -> 允許單點覆寫並續跑
                with mock.patch.object(rp, "audit_sessions", return_value=([stalled_item, healthy_sibling], stats_stub)), \
                     mock.patch.object(rp, "resume_single_session", side_effect=fake_resume) as m_resume:
                    ov_buf = io.StringIO()
                    with contextlib.redirect_stdout(ov_buf):
                        self.assertEqual(
                            rp.main(["--resume", "--dry-run", "--json", "--cid", "deadbeef", "--allow-stalled-loop"]),
                            0,
                        )
                    ov_payload = json.loads(ov_buf.getvalue())
                    self.assertEqual([r["source_cid"] for r in ov_payload["resumed"]], ["deadbeef-stalled-03"])
                    self.assertEqual(ov_payload["skipped"], [])
                    self.assertEqual(m_resume.call_count, 1)

                # 5. --max-retries 0 停用斷路器 -> 批次 --resume 可正常放行，且 --scan --json 的 stalled_loop 為 False
                solo_stalled = rp.SessionAuditItem(
                    "deadbeef-stalled-03",
                    "Broken Env Task",
                    "proj-1",
                    "example-api",
                    os.path.join(tmp, "ws-solo"),
                    "RUN_STATE_IDLE",
                    "PAUSED_INTERRUPTED",
                    "mid",
                    100.0,
                    2,
                    retry_depth=5,
                    stalled_loop=False,
                )
                with mock.patch.object(rp, "audit_sessions", return_value=([solo_stalled], stats_stub)), \
                     mock.patch.object(rp, "resume_single_session", side_effect=fake_resume) as m_resume:
                    dis_buf = io.StringIO()
                    with contextlib.redirect_stdout(dis_buf):
                        self.assertEqual(rp.main(["--resume", "--dry-run", "--json", "--max-retries", "0"]), 0)
                    dis_payload = json.loads(dis_buf.getvalue())
                    self.assertEqual(len(dis_payload["resumed"]), 1)
                    self.assertEqual(dis_payload["skipped"], [])

                # 6. 鎖內即時重驗（TOCTOU）：取得派發鎖後發現目標重試深度已達上限，必須立即攔截為 RETRY_BUDGET_EXCEEDED
                pre_lock_ok = rp.SessionAuditItem(
                    "race-cid-0001", "Race Task", "p1", "example", ws_shared, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 100.0, 2, retry_depth=2
                )
                post_lock_stalled = rp.SessionAuditItem(
                    "race-cid-0001", "Race Task", "p1", "example", ws_shared, "RUN_STATE_IDLE", "PAUSED_INTERRUPTED", "mid", 105.0, 2, retry_depth=3, stalled_loop=True
                )
                with mock.patch.object(rp, "audit_sessions", side_effect=[([pre_lock_ok], stats_stub), ([post_lock_stalled], stats_stub)]), \
                     mock.patch.object(rp, "resume_single_session", side_effect=fake_resume) as m_resume:
                    race_buf = io.StringIO()
                    with contextlib.redirect_stdout(race_buf):
                        self.assertEqual(rp.main(["--resume", "--dispatch-cooldown-sec", "0", "--json"]), 0)
                    race_payload = json.loads(race_buf.getvalue())
                    self.assertEqual(race_payload["resumed"], [])
                    self.assertEqual(race_payload["skipped"][0]["skipped_reason"], "RETRY_BUDGET_EXCEEDED")
                    m_resume.assert_not_called()

    def test_standalone_install_bundles_radar_circuit_breaker(self) -> None:
        install_sh = os.path.join(SCRIPT_DIR, "install.sh")
        with tempfile.TemporaryDirectory() as tmp_home:
            env = dict(os.environ, HOME=tmp_home)
            proc = subprocess.run(
                ["sh", install_sh, "--standalone"],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            self.assertIn("Installed standalone resume-paused skill", proc.stdout)
            installed_scripts = os.path.join(tmp_home, ".gemini", "config", "skills", "resume-paused", "scripts")
            installed_cb = os.path.join(installed_scripts, "radar_circuit_breaker.py")
            installed_rp = os.path.join(installed_scripts, "resume_paused.py")
            self.assertTrue(os.path.isfile(installed_cb))
            self.assertTrue(os.access(installed_cb, os.X_OK))

            # 於隔離目錄直接執行已安裝的 standalone resume_paused.py，確保所有 sibling 模組皆可匯入無缺漏
            check_proc = subprocess.run(
                [sys.executable, installed_rp, "--scan", "--json", "--max-retries", "-1"],
                capture_output=True,
                text=True,
                cwd=tmp_home,
                env=env,
            )
            self.assertEqual(check_proc.returncode, 2)
            self.assertEqual(json.loads(check_proc.stdout)["error_code"], "INVALID_ARGS")


if __name__ == "__main__":
    unittest.main()
