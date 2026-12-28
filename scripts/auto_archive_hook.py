#!/usr/bin/env python3
"""
檔案用途：全域 Stop / SessionStart 輕量 Hook（平時 O(1) <1ms 靜默放行）。
當偵測到某對話已完成 Compaction Guard 交接（已建立交接 · rev [xxx]）並開出新對話時，
以獨立背景程序等待舊對話安全轉為 IDLE 後自動將其設為 archived=true，避免左側欄堆積舊世代軀殼。
所在層：scripts/；主要關聯：scripts/hook_adapter.py、scripts/resume_paused.py、hooks.json。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import hook_adapter  # noqa: E402


def session_key_for_cid(cid: str) -> str:
    c = (cid or "").strip()
    if not c:
        return ""
    if c.startswith("cid-") and len(c) == 28 and re.fullmatch(r"cid-[0-9a-f]{24}", c):
        return c
    return "cid-" + hashlib.sha256(c.encode("utf-8")).hexdigest()[:24]


def spawn_detached_archiver(source_cid: str, child_cid: str) -> None:
    script = os.path.join(SCRIPT_DIR, "resume_paused.py")
    if not os.path.isfile(script):
        return
    cmd = [sys.executable, script, "--archive-after-stop", source_cid]
    if child_cid:
        cmd.extend(["--verify-child", child_cid])
    try:
        # 使用獨立背景 session 執行，讓同步 Hook 能在 <5ms 內立刻回傳 protojson，不阻塞對話收尾
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        pass


def handle_raw_payload(raw_bytes: bytes) -> Tuple[int, Dict[str, Any]]:
    """透過 hook_adapter 解析與渲染 Antigravity Stop / SessionStart，維持 O(1) 單檔檢查與不變量。"""
    payload: Dict[str, Any] = {}
    if raw_bytes.strip():
        try:
            payload = hook_adapter.parse_strict_json_object(raw_bytes)
        except hook_adapter.HookAdapterError:
            # Stop Hook 必須永不失敗回傳，避免惡意或截斷 JSON 導致 Antigravity 報錯或續跑迴圈
            payload = {}

    raw_event = payload.get("hookEventName")
    if not isinstance(raw_event, str):
        raw_event = payload.get("hook_event_name") if isinstance(payload.get("hook_event_name"), str) else ""
    event = raw_event if raw_event in ("Stop", "SessionStart") else ""

    raw_cid = payload.get("conversationId")
    if not isinstance(raw_cid, str):
        raw_cid = payload.get("conversation_id") if isinstance(payload.get("conversation_id"), str) else ""
    cid = (raw_cid or os.getenv("ANTIGRAVITY_CONVERSATION_ID", "")).strip()
    anc_root = os.path.expanduser(os.getenv("COMPACTION_GUARD_ANCHOR_ROOT") or "~/.antigravity-anchors")

    if cid and os.path.isdir(anc_root):
        skey = session_key_for_cid(cid)
        if event == "Stop":
            # O(1) 單檔檢查：一般未交接對話只需一次 stat 即可直接返回，零掃描開銷
            relay_fp = os.path.join(anc_root, ".relays", f"relay-{skey}.json")
            if os.path.isfile(relay_fp):
                try:
                    with open(relay_fp, "r", encoding="utf-8") as f:
                        rel = json.load(f)
                    if isinstance(rel, dict):
                        rel_src = str(rel.get("source_cid") or "").strip()
                        child_cid = str(rel.get("spawned_cid") or "").strip()
                        if (not rel_src or rel_src == cid) and child_cid and child_cid != cid:
                            spawn_detached_archiver(cid, child_cid)
                except (OSError, ValueError, RecursionError):
                    pass
        elif event == "SessionStart":
            # 雙重保險：當新對話啟動時，若上一棒父對話仍未封存，同樣觸發背景安全封存
            binding_fp = os.path.join(anc_root, ".bindings", f"binding-{skey}.json")
            if os.path.isfile(binding_fp):
                try:
                    with open(binding_fp, "r", encoding="utf-8") as f:
                        bnd = json.load(f)
                    if isinstance(bnd, dict):
                        bnd_spawned = str(bnd.get("spawned_cid") or "").strip()
                        parent_cid = str(bnd.get("parent_cid") or "").strip()
                        if (not bnd_spawned or bnd_spawned == cid) and parent_cid and parent_cid != cid:
                            spawn_detached_archiver(parent_cid, cid)
                except (OSError, ValueError, RecursionError):
                    pass

    # 嚴格委託 hook_adapter 輸出 Antigravity protojson：Stop 必回 {"decision":"stop"}，其餘為 {}
    if event == "Stop":
        return hook_adapter.render_host_response(
            "antigravity",
            "Stop",
            hook_adapter.HookDecision(action="stop", reason="Auto-archive Stop acknowledged."),
        )
    return hook_adapter.render_host_response(
        "antigravity",
        "SessionStart",
        hook_adapter.HookDecision(action="noop", reason="Auto-archive SessionStart acknowledged."),
    )


def main() -> int:
    try:
        raw_bytes = hook_adapter.read_bounded_bytes(sys.stdin.buffer)
    except hook_adapter.HookAdapterError:
        raw_bytes = b""

    code, out_payload = handle_raw_payload(raw_bytes)
    # 嚴格單行 ASCII 安全輸出（separators=(",", ":") 與既有 {"decision":"stop"} 一致）
    sys.stdout.write(json.dumps(out_payload, ensure_ascii=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    sys.exit(main())
