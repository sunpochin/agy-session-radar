#!/usr/bin/env python3
"""
檔案用途：全域 Stop / SessionStart 輕量 Hook（平時 O(1) <1ms 靜默放行）。
當偵測到某對話已完成 Compaction Guard 交接（已建立交接 · rev [xxx]）並開出新對話時，
以獨立背景程序等待舊對話安全轉為 IDLE 後自動將其設為 archived=true，避免左側欄堆積舊世代軀殼。
所在層：scripts/；主要關聯：scripts/hook_adapter.py、scripts/resume_paused.py、hooks.json。
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, Optional, Tuple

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


def _is_safe_cid_arg(cid: Any) -> bool:
    """拒絕前導 '-'、空白、控制/隱形字元或超長值，防止透過 subprocess 參數注入 resume_paused.py CLI 旗標。"""
    if not isinstance(cid, str):
        return False
    clean = cid.strip()
    if not clean or clean != cid or clean.startswith("-"):
        return False
    if len(clean) > hook_adapter.MAX_IDENTIFIER_LEN:
        return False
    if any(ch.isspace() for ch in clean):
        return False
    return not hook_adapter.contains_invisible_or_control_chars(clean)


def spawn_detached_archiver(source_cid: str, child_cid: str) -> None:
    if not isinstance(source_cid, str) or not isinstance(child_cid, str):
        return
    src = source_cid.strip()
    child = child_cid.strip()
    if not _is_safe_cid_arg(src):
        return
    # 若提供或傳入非空 child_cid 卻不合法（如前導 '-'），必須整體中止而不可省略 --verify-child 直接封存父對話
    if child_cid and not _is_safe_cid_arg(child):
        return
    script = os.path.join(SCRIPT_DIR, "resume_paused.py")
    if not os.path.isfile(script):
        return
    cmd = [sys.executable, script, "--archive-after-stop", src]
    if child:
        cmd.extend(["--verify-child", child])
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


class _TopLevelEventScanner:
    """O(1) 記憶體串流掃描器：當嚴格 JSON 解析因超長、過深或重複鍵拒收時，僅擷取頂層 hookEventName/hook_event_name 以維持 Stop 不變量。"""

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.depth = 0
        self.started = False
        self.aborted = False
        self.done = False
        self.in_string = False
        self.escape = False
        self.expect_key = False
        self.pending_colon = False
        self.expect_event_value = False
        self.capture_kind: Optional[str] = None
        self.str_buf: list[str] = []
        self.str_overflow = False
        self.current_key = ""
        self.last_event = ""

    def feed(self, chunk: bytes, *, final: bool = False) -> None:
        if self.aborted or self.done:
            return
        text = self._decoder.decode(chunk, final=final)
        for ch in text:
            if self.aborted or self.done:
                break
            if self.in_string:
                if self.escape:
                    if self.capture_kind is not None:
                        if len(self.str_buf) < 254:
                            self.str_buf.append("\\" + ch)
                        else:
                            self.str_overflow = True
                    self.escape = False
                    continue
                if ch == "\\":
                    self.escape = True
                    continue
                if ch == '"':
                    self.in_string = False
                    if self.capture_kind is not None and not self.str_overflow:
                        try:
                            decoded = json.loads('"' + "".join(self.str_buf) + '"')
                        except ValueError:
                            decoded = ""
                        if self.capture_kind == "key":
                            self.current_key = decoded
                            self.pending_colon = True
                        elif self.capture_kind == "val":
                            self.last_event = decoded if decoded in ("Stop", "SessionStart") else ""
                    self.capture_kind = None
                    self.str_buf.clear()
                    self.str_overflow = False
                    continue
                if self.capture_kind is not None:
                    if len(self.str_buf) < 255:
                        self.str_buf.append(ch)
                    else:
                        self.str_overflow = True
                continue

            if not self.started:
                if ch.isspace():
                    continue
                if ch == "{":
                    self.started = True
                    self.depth = 1
                    self.expect_key = True
                else:
                    self.aborted = True
                continue

            if ch == '"':
                self.in_string = True
                self.escape = False
                self.str_buf.clear()
                self.str_overflow = False
                if self.depth == 1 and self.expect_key:
                    self.capture_kind = "key"
                    self.expect_key = False
                elif self.depth == 1 and self.expect_event_value:
                    self.capture_kind = "val"
                    self.expect_event_value = False
                else:
                    self.capture_kind = None
            elif ch in ("{", "["):
                if self.depth == 1 and self.expect_event_value:
                    self.expect_event_value = False
                self.depth += 1
            elif ch in ("}", "]"):
                self.depth -= 1
                if self.depth <= 0:
                    self.done = True
            elif self.depth == 1:
                if ch == ":" and self.pending_colon:
                    self.pending_colon = False
                    if self.current_key in ("hookEventName", "hook_event_name"):
                        self.expect_event_value = True
                    self.current_key = ""
                elif ch == ",":
                    self.expect_key = True
                    self.pending_colon = False
                    self.expect_event_value = False
                    self.current_key = ""
                elif not ch.isspace():
                    self.expect_event_value = False


def _scan_top_level_event(raw_bytes: bytes) -> str:
    scanner = _TopLevelEventScanner()
    scanner.feed(raw_bytes, final=True)
    return scanner.last_event


def handle_raw_payload(
    raw_bytes: bytes,
    *,
    fallback_event: str = "",
) -> Tuple[int, Dict[str, Any]]:
    """透過 hook_adapter 解析與渲染 Antigravity Stop / SessionStart，維持 O(1) 單檔檢查與不變量。"""
    payload: Dict[str, Any] = {}
    parse_failed = False
    if raw_bytes.strip():
        try:
            payload = hook_adapter.parse_strict_json_object(raw_bytes)
        except hook_adapter.HookAdapterError:
            # Stop Hook 必須永不失敗回傳，但若原負載為 Stop 則須保留 {"decision":"stop"} 不變量
            parse_failed = True
            payload = {}

    raw_event = payload.get("hookEventName")
    if not isinstance(raw_event, str):
        raw_event = payload.get("hook_event_name") if isinstance(payload.get("hook_event_name"), str) else ""
    event = raw_event if raw_event in ("Stop", "SessionStart") else ""
    if not event and parse_failed:
        event = _scan_top_level_event(raw_bytes)
    if not event and fallback_event in ("Stop", "SessionStart"):
        event = fallback_event

    raw_cid = payload.get("conversationId")
    if not isinstance(raw_cid, str):
        raw_cid = payload.get("conversation_id") if isinstance(payload.get("conversation_id"), str) else ""
    cid = (raw_cid or os.getenv("ANTIGRAVITY_CONVERSATION_ID", "")).strip()
    anc_root = os.path.expanduser(os.getenv("COMPACTION_GUARD_ANCHOR_ROOT") or "~/.antigravity-anchors")

    if _is_safe_cid_arg(cid) and os.path.isdir(anc_root):
        skey = session_key_for_cid(cid)
        if event == "Stop":
            # O(1) 單檔檢查：一般未交接對話只需一次 stat 即可直接返回，零掃描開銷
            relay_fp = os.path.join(anc_root, ".relays", f"relay-{skey}.json")
            if os.path.isfile(relay_fp):
                try:
                    with open(relay_fp, "r", encoding="utf-8") as f:
                        rel = json.load(f)
                    if isinstance(rel, dict):
                        raw_rel_src = rel.get("source_cid")
                        raw_child = rel.get("spawned_cid")
                        rel_src_ok = raw_rel_src is None or (
                            isinstance(raw_rel_src, str)
                            and (not raw_rel_src.strip() or raw_rel_src.strip() == cid)
                        )
                        child_cid = raw_child.strip() if isinstance(raw_child, str) else ""
                        if rel_src_ok and _is_safe_cid_arg(child_cid) and child_cid != cid:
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
                        raw_bnd_spawned = bnd.get("spawned_cid")
                        raw_parent = bnd.get("parent_cid")
                        bnd_spawned_ok = raw_bnd_spawned is None or (
                            isinstance(raw_bnd_spawned, str)
                            and (not raw_bnd_spawned.strip() or raw_bnd_spawned.strip() == cid)
                        )
                        parent_cid = raw_parent.strip() if isinstance(raw_parent, str) else ""
                        if bnd_spawned_ok and _is_safe_cid_arg(parent_cid) and parent_cid != cid:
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
    max_bytes = hook_adapter.MAX_PAYLOAD_BYTES
    # 超過 MAX_PAYLOAD_BYTES 時僅保留 O(1) 頂層事件掃描結果（上限 4 MiB），絕不在記憶體中緩衝超長輸入
    max_fallback_scan_bytes = 4 * 1024 * 1024
    buffered: list[bytes] = []
    total = 0
    overflowed = False
    scanner: Optional[_TopLevelEventScanner] = None

    while True:
        chunk = sys.stdin.buffer.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if not overflowed:
            if total <= max_bytes:
                buffered.append(chunk)
            else:
                overflowed = True
                scanner = _TopLevelEventScanner()
                for prev in buffered:
                    scanner.feed(prev, final=False)
                buffered.clear()
                scanner.feed(chunk, final=False)
        else:
            if scanner is not None:
                scanner.feed(chunk, final=False)
            if total >= max_fallback_scan_bytes:
                break

    if overflowed:
        fallback_event = ""
        if scanner is not None:
            scanner.feed(b"", final=True)
            fallback_event = scanner.last_event
        code, out_payload = handle_raw_payload(b"", fallback_event=fallback_event)
    else:
        code, out_payload = handle_raw_payload(b"".join(buffered))
    # 嚴格單行 ASCII 安全輸出（separators=(",", ":") 與既有 {"decision":"stop"} 一致）
    sys.stdout.write(json.dumps(out_payload, ensure_ascii=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    sys.exit(main())
