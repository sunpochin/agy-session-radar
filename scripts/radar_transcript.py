#!/usr/bin/env python3
"""
檔案用途：提供本機專案目錄對應表、Compaction Guard 選配交接庫（AnchorLineageStore）、輕量 transcript.jsonl 掃描與第五節閘門擷取。
設計邊界：僅依賴 Python 3.9+ 標準函式庫與下層 radar_rpc / radar_text_hygiene，絕不讀取巨型 transcript_full.jsonl，超長交接筆記一律 fail-closed。
"""

from __future__ import annotations

from dataclasses import dataclass, field
import glob
import json
import os
import re
import stat
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import unicodedata
import urllib.parse

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from radar_rpc import MAX_RPC_BYTES, _as_dict, _finite_epoch, parse_iso_epoch  # noqa: E402
from radar_text_hygiene import _strip_fenced_code  # noqa: E402

__all__ = [
    "load_projects_map",
    "AnchorLineageStore",
    "load_anchor_store",
    "TranscriptSummary",
    "inspect_transcript",
    "extract_user_request_body",
    "_ANCHOR_TRUNCATED_SENTINEL",
    "_SEC5_COUNT_WORDS",
    "_SEC5_HEADING_RE",
    "extract_anchor_section5",
    "read_anchor_section5",
]


def load_projects_map(config_root: str) -> Dict[str, Tuple[str, str]]:
    """讀取 ~/.gemini/config/projects/*.json，回傳 project_id -> (project_name, workspace_path)。"""
    projects_dir = os.path.join(config_root, "projects")
    mapping: Dict[str, Tuple[str, str]] = {}
    if not os.path.isdir(projects_dir):
        return mapping
    for fp in sorted(glob.glob(os.path.join(projects_dir, "*.json"))):
        try:
            with open(fp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                continue
            pid = str(data.get("id") or "").strip()
            if not pid:
                continue
            name = str(data.get("name") or pid[:8]).strip()
            ws_path = ""
            resources = _as_dict(data.get("projectResources")).get("resources")
            if isinstance(resources, list):
                for res in resources:
                    if not isinstance(res, dict):
                        continue
                    uri = res.get("folderUri") or _as_dict(res.get("gitFolder")).get("folderUri") or ""
                    if isinstance(uri, str) and uri.startswith("file://"):
                        ws_path = urllib.parse.unquote(urllib.parse.urlsplit(uri).path)
                        break
            mapping[pid] = (name, ws_path)
        except (OSError, ValueError, TypeError, RecursionError):
            continue
    return mapping


@dataclass
class AnchorLineageStore:
    available: bool = False
    outgoing_by_source: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    incoming_by_spawned: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    bindings_by_op: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pending_ops_by_source: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def load_anchor_store(anchor_root: str) -> AnchorLineageStore:
    """選配讀取 Compaction Guard 資料；若使用者未安裝該插件則自動回傳空結構，不產生耦合錯誤。"""
    store = AnchorLineageStore()
    if not os.path.isdir(anchor_root):
        return store
    store.available = True
    real_anchor_root = os.path.realpath(anchor_root)

    # 將檔案安全輔助封裝於函式內部，維持頂層 __all__ 與無環依賴契約不變，同時防堵 symlink、FIFO 阻塞與非字串 CID 強制轉型
    def _valid_cid(val: Any) -> str:
        if not isinstance(val, str):
            return ""
        s = val.strip()
        if not s or len(s) > 256 or s in {".", ".."} or s.startswith("-"):
            return ""
        if "/" in s or "\\" in s or ".." in s or (os.altsep and os.altsep in s):
            return ""
        if os.path.isabs(s) or os.path.splitdrive(s)[0]:
            return ""
        for ch in s:
            if ch.isspace() or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
                return ""
        return s

    def _has_symlink(rel_parts: Sequence[str]) -> bool:
        cur = anchor_root
        for part in rel_parts:
            cur = os.path.join(cur, part)
            try:
                if stat.S_ISLNK(os.lstat(cur).st_mode):
                    return True
            except OSError:
                return False
        return False

    def _read_regular_json(fp: str, rel_parts: Sequence[str]) -> Optional[Dict[str, Any]]:
        if _has_symlink(rel_parts):
            return None
        try:
            real_fp = os.path.realpath(fp)
            if os.path.commonpath([real_anchor_root, real_fp]) != real_anchor_root or real_fp == real_anchor_root:
                return None
        except (OSError, ValueError):
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(fp, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 0 or st.st_size > MAX_RPC_BYTES:
                return None
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, MAX_RPC_BYTES + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RPC_BYTES:
                    return None
                chunks.append(chunk)
            obj = json.loads(b"".join(chunks).decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            return None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    bindings_dir = os.path.join(anchor_root, ".bindings")
    if os.path.isdir(bindings_dir) and not _has_symlink((".bindings",)):
        for fp in sorted(glob.glob(os.path.join(bindings_dir, "*.json"))):
            b = _read_regular_json(fp, (".bindings", os.path.basename(fp)))
            if b is None:
                continue
            op_id = str(b.get("operation_id") or "").strip()
            if op_id:
                store.bindings_by_op[op_id] = b

    completed_ops: Set[Tuple[str, str]] = set()
    relays_dir = os.path.join(anchor_root, ".relays")
    if os.path.isdir(relays_dir) and not _has_symlink((".relays",)):
        for fp in sorted(glob.glob(os.path.join(relays_dir, "*.json"))):
            r = _read_regular_json(fp, (".relays", os.path.basename(fp)))
            if r is None:
                continue
            src = _valid_cid(r.get("source_cid"))
            dst = _valid_cid(r.get("spawned_cid"))
            op_id = str(r.get("operation_id") or "").strip()
            rel_ts = _finite_epoch(r.get("created_at"))
            # 排除自指 relay，防止偽造或異常紀錄覆蓋真正的父->子交棒紀錄
            if src and dst and src == dst:
                continue
            if src:
                store.outgoing_by_source.setdefault(src, []).append(r)
            if dst and rel_ts > 0:
                prev = store.incoming_by_spawned.get(dst)
                if not prev or rel_ts >= _finite_epoch(prev.get("created_at")):
                    store.incoming_by_spawned[dst] = r
                if src and op_id:
                    completed_ops.add((src, op_id))

    ops_dir = os.path.join(anchor_root, ".operations")
    if os.path.isdir(ops_dir) and not _has_symlink((".operations",)):
        for fp in sorted(glob.glob(os.path.join(ops_dir, "cid-*.json"))):
            op = _read_regular_json(fp, (".operations", os.path.basename(fp)))
            if op is None:
                continue
            src = _valid_cid(op.get("source_cid"))
            phase = str(op.get("phase") or "").strip()
            op_id = str(op.get("operation_id") or "").strip()
            # 若同筆 operation_id 已寫出完整 relay，視為當機殘留的孤兒交易檔，不應永久卡在 PAUSED_PENDING_RELAY
            if src and op_id and (src, op_id) in completed_ops:
                continue
            # 僅標記尚未完成綁定且未放棄的中途卡死交易；多檔併存時保留時間戳最新者
            if src and phase in {"writing", "prepared", "dispatching", "created"}:
                prev_op = store.pending_ops_by_source.get(src)
                op_ts = _finite_epoch(op.get("updated_at") or op.get("created_at"))
                prev_ts = (
                    _finite_epoch(prev_op.get("updated_at") or prev_op.get("created_at"))
                    if prev_op
                    else 0.0
                )
                if prev_op is None or op_ts >= prev_ts:
                    store.pending_ops_by_source[src] = op

    return store


@dataclass
class TranscriptSummary:
    exists: bool = False
    step_count: int = 0
    planner_count: int = 0
    last_user_epoch: float = 0.0
    last_user_text: str = ""
    last_type: str = ""
    last_status: str = ""
    last_content: str = ""
    last_model: str = ""
    # 順手記錄既有 fstat 的 mtime（零額外 syscall），供 RUNNING 閒置卡死告警使用
    mtime_epoch: float = 0.0


def inspect_transcript(brain_root: str, cid: str) -> TranscriptSummary:
    """只掃描輕量 transcript.jsonl 取得最後狀態與最新使用者發言時間，避免載入巨型 transcript_full.jsonl。"""
    summary = TranscriptSummary()
    if not isinstance(cid, str) or not brain_root or not os.path.isdir(brain_root):
        return summary
    safe_cid = cid.strip()
    if (
        not safe_cid
        or len(safe_cid) > 256
        or safe_cid in {".", ".."}
        or safe_cid.startswith("-")
        or "/" in safe_cid
        or "\\" in safe_cid
        or ".." in safe_cid
        or (os.altsep and os.altsep in safe_cid)
        or os.path.isabs(safe_cid)
        or os.path.splitdrive(safe_cid)[0]
        or any(ch.isspace() or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for ch in safe_cid)
    ):
        return summary

    rel_parts = (safe_cid, ".system_generated", "logs", "transcript.jsonl")
    cur = brain_root
    for part in rel_parts:
        cur = os.path.join(cur, part)
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return summary
        except OSError:
            return summary

    tf = os.path.join(brain_root, *rel_parts)
    try:
        real_brain = os.path.realpath(brain_root)
        real_tf = os.path.realpath(tf)
        if os.path.commonpath([real_brain, real_tf]) != real_brain or real_tf == real_brain:
            return summary
    except (OSError, ValueError):
        return summary

    # 以 O_NOFOLLOW | O_NONBLOCK + S_ISREG 開啟並限制讀取視窗上限（16 MiB），防堵 FIFO 掛死與超大檔案記憶體暴增
    max_scan_bytes = 16 * 1024 * 1024
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(tf, flags)
    except OSError:
        return summary
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 0:
            return summary
        mtime_val = _finite_epoch(st.st_mtime)
        if mtime_val > 0:
            summary.mtime_epoch = mtime_val
        chunks: List[bytes] = []
        remaining = max_scan_bytes
        if st.st_size > remaining:
            os.lseek(fd, max(0, st.st_size - remaining), os.SEEK_SET)
            skip_partial = True
        else:
            skip_partial = False
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        if skip_partial:
            nl = raw_bytes.find(b"\n")
            raw_bytes = raw_bytes[nl + 1 :] if nl != -1 else b""
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return summary
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    summary.exists = True
    summary.step_count = len(lines)
    for raw in lines:
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        tp = str(obj.get("type") or "")
        if tp == "PLANNER_RESPONSE":
            summary.planner_count += 1
            if obj.get("model"):
                summary.last_model = str(obj["model"])
        elif tp == "USER_INPUT" and obj.get("source") == "USER_EXPLICIT":
            ts = parse_iso_epoch(str(obj.get("created_at") or ""))
            if ts >= summary.last_user_epoch:
                summary.last_user_epoch = ts
                summary.last_user_text = extract_user_request_body(str(obj.get("content") or ""))
        summary.last_type = tp
        summary.last_status = str(obj.get("status") or "")
        summary.last_content = str(obj.get("content") or "")
    return summary


def extract_user_request_body(raw: str) -> str:
    # 兩段式線性搜尋取代跨行萬用字元，避免未閉合 <USER_REQUEST> 觸發 O(N^2) 回溯
    m_open = re.search(r"<USER_REQUEST(?:\s[^<>]*)?>", raw, re.IGNORECASE)
    if m_open is not None:
        m_close = re.search(r"</USER_REQUEST>", raw[m_open.end() :], re.IGNORECASE)
        body = raw[m_open.end() : m_open.end() + m_close.start()] if m_close is not None else raw
    else:
        body = raw
    return re.sub(r"\s+", " ", body).strip()


_ANCHOR_TRUNCATED_SENTINEL = (
    "Awaiting owner approval: handoff anchor exceeded read limit (fail-closed)."
)
_SEC5_COUNT_WORDS = r"(?:files|touched|changed|items|tests)"
_SEC5_HEADING_RE = re.compile(
    rf"(?m)^ {{0,3}}(#{{1,4}})\s*5\.?(?:\s+(?!{_SEC5_COUNT_WORDS}\b)|$)",
    re.IGNORECASE,
)


def extract_anchor_section5(
    raw_text: str,
    *,
    strip_fenced_fn: Any = None,
    heading_re: Any = _SEC5_HEADING_RE,
    count_words: str = _SEC5_COUNT_WORDS,
) -> str:
    """
    從原始交接筆記擷取最淺層第五節區塊，並保留切點前尚未閉合的頂層 CommonMark 圍欄上下文。
    原因：直接於標題處切片會丟棄前段未閉合的 ``` / ~~~，導致圍欄內的範例 <!-- radar-state:... --> 被誤判為有效契約。
    """
    if not raw_text:
        return ""
    raw_norm = (
        raw_text.replace("\r\n", "\n")
        .replace("\r", "\n")
        .replace("\u2028", "\n")
        .replace("\u2029", "\n")
    )
    stripper = _strip_fenced_code if strip_fenced_fn is None else strip_fenced_fn
    txt = stripper(raw_norm)
    if not txt.strip():
        return ""
    if heading_re is None:
        return txt
    headings = list(heading_re.finditer(txt))
    if not headings:
        return txt
    # 取最淺層級（如 ## 5.）的首個匹配，防止巢狀 ### 5. 或 #### 5. files changed 取代前面之安全閘門
    min_level = min(len(m.group(1)) for m in headings)
    chosen = next(m for m in headings if len(m.group(1)) == min_level)
    sec = txt[chosen.start() :]
    next_sec = re.search(
        rf"(?m)^ {{0,3}}#{{1,{min_level}}}\s*6\.?(?:\s+(?!{count_words}\b)|$)",
        sec[1:],
        re.IGNORECASE,
    )
    sec5 = sec[: next_sec.start() + 1] if next_sec else sec

    # 在原始未剝除行上重播至切點行號以確認頂層圍欄是否仍開啟（已閉合圍欄若因 info string 含閘門詞保留首行，於此仍能正確判定已閉合）
    chosen_line_idx = txt[: chosen.start()].count("\n")
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw_ln in raw_norm.split("\n")[:chosen_line_idx]:
        if not in_fence:
            m_open = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", raw_ln)
            if m_open:
                marker = m_open.group(1)
                rest = m_open.group(2)
                if not (marker[0] == "`" and "`" in rest):
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
        else:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", raw_ln):
                in_fence = False
    if in_fence:
        # 以雙換行隔離補回之未閉合圍欄首行，避免下游段落級行內反引號剝除與第五節內文反引號意外配對
        return f"{fence_char * fence_len}\n\n{sec5}"
    return sec5


def read_anchor_section5(relay: Optional[Dict[str, Any]]) -> str:
    """讀取 Compaction Guard 交接筆記第五節（優先不可變 snapshot_path、O_NOFOLLOW 防 symlink/FIFO、超長時 fail-closed）。"""
    if not isinstance(relay, dict):
        return ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for key in ("snapshot_path", "anchor_path"):
        p = str(relay.get(key) or "")
        if not p:
            continue
        try:
            fd = os.open(p, flags)
        except (OSError, ValueError):
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 0:
                continue
            if st.st_size > MAX_RPC_BYTES:
                return _ANCHOR_TRUNCATED_SENTINEL
            set_blocking = getattr(os, "set_blocking", None)
            if set_blocking is not None:
                try:
                    set_blocking(fd, True)
                except OSError:
                    pass
            chunks: List[bytes] = []
            total = 0
            limit = MAX_RPC_BYTES + 1
            while total < limit:
                part = os.read(fd, min(65536, limit - total))
                if not part:
                    break
                chunks.append(part)
                total += len(part)
            if total > MAX_RPC_BYTES:
                return _ANCHOR_TRUNCATED_SENTINEL
            raw = b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            continue
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        # 若交接筆記超過讀取上限，必須 fail-closed，避免靜默截斷位於 256 KB 之後的第五節核准閘門
        if len(raw) > MAX_RPC_BYTES:
            return _ANCHOR_TRUNCATED_SENTINEL
        sec5 = extract_anchor_section5(raw)
        if sec5:
            return sec5
    return ""
