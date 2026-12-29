#!/usr/bin/env python3
"""
檔案用途：提供本機專案目錄對應表、Compaction Guard 選配交接庫（AnchorLineageStore）、輕量 transcript.jsonl 掃描與第五節閘門擷取。
設計邊界：僅依賴 Python 3.9+ 標準函式庫與下層 radar_rpc / radar_text_hygiene，絕不讀取巨型 transcript_full.jsonl，超長交接筆記一律 fail-closed。
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import hashlib
import json
import os
import re
import stat
import sys
import time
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
    "read_anchor_section5",
]


def load_projects_map(config_root: str) -> Dict[str, Tuple[str, str]]:
    """讀取 ~/.gemini/config/projects/*.json，回傳 project_id -> (project_name, workspace_path)，防堵 symlink/FIFO/超大檔。"""
    projects_dir = os.path.join(config_root, "projects")
    mapping: Dict[str, Tuple[str, str]] = {}
    clean_cfg = config_root.rstrip(os.sep) or config_root if config_root else ""
    if not clean_cfg or os.path.islink(clean_cfg) or os.path.islink(projects_dir) or not os.path.isdir(projects_dir):
        return mapping
    real_proj_dir = os.path.realpath(projects_dir)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    # 以 os.listdir 取代 glob.glob，避免目錄路徑含 "[" / "]" 等萬用字元時靜默漏讀
    try:
        json_names = sorted(name for name in os.listdir(projects_dir) if name.endswith(".json"))
    except OSError:
        return mapping
    for base_name in json_names:
        fp = os.path.join(projects_dir, base_name)
        try:
            if stat.S_ISLNK(os.lstat(fp).st_mode):
                continue
            real_fp = os.path.realpath(fp)
            if os.path.commonpath([real_proj_dir, real_fp]) != real_proj_dir or real_fp == real_proj_dir:
                continue
            fd = os.open(fp, flags)
        except (OSError, ValueError):
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 0 or st.st_size > MAX_RPC_BYTES:
                continue
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, MAX_RPC_BYTES + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RPC_BYTES:
                    chunks = []
                    break
                chunks.append(chunk)
            if not chunks:
                continue
            data = json.loads(b"".join(chunks).decode("utf-8"))
            if not isinstance(data, dict):
                continue
            raw_pid = data.get("id")
            if not isinstance(raw_pid, str):
                continue
            pid = raw_pid.strip()
            if not pid:
                continue
            raw_name = data.get("name")
            name = (raw_name if isinstance(raw_name, str) and raw_name.strip() else pid[:8]).strip()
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
        except (OSError, UnicodeDecodeError, ValueError, TypeError, RecursionError):
            continue
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
    return mapping


@dataclass
class AnchorLineageStore:
    available: bool = False
    outgoing_by_source: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    incoming_by_spawned: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    bindings_by_op: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pending_ops_by_source: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def load_anchor_store(anchor_root: str) -> AnchorLineageStore:
    """選配讀取 Compaction Guard 資料；若使用者未安裝該插件或根目錄為 symlink 則 fail-closed 回傳空結構。"""
    store = AnchorLineageStore()
    clean_root = anchor_root.rstrip(os.sep) or anchor_root if anchor_root else ""
    if not clean_root or os.path.islink(clean_root) or not os.path.isdir(clean_root):
        return store
    anchor_root = clean_root
    store.available = True
    real_anchor_root = os.path.realpath(anchor_root)

    # 將檔案安全輔助封裝於函式內部，維持頂層 __all__ 與無環依賴契約不變，同時防堵 symlink、FIFO 阻塞與非字串 CID 強制轉型
    binding_file_key_re = re.compile(r"^binding-(cid-[0-9a-f]{24})\.json$")

    def _list_dir_json_names(directory: str, *, prefix: str = "") -> List[str]:
        try:
            return sorted(
                name
                for name in os.listdir(directory)
                if name.endswith(".json") and (not prefix or name.startswith(prefix))
            )
        except OSError:
            return []

    def _session_key_for_cid(cid: str) -> str:
        c = cid.strip()
        if not c:
            return ""
        if c.startswith("cid-") and len(c) == 28 and re.fullmatch(r"cid-[0-9a-f]{24}", c):
            return c
        return "cid-" + hashlib.sha256(c.encode("utf-8")).hexdigest()[:24]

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

    verified_op_ids: Set[str] = set()
    rejected_op_ids: Set[str] = set()
    bindings_dir = os.path.join(anchor_root, ".bindings")
    if os.path.isdir(bindings_dir) and not _has_symlink((".bindings",)):
        for base_name in _list_dir_json_names(bindings_dir):
            fp = os.path.join(bindings_dir, base_name)
            b = _read_regular_json(fp, (".bindings", base_name))
            if b is None:
                continue
            op_id = str(b.get("operation_id") or "").strip()
            # 若檔名為 binding-cid-<24hex>.json，必須核對內文 spawned_cid 雜湊相符，防堵錯置檔污染 store
            m_key = binding_file_key_re.match(base_name)
            if m_key:
                raw_sp = b.get("spawned_cid")
                if raw_sp is None or (isinstance(raw_sp, str) and not raw_sp.strip()):
                    raw_sp = b.get("child_cid")
                sp_cid = _valid_cid(raw_sp)
                if not sp_cid or _session_key_for_cid(sp_cid) != m_key.group(1):
                    # 具名 binding-cid-<hex> 校驗失敗時同步封鎖同 op_id 的未驗證檔名覆蓋
                    if op_id:
                        rejected_op_ids.add(op_id)
                        if op_id not in verified_op_ids:
                            store.bindings_by_op.pop(op_id, None)
                    continue
            if op_id:
                if not m_key and (op_id in verified_op_ids or op_id in rejected_op_ids):
                    continue
                store.bindings_by_op[op_id] = b
                if m_key:
                    verified_op_ids.add(op_id)

    completed_ops: Set[Tuple[str, str]] = set()
    max_relay_epoch = time.time() + 300.0
    relays_dir = os.path.join(anchor_root, ".relays")
    if os.path.isdir(relays_dir) and not _has_symlink((".relays",)):
        for base_name in _list_dir_json_names(relays_dir):
            fp = os.path.join(relays_dir, base_name)
            r = _read_regular_json(fp, (".relays", base_name))
            if r is None:
                continue
            src = _valid_cid(r.get("source_cid"))
            dst = _valid_cid(r.get("spawned_cid"))
            op_id = str(r.get("operation_id") or "").strip()
            rel_ts = _finite_epoch(r.get("created_at"))
            # 排除自指 relay 與超過未來容許窗口之偽造時間戳，防止劫持 incoming_by_spawned
            if src and dst and src == dst:
                continue
            if rel_ts > max_relay_epoch:
                continue
            if src:
                store.outgoing_by_source.setdefault(src, []).append(r)
            if src and dst and op_id:
                completed_ops.add((src, op_id))
            if dst and rel_ts > 0:
                prev = store.incoming_by_spawned.get(dst)
                if not prev or rel_ts >= _finite_epoch(prev.get("created_at")):
                    store.incoming_by_spawned[dst] = r

    ops_dir = os.path.join(anchor_root, ".operations")
    if os.path.isdir(ops_dir) and not _has_symlink((".operations",)):
        for base_name in _list_dir_json_names(ops_dir, prefix="cid-"):
            fp = os.path.join(ops_dir, base_name)
            op = _read_regular_json(fp, (".operations", base_name))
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


def inspect_transcript(brain_root: str, cid: str) -> TranscriptSummary:
    """只掃描輕量 transcript.jsonl 取得最後狀態與最新使用者發言時間，避免載入巨型 transcript_full.jsonl。"""
    summary = TranscriptSummary()
    clean_brain = brain_root.rstrip(os.sep) or brain_root if brain_root else ""
    if not isinstance(cid, str) or not clean_brain or os.path.islink(clean_brain) or not os.path.isdir(clean_brain):
        return summary
    brain_root = clean_brain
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
            cr = raw_bytes.find(b"\r")
            if nl == -1:
                sep = cr
            elif cr == -1:
                sep = nl
            else:
                sep = nl if nl < cr else cr
            # 遇 CRLF 須完整跳過兩個位元組，避免殘留開頭 LF 導致 step_count 多算 1
            step = 2 if (sep != -1 and raw_bytes[sep : sep + 2] == b"\r\n") else 1
            raw_bytes = raw_bytes[sep + step :] if sep != -1 else b""
        # 僅依 \r\n / \r / \n 切分 JSONL，避免未轉義 \u2028/\u2029/\x85 撕裂單行 JSON 造成跨模組 split-brain
        lines = [ln for ln in re.split(r"\r\n|\r|\n", raw_bytes.decode("utf-8", errors="replace"))]
        if lines and lines[-1] == "":
            lines.pop()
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


def read_anchor_section5(relay: Optional[Dict[str, Any]]) -> str:
    """讀取 Compaction Guard 交接筆記第五節（以 O_NOFOLLOW|O_NONBLOCK 拒讀 symlink/FIFO、超長時 fail-closed）。"""
    if not isinstance(relay, dict):
        return ""
    if relay.get("_unsafe_snapshot_fail_closed") is True:
        return _ANCHOR_TRUNCATED_SENTINEL
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for key in ("snapshot_path", "anchor_path"):
        raw_p = relay.get(key)
        p = raw_p if isinstance(raw_p, str) else ""
        if not p:
            continue
        if "\x00" in p:
            # 含 NUL 的 snapshot_path 視為毀損或惡意路徑，必須 fail-closed 不可靜默降級讀取 anchor_path
            if key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        # 若路徑任一非系統父目錄為 symlink，拒絕跟隨讀取；snapshot_path 若存在卻不安全則 fail-closed 不降級至 anchor_path
        abs_p = os.path.abspath(p)
        cur_p = os.path.dirname(abs_p)
        parent_sym = False
        while cur_p and cur_p != os.path.dirname(cur_p):
            if os.path.islink(cur_p):
                real_cur = os.path.realpath(cur_p)
                if not (cur_p in ("/var", "/tmp", "/etc") and real_cur == f"/private{cur_p}"):
                    parent_sym = True
                    break
            cur_p = os.path.dirname(cur_p)
        if parent_sym:
            if key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        try:
            st_l = os.lstat(p)
        except OSError as exc:
            # 僅在快照檔確實不存在（ENOENT）時允許降級讀取 anchor_path；其餘 I/O 或權限錯誤一律 fail-closed
            if exc.errno == errno.ENOENT:
                continue
            if key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        except (UnicodeEncodeError, ValueError):
            # 檔名含孤立 surrogate 等無效 Unicode 時 fail-closed，避免例外逃逸中斷掃描或降級讀取 anchor_path
            if key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISREG(st_l.st_mode):
            if key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        try:
            fd = os.open(p, flags)
        except OSError as exc:
            # 僅 ENOENT 允許降級讀取 anchor_path；EACCES/ELOOP 等錯誤須 fail-closed 避免繞過受保護快照
            if exc.errno != errno.ENOENT and key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        except (UnicodeEncodeError, ValueError):
            if key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size < 0:
                if key == "snapshot_path":
                    return _ANCHOR_TRUNCATED_SENTINEL
                continue
            chunks: List[bytes] = []
            total = 0
            limit = MAX_RPC_BYTES + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                total += len(chunk)
                chunks.append(chunk)
            raw = b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            if key == "snapshot_path":
                return _ANCHOR_TRUNCATED_SENTINEL
            continue
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        # 若交接筆記超過讀取上限，必須 fail-closed，避免靜默截斷位於 256 KB 之後的第五節核准閘門
        if len(raw) > MAX_RPC_BYTES or total > MAX_RPC_BYTES:
            return _ANCHOR_TRUNCATED_SENTINEL
        txt = _strip_fenced_code(raw)
        if not txt.strip():
            continue
        headings = list(_SEC5_HEADING_RE.finditer(txt))
        if headings:
            # 預編譯分層 Section 6 正則並以 pos 參數原地搜尋，避免 txt[search_from:] 反覆複製字串退化為 O(N^2)
            sec6_res = {
                lvl: re.compile(
                    rf"(?m)^ {{0,3}}#{{1,{lvl}}}\s*6\.?(?:\s+(?!{_SEC5_COUNT_WORDS}\b)|$)",
                    re.IGNORECASE,
                )
                for lvl in (1, 2, 3, 4)
            }
            sections: List[str] = []
            covered_end = 0
            emitted_len = 0
            for h in headings:
                if h.start() < covered_end:
                    continue
                h_level = len(h.group(1))
                next_sec = sec6_res[h_level].search(txt, h.start() + 1)
                end_idx = next_sec.start() if next_sec else len(txt)
                chunk = txt[h.start():end_idx]
                sections.append(chunk)
                emitted_len += len(chunk)
                covered_end = end_idx
                if emitted_len > MAX_RPC_BYTES:
                    return _ANCHOR_TRUNCATED_SENTINEL
            return "\n".join(sections)
        return txt
    return ""
