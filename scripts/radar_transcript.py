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
import sys
from typing import Any, Dict, List, Optional, Set, Tuple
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

    bindings_dir = os.path.join(anchor_root, ".bindings")
    if os.path.isdir(bindings_dir):
        for fp in sorted(glob.glob(os.path.join(bindings_dir, "*.json"))):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    b = json.load(f)
                if not isinstance(b, dict):
                    continue
                op_id = str(b.get("operation_id") or "").strip()
                if op_id:
                    store.bindings_by_op[op_id] = b
            except (OSError, ValueError, RecursionError):
                continue

    completed_ops: Set[Tuple[str, str]] = set()
    relays_dir = os.path.join(anchor_root, ".relays")
    if os.path.isdir(relays_dir):
        for fp in sorted(glob.glob(os.path.join(relays_dir, "*.json"))):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    r = json.load(f)
                if not isinstance(r, dict):
                    continue
                src = str(r.get("source_cid") or "").strip()
                dst = str(r.get("spawned_cid") or "").strip()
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
            except (OSError, ValueError, RecursionError):
                continue

    ops_dir = os.path.join(anchor_root, ".operations")
    if os.path.isdir(ops_dir):
        for fp in sorted(glob.glob(os.path.join(ops_dir, "cid-*.json"))):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    op = json.load(f)
                if not isinstance(op, dict):
                    continue
                src = str(op.get("source_cid") or "").strip()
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
            except (OSError, ValueError, RecursionError):
                continue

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
    tf = os.path.join(brain_root, cid, ".system_generated", "logs", "transcript.jsonl")
    summary = TranscriptSummary()
    if not os.path.isfile(tf):
        return summary
    summary.exists = True
    try:
        with open(tf, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return summary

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
    m = re.search(r"<USER_REQUEST>\s*([\s\S]*?)\s*</USER_REQUEST>", raw)
    body = m.group(1) if m else raw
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
    """讀取 Compaction Guard 交接筆記第五節（優先不可變 snapshot_path、超長時 fail-closed，並避開檔數／巢狀子標覆寫閘門）。"""
    if not isinstance(relay, dict):
        return ""
    for key in ("snapshot_path", "anchor_path"):
        p = str(relay.get(key) or "")
        if p and os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    raw = f.read(MAX_RPC_BYTES + 1)
                # 若交接筆記超過讀取上限，必須 fail-closed，避免靜默截斷位於 256 KB 之後的第五節核准閘門
                if len(raw) > MAX_RPC_BYTES:
                    return _ANCHOR_TRUNCATED_SENTINEL
                txt = _strip_fenced_code(raw)
                if not txt.strip():
                    continue
                headings = list(_SEC5_HEADING_RE.finditer(txt))
                if headings:
                    # 取最淺層級（如 ## 5.）的首個匹配，防止巢狀 ### 5. 或 #### 5. files changed 取代前面之安全閘門
                    min_level = min(len(m.group(1)) for m in headings)
                    chosen = next(m for m in headings if len(m.group(1)) == min_level)
                    sec = txt[chosen.start():]
                    next_sec = re.search(
                        rf"(?m)^ {{0,3}}#{{1,{min_level}}}\s*6\.?(?:\s+(?!{_SEC5_COUNT_WORDS}\b)|$)",
                        sec[1:],
                        re.IGNORECASE,
                    )
                    return sec[: next_sec.start() + 1] if next_sec else sec
                return txt
            except OSError:
                continue
    return ""
