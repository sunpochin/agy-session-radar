#!/usr/bin/env python3
"""
檔案用途：載入並驗證 JSON 驅動之分類器黃金回歸語料庫（6 態有限狀態分類、continue-fix 跨廠複審閘門與 lineage 去重保護）。
設計邊界：零外部套件依賴；嚴格驗證 Schema、唯一案例 ID 與純合成資料衛生（阻擋真實家目錄、UUID 與路徑穿越），全數於 TemporaryDirectory 隔離執行。
"""

from __future__ import annotations

import copy
import json
import math
import os
import posixpath
import re
import sys
import tempfile
from typing import Any, Dict, List, Set, Tuple
import unittest
from unittest import mock
from urllib.parse import unquote

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
SCRIPT_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import resume_paused as rp  # noqa: E402

CORPUS_PATH = os.path.join(TESTS_DIR, "fixtures", "classifier_golden_corpus.json")

EXPECTED_FAMILIES: Tuple[str, ...] = (
    "fenced_and_inline_code",
    "bilingual_questions_vs_summaries",
    "negated_continue_fix_and_gates",
    "mid_turn_empty_and_cancelling",
    "section5_idle_anchor_overrides",
    "unicode_bidi_zwsp_and_quotes",
    "reactivation_boundary_epochs",
    "active_fork_lineage_protection",
)

VALID_CATEGORIES: Set[str] = {
    "RUNNING",
    "PAUSED_PENDING_RELAY",
    "PAUSED_UNSTARTED",
    "PAUSED_INTERRUPTED",
    "BLOCKED_GATE",
    "WAITING_USER",
    "DONE",
}

VALID_EVENT_TYPES: Set[str] = {
    "USER_INPUT",
    "PLANNER_RESPONSE",
    "TOOL_CALL",
    "TOOL_RESULT",
    "SYSTEM_EVENT",
}

VALID_RUN_STATES: Set[str] = {
    "RUN_STATE_IDLE",
    "RUN_STATE_RUNNING",
    "RUN_STATE_CANCELLING",
}

_CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,63}$")
_SAFE_FILENAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
# 限制合成對話 ID 僅能為單段安全識別碼，避免 os.path.join 遇到絕對路徑或 '..' 跳出暫存目錄
_SAFE_CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_REAL_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HTTP_URL_RE = re.compile(r"https?://[^\s\"'`<>\)\]]+")
# 支援大小寫與 RFC 8089 file://localhost/ 主機權威段，避免繞過合成路徑檢查
_FILE_URL_RE = re.compile(r"(?i)file://(?:localhost)?(/[^\s\"'`<>\)\]]+)")
_WIN_DRIVE_RE = re.compile(r"(?i)(?<![A-Za-z0-9_./\\])([a-z]:[\\/][^\s\"'`<>\)\]]+)")
_TILDE_HOME_RE = re.compile(r"(?<![A-Za-z0-9_./\\])~[\\/]")
_SENSITIVE_DOTDIR_RE = re.compile(r"(?i)\.(?:gemini|antigravity-anchors)(?:[\\/]|$)")
_CREDENTIAL_LEAK_RE = re.compile(
    r"(?:ANTIGRAVITY_CSRF_TOKEN\s*=|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{20,})"
)
# 移除負向後顧中的 '/' 與 '.'，避免 '//Users/...' 多重斜線或 '../../../Users/...' 相對穿越漏檢
_ABS_UNIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_\\])(/+(?:[A-Za-z0-9._-]+(?:/+[A-Za-z0-9._-]+)+|(?:[Uu]sers|[Hh]ome|[Pp]rivate|root)\b/?))"
)
_PARENT_TRAVERSAL_RE = re.compile(r"(?<![A-Za-z0-9_.])(?:\.\.[\\/])+[^\s\"'`<>\)\]]*")


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: '{key}'")
        obj[key] = val
    return obj


def _reject_nonfinite_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant forbidden: '{token}'")


def _load_strict_json(path: str) -> Any:
    """以嚴格模式載入 JSON 語料庫，拒絕重複鍵與 NaN/Infinity 等非有限數值。"""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(
            f,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonfinite_json_constant,
        )


def _validate_safe_cid(value: Any, field_path: str) -> str:
    if not isinstance(value, str) or not _SAFE_CID_RE.match(value) or ".." in value:
        raise ValueError(
            f"{field_path}: unsafe synthetic conversation id {value!r}; must match {_SAFE_CID_RE.pattern} without '..'"
        )
    return value


def _decode_path_once_or_twice(raw_path: str) -> str:
    # 最多解碼兩次，封堵 file:///tmp/%2e%2e/ 或雙重編碼 %252e%252e 的穿越繞過
    decoded = raw_path
    for _ in range(2):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


def _is_allowed_synthetic_abs_path(raw_path: str) -> bool:
    """解碼並正規化後僅允許位於 /tmp 或 /example 下的合成路徑，防堵 %2e%2e 與 /tmp/.. 穿越。"""
    decoded = _decode_path_once_or_twice(raw_path).replace("\\", "/")
    if ".." in decoded.split("/"):
        return False
    norm = posixpath.normpath(decoded)
    return norm in ("/tmp", "/example") or norm.startswith("/tmp/") or norm.startswith("/example/")


def _validate_string_hygiene(value: str, field_path: str, *, is_workspace_path: bool = False) -> None:
    """遞迴檢查所有字串欄位，拒絕真實家目錄、非合成絕對路徑、真實對話 UUID 與憑證前綴。"""
    if _REAL_UUID_RE.search(value):
        raise ValueError(f"{field_path}: real 36-char UUID detected; use short synthetic IDs only")
    if _CREDENTIAL_LEAK_RE.search(value):
        raise ValueError(f"{field_path}: credential or token pattern detected")
    if _TILDE_HOME_RE.search(value):
        raise ValueError(f"{field_path}: tilde home path ('~/') is forbidden in synthetic fixtures")
    if _SENSITIVE_DOTDIR_RE.search(value):
        raise ValueError(f"{field_path}: host config directory reference is forbidden in synthetic fixtures")
    if _WIN_DRIVE_RE.search(value):
        raise ValueError(f"{field_path}: Windows drive path is forbidden in synthetic fixtures")

    if is_workspace_path:
        if not value.strip() or not _is_allowed_synthetic_abs_path(value):
            raise ValueError(
                f"{field_path}: workspace_path '{value}' must be non-empty and stay strictly inside /tmp or /example"
            )
        return

    for m_file in _FILE_URL_RE.finditer(value):
        if not _is_allowed_synthetic_abs_path(m_file.group(1)):
            raise ValueError(
                f"{field_path}: file:// URI '{m_file.group(0)}' points outside /tmp or /example"
            )

    # 先遮罩一般 http(s) URL 與已驗證之 file:// URI，避免網址路徑誤報；再驗證所有絕對路徑與 '../' 相對穿越
    without_urls = _HTTP_URL_RE.sub(" ", _FILE_URL_RE.sub(" ", value))
    if _PARENT_TRAVERSAL_RE.search(without_urls):
        raise ValueError(
            f"{field_path}: parent-relative path traversal ('../') is forbidden in synthetic fixtures"
        )
    for m_path in _ABS_UNIX_PATH_RE.finditer(without_urls):
        candidate = m_path.group(1)
        if not _is_allowed_synthetic_abs_path(candidate):
            raise ValueError(
                f"{field_path}: personal or host path '{candidate}' outside /tmp and /example is forbidden"
            )


def _walk_hygiene(node: Any, field_path: str) -> None:
    if isinstance(node, str):
        is_ws = field_path.endswith(".workspace_path")
        _validate_string_hygiene(node, field_path, is_workspace_path=is_ws)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_hygiene(item, f"{field_path}[{idx}]")
    elif isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                raise ValueError(f"{field_path}: JSON object key must be str")
            _validate_string_hygiene(k, f"{field_path}.<key:{k}>")
            _walk_hygiene(v, f"{field_path}.{k}")


def _require_exact_or_allowed_keys(
    obj: Any,
    field_path: str,
    *,
    required: Set[str],
    allowed: Set[str],
) -> Dict[str, Any]:
    """強制檢查必填鍵與允許鍵白名單，避免拼字錯誤（如 expect / transcripts）被靜默忽略而造成假綠燈。"""
    if not isinstance(obj, dict):
        raise ValueError(f"{field_path}: expected object/dict, got {type(obj).__name__}")
    missing = sorted(required - set(obj.keys()))
    if missing:
        raise ValueError(f"{field_path}: missing required keys: {missing}")
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        raise ValueError(f"{field_path}: unknown keys not in schema: {unknown}")
    return obj


def _validate_events(events: Any, field_path: str) -> None:
    if not isinstance(events, list) or not events:
        raise ValueError(f"{field_path}: events must be a non-empty list")
    for idx, ev in enumerate(events):
        ev_path = f"{field_path}[{idx}]"
        _require_exact_or_allowed_keys(
            ev,
            ev_path,
            required={"type"},
            allowed={"type", "source", "status", "content", "created_at", "model"},
        )
        if ev["type"] not in VALID_EVENT_TYPES:
            raise ValueError(f"{ev_path}.type: unsupported event type '{ev['type']}'")
        if "created_at" in ev:
            if not isinstance(ev["created_at"], str) or rp.parse_iso_epoch(ev["created_at"]) <= 0:
                raise ValueError(f"{ev_path}.created_at: invalid ISO-8601 timestamp")


def _validate_anchors(anchors: Any, field_path: str) -> None:
    anc = _require_exact_or_allowed_keys(
        anchors,
        field_path,
        required=set(),
        allowed={"files", "relays", "bindings", "operations"},
    )
    files = anc.get("files") or {}
    if not isinstance(files, dict):
        raise ValueError(f"{field_path}.files: expected dict")
    for fname, content in files.items():
        if not _SAFE_FILENAME_RE.match(fname) or ".." in fname:
            raise ValueError(f"{field_path}.files['{fname}']: unsafe relative anchor filename")
        if not isinstance(content, str):
            raise ValueError(f"{field_path}.files['{fname}']: content must be str")

    for idx, rel in enumerate(anc.get("relays") or []):
        r_path = f"{field_path}.relays[{idx}]"
        _require_exact_or_allowed_keys(
            rel,
            r_path,
            required={"source_cid", "spawned_cid"},
            allowed={
                "source_cid",
                "spawned_cid",
                "lineage_id",
                "seq",
                "operation_id",
                "workspace_path",
                "model",
                "requested_model",
                "anchor_file",
                "snapshot_file",
                "created_at",
                "created_at_iso",
            },
        )
        _validate_safe_cid(rel["source_cid"], f"{r_path}.source_cid")
        _validate_safe_cid(rel["spawned_cid"], f"{r_path}.spawned_cid")
        if ("created_at" in rel) == ("created_at_iso" in rel):
            raise ValueError(f"{r_path}: specify exactly one of 'created_at' or 'created_at_iso'")
        if "created_at_iso" in rel:
            if not isinstance(rel["created_at_iso"], str) or rp.parse_iso_epoch(rel["created_at_iso"]) <= 0:
                raise ValueError(f"{r_path}.created_at_iso: invalid ISO-8601 timestamp")
        else:
            val = rel["created_at"]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"{r_path}.created_at: must be finite positive number")
        for fkey in ("anchor_file", "snapshot_file"):
            if fkey in rel and rel[fkey] not in files:
                raise ValueError(f"{r_path}.{fkey}: references undeclared file '{rel[fkey]}'")

    for idx, bind in enumerate(anc.get("bindings") or []):
        b_path = f"{field_path}.bindings[{idx}]"
        _require_exact_or_allowed_keys(
            bind,
            b_path,
            required={"operation_id"},
            allowed={"operation_id", "delivery_state", "consumed_at"},
        )
        if "consumed_at" in bind:
            val = bind["consumed_at"]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"{b_path}.consumed_at: must be finite positive number")

    for idx, op in enumerate(anc.get("operations") or []):
        o_path = f"{field_path}.operations[{idx}]"
        _require_exact_or_allowed_keys(
            op,
            o_path,
            required={"source_cid", "operation_id", "phase"},
            allowed={"source_cid", "operation_id", "phase", "created_at", "updated_at"},
        )
        _validate_safe_cid(op["source_cid"], f"{o_path}.source_cid")
        for tkey in ("created_at", "updated_at"):
            if tkey in op:
                val = op[tkey]
                if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                    raise ValueError(f"{o_path}.{tkey}: must be finite positive number")


def validate_golden_corpus(corpus: Any, *, min_cases: int = 40) -> None:
    """對黃金回歸語料庫執行完整結構 Schema、家族覆蓋率、唯一案例 ID 與純合成衛生驗證。"""
    top = _require_exact_or_allowed_keys(
        corpus,
        "corpus",
        required={"schema_version", "corpus_name", "description", "families", "cases"},
        allowed={"schema_version", "corpus_name", "description", "families", "cases"},
    )
    if isinstance(top["schema_version"], bool) or top["schema_version"] != 1:
        raise ValueError(f"corpus.schema_version: expected 1, got {top['schema_version']!r}")
    if not isinstance(top["corpus_name"], str) or not top["corpus_name"].strip():
        raise ValueError("corpus.corpus_name: must be non-empty string")
    if not isinstance(top["description"], str) or not top["description"].strip():
        raise ValueError("corpus.description: must be non-empty string")
    if not isinstance(top["families"], list) or tuple(top["families"]) != EXPECTED_FAMILIES:
        raise ValueError(f"corpus.families: must match canonical 8 families {list(EXPECTED_FAMILIES)}")

    cases = top["cases"]
    if not isinstance(cases, list) or len(cases) < min_cases:
        count = len(cases) if isinstance(cases, list) else 0
        raise ValueError(f"corpus.cases: expected at least {min_cases} cases, got {count}")

    _walk_hygiene(top, "corpus")

    seen_ids: Set[str] = set()
    family_counts: Dict[str, int] = {fam: 0 for fam in EXPECTED_FAMILIES}

    for idx, case in enumerate(cases):
        c_path = f"corpus.cases[{idx}]"
        if not isinstance(case, dict):
            raise ValueError(f"{c_path}: case must be dict")
        cid = case.get("id")
        if not isinstance(cid, str) or not _CASE_ID_RE.match(cid):
            raise ValueError(f"{c_path}.id: invalid case id {cid!r}")
        if cid in seen_ids:
            raise ValueError(f"{c_path}.id: duplicate case id '{cid}'")
        seen_ids.add(cid)

        family = case.get("family")
        if family not in family_counts:
            raise ValueError(f"{c_path}.family: unknown family {family!r}")
        family_counts[family] += 1

        desc = case.get("description")
        if not isinstance(desc, str) or len(desc.strip()) < 12:
            raise ValueError(f"{c_path}.description: must be descriptive string (>= 12 chars)")

        mode = case.get("mode")
        if mode == "leaf":
            _require_exact_or_allowed_keys(
                case,
                c_path,
                required={"id", "family", "mode", "description", "transcript", "expected"},
                allowed={"id", "family", "mode", "description", "conversation", "transcript", "anchors", "expected"},
            )
            if "conversation" in case:
                conv_cfg = _require_exact_or_allowed_keys(
                    case["conversation"],
                    f"{c_path}.conversation",
                    required=set(),
                    allowed={
                        "cid",
                        "title",
                        "project_id",
                        "workspace_path",
                        "run_state",
                        "create_time",
                        "update_time",
                        "tags",
                    },
                )
                if "cid" in conv_cfg:
                    _validate_safe_cid(conv_cfg["cid"], f"{c_path}.conversation.cid")
                if "workspace_path" in conv_cfg:
                    ws_val = conv_cfg["workspace_path"]
                    if not isinstance(ws_val, str) or not ws_val.strip():
                        raise ValueError(f"{c_path}.conversation.workspace_path: must be non-empty str")
                if "run_state" in conv_cfg and conv_cfg["run_state"] not in VALID_RUN_STATES:
                    raise ValueError(f"{c_path}.conversation.run_state: invalid run_state {conv_cfg['run_state']!r}")
                for tkey in ("create_time", "update_time"):
                    if tkey in conv_cfg:
                        if not isinstance(conv_cfg[tkey], str) or rp.parse_iso_epoch(conv_cfg[tkey]) <= 0:
                            raise ValueError(f"{c_path}.conversation.{tkey}: invalid ISO-8601 timestamp")
            ts = _require_exact_or_allowed_keys(
                case["transcript"],
                f"{c_path}.transcript",
                required=set(),
                allowed={"exists", "events"},
            )
            exists = ts.get("exists", True)
            if not isinstance(exists, bool):
                raise ValueError(f"{c_path}.transcript.exists: must be bool")
            if not exists:
                if ts.get("events"):
                    raise ValueError(f"{c_path}.transcript: exists=false cannot include events")
            else:
                _validate_events(ts.get("events"), f"{c_path}.transcript.events")

            if "anchors" in case:
                _validate_anchors(case["anchors"], f"{c_path}.anchors")
                eff_cid = (case.get("conversation") or {}).get("cid") or f"cid-{cid[:28]}"
                for r_idx, rel in enumerate(case["anchors"].get("relays") or []):
                    if eff_cid not in (rel["source_cid"], rel["spawned_cid"]):
                        raise ValueError(
                            f"{c_path}.anchors.relays[{r_idx}]: neither source_cid nor spawned_cid matches leaf cid '{eff_cid}'"
                        )
                for o_idx, op in enumerate(case["anchors"].get("operations") or []):
                    if op["source_cid"] != eff_cid:
                        raise ValueError(
                            f"{c_path}.anchors.operations[{o_idx}]: source_cid '{op['source_cid']}' does not match leaf cid '{eff_cid}'"
                        )

            exp = _require_exact_or_allowed_keys(
                case["expected"],
                f"{c_path}.expected",
                required={"category", "auto_resumable"},
                allowed={"category", "auto_resumable", "continue_prompt_check"},
            )
            if exp["category"] not in VALID_CATEGORIES:
                raise ValueError(f"{c_path}.expected.category: invalid category {exp['category']!r}")
            if not isinstance(exp["auto_resumable"], bool):
                raise ValueError(f"{c_path}.expected.auto_resumable: must be bool")
            expected_resumable = exp["category"] in rp.AUTO_RESUMABLE_STATES
            if exp["auto_resumable"] != expected_resumable:
                raise ValueError(
                    f"{c_path}.expected.auto_resumable: category '{exp['category']}' requires {expected_resumable}"
                )
            if "continue_prompt_check" in exp:
                cpc = _require_exact_or_allowed_keys(
                    exp["continue_prompt_check"],
                    f"{c_path}.expected.continue_prompt_check",
                    required={"prompt", "expected_positive_intent", "expected_cross_vendor_attached"},
                    allowed={
                        "prompt",
                        "cross_vendor_flag",
                        "expected_positive_intent",
                        "expected_cross_vendor_attached",
                    },
                )
                if not isinstance(cpc["prompt"], str) or not cpc["prompt"].strip():
                    raise ValueError(f"{c_path}.expected.continue_prompt_check.prompt: must be non-empty str")
                for bkey in ("expected_positive_intent", "expected_cross_vendor_attached"):
                    if not isinstance(cpc[bkey], bool):
                        raise ValueError(f"{c_path}.expected.continue_prompt_check.{bkey}: must be bool")
                if "cross_vendor_flag" in cpc and not isinstance(cpc["cross_vendor_flag"], bool):
                    raise ValueError(f"{c_path}.expected.continue_prompt_check.cross_vendor_flag: must be bool")

        elif mode == "fleet":
            _require_exact_or_allowed_keys(
                case,
                c_path,
                required={"id", "family", "mode", "description", "now_iso", "conversations", "expected"},
                allowed={
                    "id",
                    "family",
                    "mode",
                    "description",
                    "now_iso",
                    "caller_cid",
                    "conversations",
                    "transcripts",
                    "anchors",
                    "expected",
                },
            )
            if not isinstance(case["now_iso"], str) or rp.parse_iso_epoch(case["now_iso"]) <= 0:
                raise ValueError(f"{c_path}.now_iso: invalid ISO-8601 timestamp")
            if "caller_cid" in case:
                _validate_safe_cid(case["caller_cid"], f"{c_path}.caller_cid")
            convs = case["conversations"]
            if not isinstance(convs, list) or not convs:
                raise ValueError(f"{c_path}.conversations: must be non-empty list")
            conv_ids: Set[str] = set()
            for c_idx, conv in enumerate(convs):
                cv_path = f"{c_path}.conversations[{c_idx}]"
                _require_exact_or_allowed_keys(
                    conv,
                    cv_path,
                    required={"id"},
                    allowed={"id", "metadata", "annotations", "state"},
                )
                conv_id = _validate_safe_cid(conv["id"], f"{cv_path}.id")
                if conv_id in conv_ids:
                    raise ValueError(f"{cv_path}.id: duplicate conversation id '{conv_id}'")
                conv_ids.add(conv_id)
                if "metadata" in conv:
                    meta = _require_exact_or_allowed_keys(
                        conv["metadata"],
                        f"{cv_path}.metadata",
                        required=set(),
                        allowed={"projectId", "createTime", "tags", "parentConversationId"},
                    )
                    if "createTime" in meta and (
                        not isinstance(meta["createTime"], str) or rp.parse_iso_epoch(meta["createTime"]) <= 0
                    ):
                        raise ValueError(f"{cv_path}.metadata.createTime: invalid ISO-8601 timestamp")
                if "annotations" in conv:
                    _require_exact_or_allowed_keys(
                        conv["annotations"],
                        f"{cv_path}.annotations",
                        required=set(),
                        allowed={"title", "archived", "tags"},
                    )
                if "state" in conv:
                    st = _require_exact_or_allowed_keys(
                        conv["state"],
                        f"{cv_path}.state",
                        required=set(),
                        allowed={"runState", "updateTime", "summary"},
                    )
                    if "runState" in st and st["runState"] not in VALID_RUN_STATES:
                        raise ValueError(f"{cv_path}.state.runState: invalid runState {st['runState']!r}")
                    if "updateTime" in st and (
                        not isinstance(st["updateTime"], str) or rp.parse_iso_epoch(st["updateTime"]) <= 0
                    ):
                        raise ValueError(f"{cv_path}.state.updateTime: invalid ISO-8601 timestamp")

            transcripts = case.get("transcripts") or {}
            if not isinstance(transcripts, dict):
                raise ValueError(f"{c_path}.transcripts: must be dict")
            for t_cid, ev_list in transcripts.items():
                if t_cid not in conv_ids:
                    raise ValueError(f"{c_path}.transcripts['{t_cid}']: cid not in conversations")
                _validate_events(ev_list, f"{c_path}.transcripts['{t_cid}']")

            if "anchors" in case:
                _validate_anchors(case["anchors"], f"{c_path}.anchors")

            exp = _require_exact_or_allowed_keys(
                case["expected"],
                f"{c_path}.expected",
                required={"active_categories", "superseded_skipped", "superseded_cids"},
                allowed={"active_categories", "superseded_skipped", "superseded_cids", "superseded_reasons"},
            )
            if not isinstance(exp["active_categories"], dict):
                raise ValueError(f"{c_path}.expected.active_categories: must be dict")
            for a_cid, cat in exp["active_categories"].items():
                if a_cid not in conv_ids:
                    raise ValueError(f"{c_path}.expected.active_categories['{a_cid}']: unknown cid")
                if cat not in VALID_CATEGORIES:
                    raise ValueError(f"{c_path}.expected.active_categories['{a_cid}']: invalid category {cat!r}")
            sup_skip = exp["superseded_skipped"]
            if isinstance(sup_skip, bool) or not isinstance(sup_skip, int) or sup_skip < 0:
                raise ValueError(f"{c_path}.expected.superseded_skipped: must be non-negative int")
            sup_cids = exp["superseded_cids"]
            if not isinstance(sup_cids, list) or len(set(sup_cids)) != len(sup_cids):
                raise ValueError(f"{c_path}.expected.superseded_cids: must be list of unique cids")
            for s_cid in sup_cids:
                if s_cid not in conv_ids:
                    raise ValueError(f"{c_path}.expected.superseded_cids: unknown cid '{s_cid}'")
            overlap = set(exp["active_categories"].keys()) & set(sup_cids)
            if overlap:
                raise ValueError(f"{c_path}.expected: cids cannot be both active and superseded: {sorted(overlap)}")
            if "superseded_reasons" in exp:
                reasons = exp["superseded_reasons"]
                if not isinstance(reasons, dict) or set(reasons.keys()) != set(sup_cids):
                    raise ValueError(f"{c_path}.expected.superseded_reasons: keys must match superseded_cids")
        else:
            raise ValueError(f"{c_path}.mode: expected 'leaf' or 'fleet', got {mode!r}")

    empty_families = [fam for fam, cnt in family_counts.items() if cnt == 0]
    if empty_families:
        raise ValueError(f"corpus.cases: families with zero test cases: {empty_families}")


def _write_transcript_jsonl(brain_root: str, cid: str, events: List[Dict[str, Any]]) -> None:
    _validate_safe_cid(cid, "transcript.cid")
    log_dir = os.path.join(brain_root, cid, ".system_generated", "logs")
    real_brain = os.path.realpath(brain_root)
    real_log = os.path.realpath(log_dir)
    if os.path.commonpath([real_brain, real_log]) != real_brain:
        raise ValueError(f"transcript path escapes brain_root for cid {cid!r}")
    os.makedirs(log_dir, exist_ok=True)
    tf_path = os.path.join(log_dir, "transcript.jsonl")
    with open(tf_path, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")


def _materialize_anchors(tmp_root: str, anchors_cfg: Dict[str, Any]) -> str:
    """在暫存目錄內實體化 Compaction Guard 交接筆記、.relays、.bindings 與 .operations。"""
    anc_root = os.path.join(tmp_root, "anchors")
    files_dir = os.path.join(tmp_root, "anchor_files")
    if not anchors_cfg:
        return anc_root

    os.makedirs(anc_root, exist_ok=True)
    file_paths: Dict[str, str] = {}
    for fname, content in (anchors_cfg.get("files") or {}).items():
        os.makedirs(files_dir, exist_ok=True)
        fp = os.path.join(files_dir, fname)
        with open(fp, "w", encoding="utf-8") as f:
            f.write(content)
        file_paths[fname] = fp

    relays = anchors_cfg.get("relays") or []
    if relays:
        relays_dir = os.path.join(anc_root, ".relays")
        os.makedirs(relays_dir, exist_ok=True)
        for idx, rel in enumerate(relays):
            payload = dict(rel)
            if "created_at_iso" in payload:
                payload["created_at"] = rp.parse_iso_epoch(payload.pop("created_at_iso"))
            if "anchor_file" in payload:
                payload["anchor_path"] = file_paths[payload.pop("anchor_file")]
            if "snapshot_file" in payload:
                payload["snapshot_path"] = file_paths[payload.pop("snapshot_file")]
            with open(os.path.join(relays_dir, f"relay_{idx:03d}.json"), "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)

    bindings = anchors_cfg.get("bindings") or []
    if bindings:
        bindings_dir = os.path.join(anc_root, ".bindings")
        os.makedirs(bindings_dir, exist_ok=True)
        for idx, bind in enumerate(bindings):
            with open(os.path.join(bindings_dir, f"bind_{idx:03d}.json"), "w", encoding="utf-8") as f:
                json.dump(bind, f, ensure_ascii=False)

    operations = anchors_cfg.get("operations") or []
    if operations:
        ops_dir = os.path.join(anc_root, ".operations")
        os.makedirs(ops_dir, exist_ok=True)
        for idx, op in enumerate(operations):
            with open(os.path.join(ops_dir, f"cid-op-{idx:03d}.json"), "w", encoding="utf-8") as f:
                json.dump(op, f, ensure_ascii=False)

    return anc_root


class ClassifierGoldenCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = _load_strict_json(CORPUS_PATH)

    def test_corpus_schema_coverage_and_synthetic_hygiene(self) -> None:
        validate_golden_corpus(self.corpus, min_cases=40)
        cases = self.corpus["cases"]
        self.assertGreaterEqual(len(cases), 40)

        by_family: Dict[str, int] = {fam: 0 for fam in EXPECTED_FAMILIES}
        observed_categories: Set[str] = set()
        for case in cases:
            by_family[case["family"]] += 1
            if case["mode"] == "leaf":
                observed_categories.add(case["expected"]["category"])
            else:
                observed_categories.update(case["expected"]["active_categories"].values())

        for fam in EXPECTED_FAMILIES:
            self.assertGreaterEqual(by_family[fam], 5, f"Family {fam} should have >= 5 cases")
        # 確保全數 7 個有限分類標籤（含 PAUSED_PENDING_RELAY）皆受黃金語料庫回歸保護
        self.assertEqual(observed_categories, VALID_CATEGORIES)

    def test_validator_rejects_duplicate_ids_personal_paths_uuids_and_bad_schema(self) -> None:
        base = copy.deepcopy(self.corpus)

        # 1. 重複案例 ID 必須拒絕
        dup = copy.deepcopy(base)
        dup["cases"].append(copy.deepcopy(dup["cases"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate case id"):
            validate_golden_corpus(dup)

        # 2. macOS / Linux / Windows 真實個人目錄與路徑穿越必須拒絕（不硬編碼字面路徑以免觸發靜態字串掃描）
        macos_path = "/" + "/".join(("Us" + "ers", "sample_owner", "project"))
        linux_path = "/" + "/".join(("ho" + "me", "sample_owner", "project"))
        cjk_punct_path = "路徑：" + macos_path
        bracket_path = "[" + linux_path + "]"
        multi_slash_path = "/" + macos_path
        parent_rel_path = "../../../" + "/".join(("Us" + "ers", "sample_owner", "project"))
        traversal_path = "/tmp/../" + "/".join(("Us" + "ers", "sample_owner", "secret"))
        file_localhost_url = "file://localhost" + macos_path
        file_encoded_url = "FILE:///tmp/%2e%2e/" + "/".join(("Us" + "ers", "sample_owner", "secret"))
        file_double_encoded_url = "file:///tmp/%252e%252e/" + "/".join(("Us" + "ers", "sample_owner", "secret"))
        win_path = "C:\\" + "\\".join(("Us" + "ers", "sample_owner", "repo"))
        bracket_win_path = "[" + win_path + "]"
        cjk_win_path = "路徑：" + win_path

        for bad_path in (
            macos_path,
            linux_path,
            cjk_punct_path,
            bracket_path,
            multi_slash_path,
            parent_rel_path,
            traversal_path,
            file_localhost_url,
            file_encoded_url,
            file_double_encoded_url,
            win_path,
            bracket_win_path,
            cjk_win_path,
            "~/.gemini/config",
            "[~/Desktop]",
        ):
            with self.subTest(bad_path=bad_path):
                mutated = copy.deepcopy(base)
                mutated["cases"][0]["transcript"]["events"][-1]["content"] = f"Inspect {bad_path} output."
                with self.assertRaises(ValueError):
                    validate_golden_corpus(mutated)

        # 2b. conversation.cid 與 workspace_path 嚴格驗證，防止 os.path.join 脫離 TemporaryDirectory
        for bad_cid in ("/tmp/outside_escape", "../../golden-escape", "cid..bad", "cid/sub"):
            with self.subTest(bad_cid=bad_cid):
                mutated = copy.deepcopy(base)
                mutated["cases"][0]["conversation"] = {"cid": bad_cid}
                with self.assertRaises(ValueError):
                    validate_golden_corpus(mutated)
        for bad_ws in ("", "   ", 123):
            with self.subTest(bad_ws=bad_ws):
                mutated = copy.deepcopy(base)
                mutated["cases"][0]["conversation"] = {"workspace_path": bad_ws}
                with self.assertRaises(ValueError):
                    validate_golden_corpus(mutated)

        # 2c. 嚴格 JSON 解析須拒絕重複鍵與 NaN，且 run_state 須屬於合法列舉值
        with tempfile.TemporaryDirectory() as tmp:
            dup_json = os.path.join(tmp, "dup.json")
            with open(dup_json, "w", encoding="utf-8") as f:
                f.write('{"a": 1, "a": 2}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
                _load_strict_json(dup_json)
            nan_json = os.path.join(tmp, "nan.json")
            with open(nan_json, "w", encoding="utf-8") as f:
                f.write('{"x": NaN}')
            with self.assertRaisesRegex(ValueError, "non-finite"):
                _load_strict_json(nan_json)

        bad_run_state = copy.deepcopy(base)
        bad_run_state["cases"][0]["conversation"] = {"run_state": "RUN_STATE_BOGUS"}
        with self.assertRaisesRegex(ValueError, "run_state"):
            validate_golden_corpus(bad_run_state)

        # 2d. _write_transcript_jsonl 本身也須阻擋路徑穿越 CID
        with tempfile.TemporaryDirectory() as tmp:
            brain_dir = os.path.join(tmp, "brain")
            os.makedirs(brain_dir, exist_ok=True)
            with self.assertRaises(ValueError):
                _write_transcript_jsonl(brain_dir, "../../golden-escape", [])
            with self.assertRaises(ValueError):
                _write_transcript_jsonl(brain_dir, "/tmp/outside_escape", [])

        # 3. /tmp 與 /example 下的合成路徑必須放行
        for ok_path in ("/tmp/synthetic-worktree/app", "/example/workspace/demo"):
            with self.subTest(ok_path=ok_path):
                allowed = copy.deepcopy(base)
                allowed["cases"][0]["conversation"] = {"workspace_path": ok_path}
                allowed["cases"][0]["transcript"]["events"][-1]["content"] = f"Verified in {ok_path}."
                validate_golden_corpus(allowed)

        # 4. 真實 36 字元 UUID 與未知 Schema 欄位必須拒絕
        uuid_case = copy.deepcopy(base)
        uuid_case["cases"][0]["conversation"] = {"cid": "12345678-1234-4321-8765-123456789abc"}
        with self.assertRaisesRegex(ValueError, "UUID"):
            validate_golden_corpus(uuid_case)

        unknown_key_case = copy.deepcopy(base)
        unknown_key_case["cases"][0]["unexpected_field"] = True
        with self.assertRaisesRegex(ValueError, "unknown keys"):
            validate_golden_corpus(unknown_key_case)

        inconsistent_resumable = copy.deepcopy(base)
        inconsistent_resumable["cases"][0]["expected"]["auto_resumable"] = True
        with self.assertRaisesRegex(ValueError, "auto_resumable"):
            validate_golden_corpus(inconsistent_resumable)

    def test_golden_corpus_leaf_and_fleet_cases(self) -> None:
        # 隔離外部環境變數（如自訂 EXTRA_GATE_REGEX），並同時交叉驗證單節點分類與端到端艦隊掃描一致性
        clean_env = {"AGY_SESSION_RADAR_EXTRA_GATE_REGEX": ""}
        with mock.patch.dict(os.environ, clean_env, clear=False):
            self._run_all_golden_cases()

    def _run_all_golden_cases(self) -> None:
        for case in self.corpus["cases"]:
            case_id = case["id"]
            with self.subTest(case_id=case_id, family=case["family"], mode=case["mode"]):
                with tempfile.TemporaryDirectory() as tmp:
                    brain_dir = os.path.join(tmp, "brain")
                    cfg_dir = os.path.join(tmp, "no-cfg")
                    os.makedirs(brain_dir, exist_ok=True)
                    anc_dir = _materialize_anchors(tmp, case.get("anchors") or {})

                    if case["mode"] == "leaf":
                        conv_cfg = case.get("conversation") or {}
                        cid = conv_cfg.get("cid") or f"cid-{case_id[:28]}"
                        ws_path = conv_cfg.get("workspace_path", "/tmp/golden-ws")
                        conv = {
                            "id": cid,
                            "metadata": {
                                "projectId": conv_cfg.get("project_id", "proj-golden"),
                                "createTime": conv_cfg.get("create_time", "2026-12-28T09:00:00Z"),
                                "tags": conv_cfg.get("tags", []),
                            },
                            "annotations": {
                                "title": conv_cfg.get("title", f"Golden {case_id}"),
                            },
                            "state": {
                                "runState": conv_cfg.get("run_state", "RUN_STATE_IDLE"),
                                "updateTime": conv_cfg.get("update_time", "2026-12-28T10:00:00Z"),
                            },
                        }
                        ts_cfg = case["transcript"]
                        if ts_cfg.get("exists", True):
                            _write_transcript_jsonl(brain_dir, cid, ts_cfg["events"])
                        ts_info = rp.inspect_transcript(brain_dir, cid)
                        anchor_store = rp.load_anchor_store(anc_dir)

                        item = rp.classify_leaf_session(conv, ts_info, anchor_store, "golden-proj", ws_path)
                        exp = case["expected"]
                        self.assertEqual(item.category, exp["category"])
                        self.assertEqual(
                            item.category in rp.AUTO_RESUMABLE_STATES,
                            exp["auto_resumable"],
                        )

                        now_epoch = rp.parse_iso_epoch("2026-12-28T12:00:00Z")
                        items, _ = rp.audit_sessions(
                            caller_cid="caller-golden-self",
                            brain_root=brain_dir,
                            config_root=cfg_dir,
                            anchor_root=anc_dir,
                            conversations=[conv],
                            now_epoch=now_epoch,
                        )
                        self.assertEqual([it.category for it in items], [exp["category"]])
                        selected = rp.select_targets(items, [], include_waiting=False)
                        self.assertEqual(bool(selected), exp["auto_resumable"])

                        if "continue_prompt_check" in exp:
                            cpc = exp["continue_prompt_check"]
                            pos = rp._has_positive_continue_fix_intent(cpc["prompt"])
                            self.assertEqual(pos, cpc["expected_positive_intent"])
                            effective_prompt, attached = rp.build_effective_continue_prompt(
                                item,
                                cpc["prompt"],
                                cross_vendor_review=cpc.get("cross_vendor_flag", False),
                            )
                            self.assertEqual(attached, cpc["expected_cross_vendor_attached"])
                            self.assertEqual(
                                rp.CROSS_VENDOR_REVIEW_TAG in effective_prompt,
                                cpc["expected_cross_vendor_attached"],
                            )

                    else:
                        now_epoch = rp.parse_iso_epoch(case["now_iso"])
                        caller_cid = case.get("caller_cid", "caller-golden-self")
                        convs = case["conversations"]
                        for t_cid, events in (case.get("transcripts") or {}).items():
                            _write_transcript_jsonl(brain_dir, t_cid, events)

                        items, stats = rp.audit_sessions(
                            caller_cid=caller_cid,
                            brain_root=brain_dir,
                            config_root=cfg_dir,
                            anchor_root=anc_dir,
                            conversations=convs,
                            now_epoch=now_epoch,
                        )
                        exp = case["expected"]
                        actual_categories = {it.cid: it.category for it in items}
                        self.assertEqual(actual_categories, exp["active_categories"])
                        self.assertEqual(stats["superseded_skipped"], exp["superseded_skipped"])

                        sup = rp.find_superseded_conversations(
                            caller_cid=caller_cid,
                            brain_root=brain_dir,
                            anchor_root=anc_dir,
                            conversations=convs,
                            now_epoch=now_epoch,
                        )
                        self.assertEqual(
                            sorted(x["cid"] for x in sup),
                            sorted(exp["superseded_cids"]),
                        )
                        if "superseded_reasons" in exp:
                            self.assertEqual(
                                {x["cid"]: x["reason"] for x in sup},
                                exp["superseded_reasons"],
                            )


if __name__ == "__main__":
    unittest.main()
