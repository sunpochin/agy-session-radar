#!/usr/bin/env python3
"""
檔案用途：產出零外部依賴、100% 離線單檔互動式艦隊狀態 HTML5 儀表板（--export-html）。
設計邊界：嚴格 CSP（禁止任何外部網路連線與 CDN 字型）、雙層 HTML + <script> JSON 跳脫阻絕 XSS、防禦性 CID 白名單驗證阻絕 shell 注入。
"""

from __future__ import annotations

import html
import json
import math
import os
import re
import shlex
import stat
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

import radar_circuit_breaker as rcb
import radar_guardrails as rg

DEFAULT_SCAN_LIMIT = 80
DEFAULT_MAX_AGE_HOURS = 72.0
DEFAULT_MAX_RETRIES = 3

# 嚴格白名單：必須以 ASCII 英數開頭（阻絕前導減號旗標注入），僅允許英數與 _ . : -，徹底隔絕 shell 元字元與換行
_SAFE_CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_UNICODE_NONCHARS = (
    "\ufdd0-\ufdef\ufffe\uffff"
    "\U0001fffe-\U0001ffff\U0002fffe-\U0002ffff\U0003fffe-\U0003ffff\U0004fffe-\U0004ffff"
    "\U0005fffe-\U0005ffff\U0006fffe-\U0006ffff\U0007fffe-\U0007ffff\U0008fffe-\U0008ffff"
    "\U0009fffe-\U0009ffff\U000afffe-\U000affff\U000bfffe-\U000bffff\U000cfffe-\U000cffff"
    "\U000dfffe-\U000dffff\U000efffe-\U000effff\U000ffffe-\U000fffff\U0010fffe-\U0010ffff"
)
# 額外涵蓋零寬字元、軟連字號、填充符、變體選擇符與 Tag 區塊，與 JS 剪貼簿防護維持一致
_EXTRA_CTRL_AND_INVIS = (
    r"\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u2060-\u2065\u2800\u3164\u00ad\ufeff\uffa0\ufe00-\ufe0f"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef"
)
# 涵蓋 C0/DEL/C1 控制字元、BiDi 排版／隔離符、隱形填充／Tag、行分隔符、孤立代理項與 Unicode 非字元
_CONTROL_OR_LINE_SEP_RE = re.compile(
    rf"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff{_EXTRA_CTRL_AND_INVIS}{_UNICODE_NONCHARS}]"
)
# 濾除 C0/DEL/C1、BiDi、隱形填充／Tag 與 Unicode 非字元（保留 \u2028/\u2029 交由 escape_html 與 escape_json_for_script 轉實體/逸出）
_ILLEGAL_CTRL_RE = re.compile(
    rf"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069{_EXTRA_CTRL_AND_INVIS}{_UNICODE_NONCHARS}]"
)
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

# 補齊 CSP3 不會自動繼承 default-src 的 base-uri 與 form-action，阻絕基底網址劫持與表單外送
CSP_POLICY = (
    "default-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "object-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src data:"
)

_STATE_META: List[Tuple[str, str, str, str]] = [
    ("PAUSED_UNSTARTED", "Unstarted", "Auto-Resumable", "#38bdf8"),
    ("PAUSED_INTERRUPTED", "Interrupted", "Auto-Resumable", "#fbbf24"),
    ("PAUSED_PENDING_RELAY", "Pending Relay", "Auto-Resumable", "#a78bfa"),
    ("WAITING_USER", "Waiting User", "Needs Decision", "#fb923c"),
    ("BLOCKED_GATE", "Blocked Gate", "Safety Gate", "#f43f5e"),
    ("RUNNING", "Running", "Executing", "#22c55e"),
    ("DONE", "Done", "Completed", "#64748b"),
]

_STATE_SORT_PRIORITY: Dict[str, int] = {
    "BLOCKED_GATE": 0,
    "PAUSED_INTERRUPTED": 1,
    "PAUSED_PENDING_RELAY": 2,
    "PAUSED_UNSTARTED": 3,
    "WAITING_USER": 4,
    "RUNNING": 5,
    "DONE": 7,
}


def clean_untrusted_text(val: Any) -> str:
    """移除非法控制字元並將孤立 UTF-16 surrogate 轉為 U+FFFD，確保任意輸入皆可安全編碼為 UTF-8。"""
    if val is None:
        return ""
    raw = str(val)
    raw = _LONE_SURROGATE_RE.sub("\ufffd", raw)
    return _ILLEGAL_CTRL_RE.sub("", raw)


def escape_html(val: Any) -> str:
    """跳脫 HTML 文字與屬性上下文，並將 U+2028/U+2029 轉為數值實體以避免原始行分隔符殘留於 HTML。"""
    cleaned = clean_untrusted_text(val)
    escaped = html.escape(cleaned, quote=True)
    return escaped.replace("\u2028", "&#x2028;").replace("\u2029", "&#x2029;")


def _sanitize_for_json(obj: Any, _seen: Optional[set] = None) -> Any:
    """遞迴清理 JSON 結構中的非有限浮點數、循環參照、清理後鍵碰撞與非法字元，防止 json.dumps 失敗或靜默覆蓋鍵值。"""
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        # 避免 Python 3.11+ int_max_str_digits (4300) 在序列化超大整數時觸發 ValueError，同時保留奈秒時間戳與大位元組數
        return max(-(10**100), min(10**100, obj))
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else 0.0
    if isinstance(obj, str):
        return clean_untrusted_text(obj)
    if _seen is None:
        _seen = set()
    obj_id = id(obj)
    if obj_id in _seen:
        raise ValueError("Circular reference detected in JSON payload")
    _seen.add(obj_id)
    try:
        if isinstance(obj, dict):
            cleaned_dict: Dict[str, Any] = {}
            for k, v in obj.items():
                ck = clean_untrusted_text(k)
                if ck in cleaned_dict:
                    raise ValueError(f"Duplicate JSON key after sanitization: {ck!r}")
                cleaned_dict[ck] = _sanitize_for_json(v, _seen)
            return cleaned_dict
        if isinstance(obj, (list, tuple)):
            return [_sanitize_for_json(v, _seen) for v in obj]
    finally:
        _seen.discard(obj_id)
    return clean_untrusted_text(obj)


def escape_json_for_script(data: Any) -> str:
    """
    將資料序列化為可安全嵌入 HTML5 <script> 區塊的 JSON。
    HTML5 詞法分析器於 <script> 內遇到 </script、<!--、--> 會切換狀態而導致標籤逃逸 XSS，
    且舊版 JS 字串將 U+2028 / U+2029 視為換行；統一轉為 \\uXXXX 後既保持合法 JSON，也徹底消除原始危險字元。
    """
    sanitized = _sanitize_for_json(data)
    raw_json = json.dumps(sanitized, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return (
        raw_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("/", "\\u002f")
        .replace("'", "\\u0027")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def is_safe_cid(cid: Any) -> bool:
    """防禦性驗證 CID：僅接受 ASCII 英數開頭之安全識別碼，拒絕空白、控制字元、前導減號與 shell 元字元。"""
    return isinstance(cid, str) and _SAFE_CID_RE.fullmatch(cid) is not None


def _format_shell_path(
    raw_path: str,
    *,
    home_dir: Optional[str] = None,
    use_realpath: bool = True,
) -> str:
    """跳脫腳本或執行檔路徑；位於家目錄下時保留未引號 ~/ 前綴以避免把本機個人家目錄絕對路徑寫入匯出檔。"""
    if not isinstance(raw_path, str):
        return ""
    if _CONTROL_OR_LINE_SEP_RE.search(raw_path):
        return ""
    safe_raw = clean_untrusted_text(raw_path)
    if not safe_raw:
        return ""
    if not use_realpath and os.sep not in safe_raw and (not os.altsep or os.altsep not in safe_raw):
        return shlex.quote(safe_raw)

    try:
        resolved_path = os.path.realpath(safe_raw) if use_realpath else os.path.abspath(safe_raw)
    except (OSError, ValueError):
        return shlex.quote(safe_raw)
    raw_home = home_dir if home_dir is not None else os.environ.get("HOME", "")
    if raw_home and _CONTROL_OR_LINE_SEP_RE.search(raw_home) is None:
        safe_home = clean_untrusted_text(raw_home)
        try:
            base_home = os.path.realpath(safe_home) if use_realpath else os.path.abspath(safe_home)
        except (OSError, ValueError):
            base_home = ""
        if base_home and os.path.isabs(base_home) and base_home != os.sep:
            try:
                if os.path.commonpath([base_home, resolved_path]) == base_home:
                    rel = os.path.relpath(resolved_path, base_home)
                    if rel != ".":
                        return "~/" + shlex.quote(rel)
            except ValueError:
                pass
    return shlex.quote(resolved_path)


def resolve_default_script_cmd(
    *,
    script_path: Optional[str] = None,
    python_exe: Optional[str] = None,
    home_dir: Optional[str] = None,
) -> str:
    """推導預設 resume_paused.py 執行指令，同時相容 plugin 與 standalone 安裝位置。"""
    py = (python_exe if python_exe is not None else sys.executable) or "python3"
    default_target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resume_paused.py")
    target = script_path if script_path is not None else default_target
    py_tok = _format_shell_path(py, home_dir=home_dir, use_realpath=False)
    script_tok = _format_shell_path(target, home_dir=home_dir, use_realpath=True)
    if not py_tok or not script_tok:
        return ""
    return f"{py_tok} {script_tok}"


def _format_scope_args(
    *,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = DEFAULT_MAX_RETRIES,
) -> str:
    """保留非預設且合法有界的 --limit、--max-age-hours 與 --max-retries 掃描範圍，拒絕負數、-0.0 與超界值。"""
    parts: List[str] = []
    if not isinstance(limit, bool):
        # 直接檢查 int 邊界避免超大整數（如 10**400）轉 float 拋出 OverflowError，同時保留 CLI 合法之大於 100000 上限
        if isinstance(limit, int):
            if 1 <= limit <= 10**18 and limit != DEFAULT_SCAN_LIMIT:
                parts.append(f"--limit {shlex.quote(str(limit))}")
        else:
            lim_raw = _safe_float(limit, float(DEFAULT_SCAN_LIMIT))
            if math.isfinite(lim_raw) and lim_raw.is_integer() and 1.0 <= lim_raw <= 1e15:
                lim_val = int(lim_raw)
                if lim_val != DEFAULT_SCAN_LIMIT:
                    parts.append(f"--limit {shlex.quote(str(lim_val))}")

    if not isinstance(max_age_hours, bool):
        age_val = _safe_float(max_age_hours, float(DEFAULT_MAX_AGE_HOURS))
        is_neg_zero = age_val == 0.0 and math.copysign(1.0, age_val) < 0
        if math.isfinite(age_val) and not is_neg_zero and age_val < 0.0:
            # CLI 將任何 <= 0 的 --max-age-hours 視為停用時間窗；正規化為 0 避免漏掉旗標後退回預設 72h
            parts.append("--max-age-hours 0")
        elif math.isfinite(age_val) and not is_neg_zero and age_val >= 0.0:
            if age_val != DEFAULT_MAX_AGE_HOURS:
                # 使用無損 str(age_val) 而非 :g，避免超過 6 位有效數字的浮點數（如 1000.004）被截斷縮短掃描視窗
                age_str = str(int(age_val)) if age_val.is_integer() else str(age_val)
                parts.append(f"--max-age-hours {shlex.quote(age_str)}")

    if not isinstance(max_retries, bool):
        try:
            retries_val = rcb.validate_max_retries(max_retries)
            if retries_val != DEFAULT_MAX_RETRIES:
                parts.append(f"--max-retries {shlex.quote(str(retries_val))}")
        except rcb.InvalidMaxRetriesError:
            pass
    return (" " + " ".join(parts)) if parts else ""


_SHELL_META_OUTSIDE_QUOTE_RE = re.compile(r"[;&|`<>]")
_RESUMABLE_OR_GATED_STATES = frozenset(
    {
        "PAUSED_UNSTARTED",
        "PAUSED_INTERRUPTED",
        "PAUSED_PENDING_RELAY",
        "WAITING_USER",
        "BLOCKED_GATE",
    }
)


def _is_safe_script_cmd(script_cmd: Any) -> bool:
    """嚴格驗證可複製執行腳本前綴：拒絕控制/隱形字元、空白、前導 '-'、尾端反斜線、# 註解、未閉合引號與引號外 shell 運算元。"""
    if not isinstance(script_cmd, str) or not script_cmd.strip():
        return False
    if _CONTROL_OR_LINE_SEP_RE.search(script_cmd) is not None:
        return False
    stripped = script_cmd.strip()
    if stripped.startswith("-") or stripped.endswith("\\"):
        return False
    # 引號外掃描 shell 控制元字元與 $()/註解 #，避免 "python3 r.py; id" 或 "python3 r.py #" 滲透剪貼簿指令
    quote: Optional[str] = None
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if quote is not None:
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            elif quote == '"' and ch in ("$", "`"):
                # POSIX shell 在雙引號內仍會展開 $(...)、反引號與 $VAR，必須明確拒絕
                return False
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch in ("#", "$", "`") or _SHELL_META_OUTSIDE_QUOTE_RE.search(ch):
            return False
        i += 1
    if quote is not None:
        return False
    try:
        tokens = shlex.split(stripped, posix=True)
    except ValueError:
        return False
    return bool(tokens) and not tokens[0].startswith("-")


def build_bulk_resume_command(
    *,
    script_cmd: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = DEFAULT_MAX_RETRIES,
) -> str:
    """建立安全批次續跑 PAUSED_* 的單行指令；若命令路徑含控制字元則 fail-closed 回傳空字串。"""
    resolved = resolve_default_script_cmd() if script_cmd is None else script_cmd
    if not _is_safe_script_cmd(resolved):
        return ""
    scope_suffix = _format_scope_args(limit=limit, max_age_hours=max_age_hours, max_retries=max_retries)
    return f"{resolved} --resume{scope_suffix}"


def build_resume_command(
    cid: Any,
    category: str,
    *,
    script_cmd: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    stalled_loop: bool = False,
) -> str:
    """
    依明確狀態白名單與防禦性 CID 白名單產生可一鍵複製的 shell-safe `--resume --cid <cid>` 指令。
    僅放行 5 種已知可續跑／閘門狀態，未知或含隱形字元之狀態一律 fail-closed 回傳空字串。
    """
    if not isinstance(category, str) or _CONTROL_OR_LINE_SEP_RE.search(category) is not None:
        return ""
    cat = category.strip()
    if cat not in _RESUMABLE_OR_GATED_STATES:
        return ""
    if not is_safe_cid(cid):
        return ""
    resolved = resolve_default_script_cmd() if script_cmd is None else script_cmd
    if not _is_safe_script_cmd(resolved):
        return ""

    scope_suffix = _format_scope_args(limit=limit, max_age_hours=max_age_hours, max_retries=max_retries)
    quoted_cid = shlex.quote(str(cid))
    base_cmd = f"{resolved} --resume{scope_suffix} --cid {quoted_cid}"

    if cat == "WAITING_USER":
        return f'{base_cmd} --prompt "<decision>"'
    if cat == "BLOCKED_GATE":
        return f'{base_cmd} --cross-vendor-review --prompt "Continue fixing"'
    if stalled_loop is True:
        return f'{base_cmd} --allow-stalled-loop --prompt "<after fixing root cause>"'
    return base_cmd


def _lineage_depth(item: Any) -> int:
    """推算交棒世代深度：優先讀取 Compaction Guard relay seq，其次解析標題世代標記，無標記之 relay 預設為第 2 代。"""
    relay = getattr(item, "incoming_relay", None)
    if isinstance(relay, dict):
        raw_seq = relay.get("seq")
        if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq > 0:
            return min(raw_seq, 1_000_000)
    title = clean_untrusted_text(getattr(item, "title", ""))
    # 限制世代數字擷取長度上限（最多 6 位數），避免超長連續數字在 Python 3.11+ 觸發 int_max_str_digits ValueError
    m = re.search(r"·\s*(?:续|續)\s*#(\d{1,6})\b", title)
    if m:
        return max(1, int(m.group(1)))
    m_gen = re.search(r"\(\s*gen\s*#?(\d{1,6})\s*\)", title, re.IGNORECASE)
    if m_gen:
        return max(1, int(m_gen.group(1)))
    if isinstance(relay, dict) and relay.get("source_cid"):
        return 2
    return 1


def _safe_int(val: Any, default: int = 0, *, max_abs: int = 1_000_000_000) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, float) and not math.isfinite(val):
        return default
    try:
        iv = int(val)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(-max_abs, min(max_abs, iv))


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return default
    try:
        f = float(val)
        return f if math.isfinite(f) else default
    except (TypeError, ValueError, OverflowError):
        return default


_DASHBOARD_CSS = """
:root {
  color-scheme: light dark;
  --bg-canvas: #f8fafc;
  --bg-surface: #ffffff;
  --bg-elevated: #f1f5f9;
  --bg-code: #0f172a;
  --fg-code: #e2e8f0;
  --fg-primary: #0f172a;
  --fg-secondary: #475569;
  --fg-muted: #64748b;
  --border-subtle: #e2e8f0;
  --border-strong: #cbd5e1;
  --accent-focus: #0284c7;
  --shadow-card: 0 1px 3px rgba(15, 23, 42, 0.06);
  --pill-active-bg: #0f172a;
  --pill-active-fg: #f8fafc;
  --badge-lineage-bg: #e2e8f0;
  --badge-lineage-fg: #1e293b;
  --badge-lineage-deep-bg: #ede9fe;
  --badge-lineage-deep-fg: #5b21b6;
  --badge-conflict-bg: #ffe4e6;
  --badge-conflict-fg: #9f1239;
  --badge-conflict-border: #fda4af;
  --badge-enrich-bg: #dbeafe;
  --badge-enrich-fg: #1e40af;
  --badge-warn-bg: #fef3c7;
  --badge-warn-fg: #92400e;
  --badge-ok-bg: #dcfce7;
  --badge-ok-fg: #166534;
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg-canvas: #0b1120;
    --bg-surface: #0f172a;
    --bg-elevated: #1e293b;
    --bg-code: #020617;
    --fg-code: #e2e8f0;
    --fg-primary: #f8fafc;
    --fg-secondary: #cbd5e1;
    --fg-muted: #94a3b8;
    --border-subtle: #1e293b;
    --border-strong: #334155;
    --accent-focus: #38bdf8;
    --shadow-card: 0 2px 8px rgba(2, 6, 23, 0.45);
    --pill-active-bg: #38bdf8;
    --pill-active-fg: #020617;
    --badge-lineage-bg: #1e293b;
    --badge-lineage-fg: #cbd5e1;
    --badge-lineage-deep-bg: #2e1065;
    --badge-lineage-deep-fg: #ddd6fe;
    --badge-conflict-bg: #4c0519;
    --badge-conflict-fg: #fecdd3;
    --badge-conflict-border: #be123c;
    --badge-enrich-bg: #172554;
    --badge-enrich-fg: #bfdbfe;
    --badge-warn-bg: #451a03;
    --badge-warn-fg: #fde68a;
    --badge-ok-bg: #052e16;
    --badge-ok-fg: #bbf7d0;
  }
}

:root[data-theme="dark"],
:root:has(> head > meta[name="color-scheme"][content="dark"]) {
  color-scheme: dark;
  --bg-canvas: #0b1120;
  --bg-surface: #0f172a;
  --bg-elevated: #1e293b;
  --bg-code: #020617;
  --fg-code: #e2e8f0;
  --fg-primary: #f8fafc;
  --fg-secondary: #cbd5e1;
  --fg-muted: #94a3b8;
  --border-subtle: #1e293b;
  --border-strong: #334155;
  --accent-focus: #38bdf8;
  --shadow-card: 0 2px 8px rgba(2, 6, 23, 0.45);
  --pill-active-bg: #38bdf8;
  --pill-active-fg: #020617;
  --badge-lineage-bg: #1e293b;
  --badge-lineage-fg: #cbd5e1;
  --badge-lineage-deep-bg: #2e1065;
  --badge-lineage-deep-fg: #ddd6fe;
  --badge-conflict-bg: #4c0519;
  --badge-conflict-fg: #fecdd3;
  --badge-conflict-border: #be123c;
  --badge-enrich-bg: #172554;
  --badge-enrich-fg: #bfdbfe;
  --badge-warn-bg: #451a03;
  --badge-warn-fg: #fde68a;
  --badge-ok-bg: #052e16;
  --badge-ok-fg: #bbf7d0;
}

:root[data-theme="light"],
:root:has(> head > meta[name="color-scheme"][content="light"]) {
  color-scheme: light;
}

*, *::before, *::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: var(--bg-canvas);
  color: var(--fg-primary);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
}

.container {
  max-width: 1180px;
  margin: 0 auto;
  padding: 24px 20px 48px;
}

.top-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 20px;
}

.brand-title {
  margin: 0;
  font-size: 1.4rem;
  font-weight: 700;
  letter-spacing: -0.01em;
}

.brand-subtitle {
  margin: 4px 0 0;
  font-size: 0.84rem;
  color: var(--fg-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

.header-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

button {
  font: inherit;
  color: inherit;
}

button:focus-visible,
input:focus-visible {
  outline: 2px solid var(--accent-focus);
  outline-offset: 2px;
}

.theme-btn,
.clear-btn,
.copy-btn,
.filter-pill {
  min-inline-size: 28px;
  min-block-size: 32px;
  border-radius: 8px;
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  color: var(--fg-primary);
  padding: 5px 12px;
  font-size: 0.82rem;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  transition: background-color 0.15s ease, border-color 0.15s ease;
}

.theme-btn:hover,
.clear-btn:hover,
.copy-btn:not([disabled]):hover,
.filter-pill:hover {
  background: var(--bg-elevated);
}

.bulk-cmd-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  margin-bottom: 18px;
  border-radius: 10px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  box-shadow: var(--shadow-card);
}

.bulk-cmd-label {
  font-size: 0.82rem;
  font-weight: 600;
  color: var(--fg-secondary);
}

.dist-bar {
  display: flex;
  height: 10px;
  width: 100%;
  border-radius: 999px;
  overflow: hidden;
  background: var(--bg-elevated);
  margin-bottom: 18px;
  border: 1px solid var(--border-subtle);
}

.dist-seg {
  height: 100%;
}

.summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}

.summary-card {
  text-align: left;
  padding: 14px;
  border-radius: 10px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-top: 3px solid var(--card-accent, #64748b);
  box-shadow: var(--shadow-card);
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.summary-card:hover {
  border-color: var(--border-strong);
}

.summary-card[aria-pressed="true"] {
  border-color: var(--accent-focus);
  background: var(--bg-elevated);
}

.summary-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.summary-card-title {
  font-size: 0.82rem;
  font-weight: 700;
  color: var(--fg-secondary);
}

.summary-card-tag {
  font-size: 0.7rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--fg-muted);
}

.summary-card-count {
  font-size: 1.5rem;
  font-weight: 800;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--fg-primary);
}

.summary-card-code {
  font-size: 0.7rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--fg-muted);
  word-break: break-all;
}

.controls-panel {
  padding: 16px;
  border-radius: 12px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  box-shadow: var(--shadow-card);
  margin-bottom: 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.search-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.search-input {
  flex: 1 1 280px;
  min-block-size: 36px;
  padding: 7px 12px;
  border-radius: 8px;
  border: 1px solid var(--border-strong);
  background: var(--bg-canvas);
  color: var(--fg-primary);
  font-size: 0.88rem;
}

.results-status {
  font-size: 0.82rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  color: var(--fg-muted);
}

.pill-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.pill-group-label {
  font-size: 0.76rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--fg-muted);
  margin-right: 4px;
}

.filter-pill {
  border-radius: 999px;
  padding: 4px 11px;
  font-size: 0.78rem;
  min-block-size: 28px;
}

.filter-pill[aria-pressed="true"] {
  background: var(--pill-active-bg);
  color: var(--pill-active-fg);
  border-color: var(--pill-active-bg);
}

.pill-count {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.74rem;
  opacity: 0.88;
}

.session-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.session-card {
  position: relative;
  padding: 16px 16px 16px 20px;
  border-radius: 10px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-left: 5px solid var(--state-accent, #64748b);
  box-shadow: var(--shadow-card);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.session-card[hidden],
.empty-state[hidden] {
  display: none !important;
}

.session-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
}

.session-title-wrap {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 8px;
}

.session-cid {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.8rem;
  padding: 2px 7px;
  border-radius: 5px;
  background: var(--bg-elevated);
  color: var(--fg-secondary);
}

.session-title {
  margin: 0;
  font-size: 1rem;
  font-weight: 700;
}

.session-state-tag {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.76rem;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--bg-elevated);
  color: var(--state-accent, var(--fg-secondary));
  border: 1px solid var(--border-strong);
}

.session-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  font-size: 0.81rem;
  color: var(--fg-secondary);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.session-reason {
  margin: 0;
  font-size: 0.86rem;
  color: var(--fg-secondary);
  word-break: break-word;
}

.badge-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 5px;
  font-size: 0.74rem;
  font-weight: 600;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.badge-lineage {
  background: var(--badge-lineage-bg);
  color: var(--badge-lineage-fg);
}

.badge-lineage-deep {
  background: var(--badge-lineage-deep-bg);
  color: var(--badge-lineage-deep-fg);
}

.badge-conflict {
  background: var(--badge-conflict-bg);
  color: var(--badge-conflict-fg);
  border: 1px solid var(--badge-conflict-border);
}

.badge-enrich {
  background: var(--badge-enrich-bg);
  color: var(--badge-enrich-fg);
}

.badge-warn {
  background: var(--badge-warn-bg);
  color: var(--badge-warn-fg);
}

.badge-ok {
  background: var(--badge-ok-bg);
  color: var(--badge-ok-fg);
}

.cmd-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 2px;
}

.cmd-code {
  flex: 1 1 320px;
  padding: 7px 10px;
  border-radius: 7px;
  background: var(--bg-code);
  color: var(--fg-code);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.78rem;
  overflow-x: auto;
  white-space: pre;
}

.copy-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.copy-btn[disabled] {
  opacity: 0.55;
  cursor: not-allowed;
}

.copy-btn[data-copied] {
  border-color: #22c55e;
}

.copy-btn[data-failed] {
  border-color: #f43f5e;
}

/* 使用 opacity 而非 display:none，確保螢幕閱讀器 aria live region 能穩定播報複製結果 */
.copy-tip {
  font-size: 0.76rem;
  font-weight: 600;
  color: var(--fg-secondary);
  opacity: 0;
  transition: opacity 0.15s ease;
  min-inline-size: 48px;
}

.copy-btn[data-copied] + .copy-tip,
.copy-btn[data-failed] + .copy-tip {
  opacity: 1;
}

.cmd-note {
  font-size: 0.78rem;
  color: var(--fg-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.empty-state {
  padding: 28px 20px;
  text-align: center;
  border-radius: 10px;
  background: var(--bg-surface);
  border: 1px dashed var(--border-strong);
  color: var(--fg-muted);
  font-size: 0.92rem;
}

.footer {
  margin-top: 28px;
  padding-top: 14px;
  border-top: 1px solid var(--border-subtle);
  font-size: 0.78rem;
  color: var(--fg-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    transition: none !important;
  }
}
""".strip()

# 置於 <head> 內緊接 <meta name="color-scheme"> 之後的極簡防閃爍腳本；try/catch 保護 file:// 禁用 localStorage 的環境
_HEAD_FOUC_SCRIPT = """
(function () {
  try {
    var saved = localStorage.getItem("agy-radar-color-scheme");
    if (saved === "dark" || saved === "light") {
      var meta = document.querySelector('meta[name="color-scheme"]');
      if (meta) meta.setAttribute("content", saved);
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch (err) {}
})();
""".strip()

# 互動邏輯全數使用 textContent / setAttribute / hidden，零 innerHTML / eval / 外部請求
_DASHBOARD_JS = r"""
(function () {
  "use strict";

  var SAFE_CID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
  // 使用無原型物件儲存可自動續跑狀態集合，避免 category 為 constructor / toString / __proto__ 時誤命中 Object.prototype
  var AUTO_RESUMABLE = Object.create(null);
  AUTO_RESUMABLE.PAUSED_UNSTARTED = true;
  AUTO_RESUMABLE.PAUSED_INTERRUPTED = true;
  AUTO_RESUMABLE.PAUSED_PENDING_RELAY = true;

  var dataEl = document.getElementById("radar-fleet-data");
  var fleet = { sessions: [], projects: [] };
  if (dataEl && dataEl.textContent) {
    try {
      fleet = JSON.parse(dataEl.textContent);
    } catch (err) {
      fleet = { sessions: [], projects: [] };
    }
  }

  var fleetObj = fleet && typeof fleet === "object" ? fleet : {};
  var sessions = Array.isArray(fleetObj.sessions) ? fleetObj.sessions : [];
  var projects = Array.isArray(fleetObj.projects) ? fleetObj.projects : [];
  var cards = Array.prototype.slice.call(document.querySelectorAll(".session-card"));
  var statePills = Array.prototype.slice.call(document.querySelectorAll("[data-state-pill]"));
  var projectPills = Array.prototype.slice.call(document.querySelectorAll("[data-project-idx]"));
  var summaryCards = Array.prototype.slice.call(document.querySelectorAll(".summary-card[data-filter-state]"));
  var searchInput = document.getElementById("session-search");
  var clearBtn = document.getElementById("clear-filters");
  var visibleStatus = document.getElementById("visible-count");
  var emptyFilterEl = document.getElementById("empty-filter-state");
  var themeBtn = document.getElementById("theme-toggle");
  var themeLabel = document.getElementById("theme-label");

  var activeState = "ALL";
  var activeProjectIdx = "__ALL__";
  var searchQuery = "";

  function systemPrefersDark() {
    try {
      return Boolean(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    } catch (err) {
      return false;
    }
  }

  function currentResolvedScheme() {
    var explicit = document.documentElement.getAttribute("data-theme");
    if (explicit === "dark" || explicit === "light") return explicit;
    var meta = document.querySelector('meta[name="color-scheme"]');
    var content = meta ? meta.getAttribute("content") : "";
    if (content === "dark" || content === "light") return content;
    return systemPrefersDark() ? "dark" : "light";
  }

  function syncThemeUi() {
    var resolved = currentResolvedScheme();
    if (themeBtn) {
      themeBtn.setAttribute("aria-pressed", resolved === "dark" ? "true" : "false");
    }
    if (themeLabel) {
      themeLabel.textContent = resolved === "dark" ? "Theme: Dark" : "Theme: Light";
    }
  }

  function applySchemeOverride(target) {
    var meta = document.querySelector('meta[name="color-scheme"]');
    var sysScheme = systemPrefersDark() ? "dark" : "light";
    if (target === sysScheme) {
      try { localStorage.removeItem("agy-radar-color-scheme"); } catch (err) {}
      if (meta) meta.setAttribute("content", "light dark");
      document.documentElement.removeAttribute("data-theme");
    } else {
      try { localStorage.setItem("agy-radar-color-scheme", target); } catch (err) {}
      if (meta) meta.setAttribute("content", target);
      document.documentElement.setAttribute("data-theme", target);
    }
    syncThemeUi();
  }

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var next = currentResolvedScheme() === "dark" ? "light" : "dark";
      applySchemeOverride(next);
    });
  }
  try {
    if (window.matchMedia) {
      window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () {
        var stored = null;
        try { stored = localStorage.getItem("agy-radar-color-scheme"); } catch (err) {}
        if (!stored) {
          document.documentElement.removeAttribute("data-theme");
        }
        syncThemeUi();
      });
    }
    if (window.addEventListener) {
      window.addEventListener("storage", function (ev) {
        if (!ev || ev.key === "agy-radar-color-scheme" || ev.key === null) {
          var v = ev ? ev.newValue : null;
          var meta = document.querySelector('meta[name="color-scheme"]');
          if (v === "dark" || v === "light") {
            if (meta) meta.setAttribute("content", v);
            document.documentElement.setAttribute("data-theme", v);
          } else {
            if (meta) meta.setAttribute("content", "light dark");
            document.documentElement.removeAttribute("data-theme");
          }
          syncThemeUi();
        }
      });
    }
  } catch (err) {}
  syncThemeUi();

  function matchesStateFilter(session, filterKey) {
    if (!session) return false;
    var cat = session.category || "";
    if (filterKey === "ALL") return true;
    if (filterKey === "ACTIVE") return cat !== "DONE";
    if (filterKey === "AUTO_RESUMABLE") return AUTO_RESUMABLE[cat] === true && session.stalled_loop !== true;
    if (filterKey === "CONFLICTS") return Boolean(session.has_conflicts);
    if (filterKey === "RUNNING_DONE") return cat === "RUNNING" || cat === "DONE";
    return cat === filterKey;
  }

  function applyFilters() {
    var q = searchQuery.trim().toLowerCase();
    var targetProject = activeProjectIdx === "__ALL__"
      ? null
      : (/^\d+$/.test(activeProjectIdx) ? projects[Number(activeProjectIdx)] : undefined);
    var shown = 0;

    for (var i = 0; i < cards.length; i++) {
      var card = cards[i];
      var idxRaw = card.getAttribute("data-session-idx");
      var idx = /^\d+$/.test(idxRaw || "") ? Number(idxRaw) : -1;
      var rec = idx >= 0 ? sessions[idx] : undefined;
      var ok = true;
      if (!rec) {
        ok = false;
      } else {
        if (!matchesStateFilter(rec, activeState)) ok = false;
        if (ok && targetProject !== null && rec.project_name !== targetProject) ok = false;
        if (ok && q && (rec.search_blob || "").indexOf(q) === -1) ok = false;
      }
      card.hidden = !ok;
      if (ok) shown += 1;
    }

    for (var s = 0; s < statePills.length; s++) {
      var sp = statePills[s];
      sp.setAttribute("aria-pressed", sp.getAttribute("data-state-pill") === activeState ? "true" : "false");
    }
    for (var p = 0; p < projectPills.length; p++) {
      var pp = projectPills[p];
      pp.setAttribute("aria-pressed", pp.getAttribute("data-project-idx") === activeProjectIdx ? "true" : "false");
    }
    for (var c = 0; c < summaryCards.length; c++) {
      var sc = summaryCards[c];
      sc.setAttribute("aria-pressed", sc.getAttribute("data-filter-state") === activeState ? "true" : "false");
    }

    if (visibleStatus) {
      visibleStatus.textContent = "Showing " + shown + " of " + cards.length + " leaf sessions";
    }
    if (emptyFilterEl && cards.length > 0) {
      emptyFilterEl.hidden = shown > 0;
    }
  }

  document.addEventListener("click", function (ev) {
    var stateBtn = ev.target.closest ? ev.target.closest("[data-state-pill]") : null;
    if (stateBtn) {
      activeState = stateBtn.getAttribute("data-state-pill") || "ALL";
      applyFilters();
      return;
    }
    var projBtn = ev.target.closest ? ev.target.closest("[data-project-idx]") : null;
    if (projBtn) {
      var rawProjIdx = projBtn.getAttribute("data-project-idx");
      activeProjectIdx = rawProjIdx === null ? "__ALL__" : rawProjIdx;
      applyFilters();
      return;
    }
    var sumBtn = ev.target.closest ? ev.target.closest(".summary-card[data-filter-state]") : null;
    if (sumBtn) {
      var nextState = sumBtn.getAttribute("data-filter-state") || "ALL";
      activeState = activeState === nextState ? "ALL" : nextState;
      applyFilters();
    }
  });

  if (searchInput) {
    searchInput.addEventListener("input", function () {
      searchQuery = searchInput.value || "";
      applyFilters();
    });
    searchInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && searchInput.value) {
        searchInput.value = "";
        searchQuery = "";
        applyFilters();
      }
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      activeState = "ALL";
      activeProjectIdx = "__ALL__";
      searchQuery = "";
      if (searchInput) searchInput.value = "";
      applyFilters();
    });
  }

  var copyTimers = new WeakMap();
  var lastAnnouncement = "";

  function legacyCopyText(text) {
    if (!document.createElement || !document.body) return false;
    var prevFocus = document.activeElement;
    var field = document.createElement("textarea");
    field.value = text;
    field.setAttribute("readonly", "");
    field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
    document.body.appendChild(field);
    field.select();
    try {
      return document.execCommand("copy");
    } catch (err) {
      return false;
    } finally {
      field.remove();
      if (prevFocus && prevFocus.focus) {
        try { prevFocus.focus({ preventScroll: true }); } catch (err) {}
      }
    }
  }

  function reportCopy(button, ok) {
    var tip = button.nextElementSibling;
    var existing = copyTimers.get(button);
    if (existing) clearTimeout(existing);
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    var msg = ok ? "Copied" : "Copy failed";
    if (msg === lastAnnouncement) msg += "\u00a0";
    lastAnnouncement = msg;
    if (tip) tip.textContent = "";
    void button.offsetWidth;
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    if (tip) {
      requestAnimationFrame(function () {
        tip.textContent = msg;
      });
    }
    copyTimers.set(
      button,
      setTimeout(function () {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        if (tip) tip.textContent = "";
      }, 2000)
    );
  }

  function handleCopyCommand(button, targetEl) {
    if (!button || button.disabled || !targetEl) return;
    var rawCid = button.getAttribute("data-cid");
    // 複製前再次於客戶端驗證 CID 白名單；非批次按鈕缺少 data-cid 時一律 fail-closed 拒絕
    if (targetEl.id !== "bulk-resume-cmd" && (rawCid === null || !SAFE_CID_RE.test(rawCid))) {
      reportCopy(button, false);
      return;
    }
    if (rawCid !== null && !SAFE_CID_RE.test(rawCid)) {
      reportCopy(button, false);
      return;
    }
    var text = (targetEl.textContent || "").trim();
    if (!text || /[\x00-\x1f\x7f-\x9f\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\u2800\u3164\u00ad\ufdd0-\ufdef\ufeff\uffa0\ufffe\uffff\ufe00-\ufe0f\ud800-\udfff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u.test(text)) {
      reportCopy(button, false);
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { reportCopy(button, true); },
        function () { reportCopy(button, legacyCopyText(text)); }
      );
    } else {
      reportCopy(button, legacyCopyText(text));
    }
  }

  if ("CommandEvent" in window) {
    document.addEventListener("command", function (ev) {
      if (ev.command === "--copy") {
        handleCopyCommand(ev.source, ev.target);
      }
    }, true);
  } else {
    document.addEventListener("click", function (ev) {
      if (ev.defaultPrevented) return;
      var btn = ev.target.closest ? ev.target.closest('button[command^="--copy"]') : null;
      if (!btn || btn.getAttribute("command") !== "--copy") return;
      var targetId = btn.getAttribute("commandfor");
      var targetEl = targetId ? document.getElementById(targetId) : null;
      if (targetEl) handleCopyCommand(btn, targetEl);
    });
  }

  applyFilters();
})();
""".strip()


class _SanitizedWorktreeItem:
    """提供清理過 workspace_path 與 category 的輕量代理物件，保留原始 cid 鍵值並防止 os.path.realpath 於極端髒路徑拋出例外。"""

    def __init__(self, item: Any) -> None:
        orig_cid = getattr(item, "cid", "")
        self.cid = orig_cid if isinstance(orig_cid, str) else ""
        self.workspace_path = clean_untrusted_text(getattr(item, "workspace_path", ""))
        self.category = clean_untrusted_text(getattr(item, "category", "DONE")).strip() or "DONE"


def _assert_safe_export_target(abs_target: str) -> None:
    """檢查輸出目標若已存在，必須為本使用者擁有之一般檔案，拒絕覆寫 symlink、FIFO、裝置檔或目錄以防範本機踩踏與阻塞。"""
    try:
        st = os.lstat(abs_target)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(f"Refusing to overwrite symlink for --export-html: {abs_target}")
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"Refusing to overwrite non-regular file for --export-html: {abs_target}")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise OSError(f"Refusing to overwrite file owned by another user for --export-html: {abs_target}")


def write_fleet_html_atomic(target_path: str, html_doc: str) -> str:
    """
    以 0o600 權限在目標目錄建立獨占暫存檔並透過 os.replace 原子替換：
    1. 防止在 /tmp 等共用目錄被預置 symlink 覆寫任意個人檔案或被 FIFO 無限阻塞。
    2. 限制權限為 0o600，避免工作目錄路徑、會話標題、分支與 PR 資訊外洩給同機其他帳號。
    3. 確保渲染失敗或寫入中斷時絕不截斷既有目標檔案。
    """
    if not isinstance(target_path, str) or not target_path.strip() or _CONTROL_OR_LINE_SEP_RE.search(target_path):
        raise ValueError("Invalid --export-html target path")
    if not isinstance(html_doc, str):
        raise ValueError("HTML document must be a str")
    if target_path.endswith(os.sep) or (os.altsep and target_path.endswith(os.altsep)):
        raise IsADirectoryError(f"Refusing to export HTML to directory path: {target_path}")

    abs_target = os.path.abspath(target_path)
    html_dir = os.path.dirname(abs_target) or "."
    # 檢查父目錄鏈是否含非系統 symlink（放行 macOS /var、/tmp、/etc -> /private/* 系統別名）
    cur = html_dir
    while cur and cur != os.path.dirname(cur):
        if os.path.islink(cur):
            real_cur = os.path.realpath(cur)
            if not (cur in ("/var", "/tmp", "/etc") and real_cur == f"/private{cur}"):
                raise ValueError(f"Refusing to export HTML through symlinked directory: {cur}")
        cur = os.path.dirname(cur)
    os.makedirs(html_dir, exist_ok=True)
    if not os.path.isdir(html_dir):
        raise NotADirectoryError(f"Parent path is not a directory: {html_dir}")

    _assert_safe_export_target(abs_target)

    payload_bytes = _LONE_SURROGATE_RE.sub("\ufffd", html_doc).encode("utf-8")

    fd, tmp_path = tempfile.mkstemp(prefix=".radar-fleet-", suffix=".html.tmp", dir=html_dir)
    closed = False
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        closed = True
        _assert_safe_export_target(abs_target)
        os.replace(tmp_path, abs_target)
    except BaseException:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return abs_target


def _safe_annotate_conflicts(items: Sequence[Any]) -> Dict[str, List[str]]:
    # 逐項過濾含 NUL 或異常 workspace_path 的資料，防止單筆髒路徑令整份艦隊衝突徽章歸零
    proxies: List[_SanitizedWorktreeItem] = []
    for it in items:
        proxy = _SanitizedWorktreeItem(it)
        raw_ws = getattr(it, "workspace_path", "")
        if not isinstance(raw_ws, str) or "%00" in raw_ws or "\x00" in raw_ws:
            continue
        try:
            _ = rg._collision_key(proxy.workspace_path)
        except (OSError, UnicodeError, ValueError):
            continue
        proxies.append(proxy)
    try:
        return rg.annotate_worktree_conflicts(
            proxies,
            auto_resumable_states=rg.DEFAULT_AUTO_RESUMABLE_STATES,
        )
    except (OSError, UnicodeError, ValueError):
        return {}


def _norm_category(item: Any) -> str:
    return clean_untrusted_text(getattr(item, "category", "DONE")).strip() or "DONE"


def render_fleet_html(
    items: Sequence[Any],
    stats: Dict[str, Any],
    elapsed_ms: float,
    *,
    script_cmd: Optional[str] = None,
    limit: int = DEFAULT_SCAN_LIMIT,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    conflicts_map: Optional[Dict[str, List[str]]] = None,
) -> str:
    """
    產出零外部依賴、100% 離線可攜式單檔 HTML5 艦隊儀表板。
    支援暗色／亮色主題切換、六態分類摘要卡片、專案與狀態膠囊篩選、即時全文檢索、家譜深度／同目錄衝突徽章與一鍵安全續跑複製。
    """
    safe_stats = stats if isinstance(stats, dict) else {}
    safe_elapsed = max(0.0, _safe_float(elapsed_ms, 0.0))

    computed_conflicts = (
        conflicts_map
        if isinstance(conflicts_map, dict)
        else _safe_annotate_conflicts(items)
    )

    counts: Dict[str, int] = {k: 0 for k, _, _, _ in _STATE_META}
    for it in items:
        cat = _norm_category(it)
        counts[cat] = counts.get(cat, 0) + 1

    # 依行動優先順序排列（卡住／暫停／待拍板／執行中優先於 DONE），同狀態內依最近更新時間倒序
    ordered_items = sorted(
        list(items),
        key=lambda it: (
            _STATE_SORT_PRIORITY.get(_norm_category(it), 6),
            -_safe_float(getattr(it, "update_epoch", 0.0), 0.0),
            clean_untrusted_text(getattr(it, "cid", "")),
        ),
    )

    def _item_is_stalled(it: Any) -> bool:
        try:
            eff_retries = rcb.validate_max_retries(max_retries)
            return rcb.is_stalled_loop(it, max_retries=eff_retries)
        except rcb.InvalidMaxRetriesError:
            # max_retries 越界（如 10**7）時，若 retry_depth > 0 保守 fail-closed 標示 STALLED_LOOP
            return getattr(it, "stalled_loop", False) is True or _safe_int(getattr(it, "retry_depth", 0), 0) > 0

    listed = _safe_int(safe_stats.get("listed", len(ordered_items)), len(ordered_items))
    superseded = _safe_int(safe_stats.get("superseded_skipped", 0), 0)
    # 批次續跑計數與 --resume 一致排除已觸發 STALLED_LOOP 的對話，避免使用者複製後誤以為會重試已卡死會話
    resumable_cnt = sum(
        1
        for it in ordered_items
        if _norm_category(it) in rg.DEFAULT_AUTO_RESUMABLE_STATES
        and not _item_is_stalled(it)
    )
    active_cnt = sum(1 for it in ordered_items if _norm_category(it) != "DONE")
    done_cnt = counts.get("DONE", 0)
    running_cnt = counts.get("RUNNING", 0)

    project_totals: Dict[str, int] = {}
    project_active: Dict[str, int] = {}
    conflict_cnt = 0

    color_by_cat = {k: color for k, _, _, color in _STATE_META}
    js_sessions: List[Dict[str, Any]] = []
    card_html_parts: List[str] = []

    for idx, it in enumerate(ordered_items):
        orig_cid = getattr(it, "cid", "")
        # 先對未經清理與轉型的原始 cid 執行白名單驗證，阻絕控制字元被剝除或非字串轉型後偽造其他會話前綴
        cid_safe = is_safe_cid(orig_cid)
        conflict_key = orig_cid if isinstance(orig_cid, str) else ""
        raw_cid = clean_untrusted_text(orig_cid)
        cid_short = raw_cid[:8] if raw_cid else "unknown"
        title = clean_untrusted_text(getattr(it, "title", "")) or "(Untitled Session)"
        proj = clean_untrusted_text(getattr(it, "project_name", "")) or "global"
        ws_path = clean_untrusted_text(getattr(it, "workspace_path", ""))
        cat = _norm_category(it)
        reason = clean_untrusted_text(getattr(it, "reason", ""))
        model = clean_untrusted_text(getattr(it, "model", ""))
        steps = max(0, _safe_int(getattr(it, "step_count", 0), 0))
        depth = _lineage_depth(it)

        raw_conflicts = getattr(it, "worktree_conflicts", None)
        if isinstance(raw_conflicts, (list, tuple)) and raw_conflicts:
            peer_list_src = raw_conflicts
        elif conflict_key and conflict_key in computed_conflicts:
            peer_list_src = computed_conflicts[conflict_key]
        else:
            peer_list_src = []
        if not isinstance(peer_list_src, (list, tuple)):
            peer_list_src = []
        seen_peers: set = set()
        peers: List[str] = []
        for p in peer_list_src:
            cp = clean_untrusted_text(p)
            if not cp or cp == raw_cid or cp in seen_peers:
                continue
            seen_peers.add(cp)
            peers.append(cp)
        if peers:
            conflict_cnt += 1

        project_totals[proj] = project_totals.get(proj, 0) + 1
        if cat != "DONE":
            project_active[proj] = project_active.get(proj, 0) + 1

        raw_enrich = getattr(it, "enrichment", None)
        enrich = raw_enrich if isinstance(raw_enrich, dict) else {}

        badge_parts: List[str] = []
        lineage_cls = "badge badge-lineage-deep" if depth > 1 else "badge badge-lineage"
        lineage_lbl = f"gen#{depth}"
        badge_parts.append(
            f'<span class="{lineage_cls}" title="Handoff lineage generation {depth}">{escape_html(lineage_lbl)}</span>'
        )

        search_tokens: List[str] = [
            raw_cid,
            title,
            proj,
            ws_path,
            cat,
            reason,
            model,
            lineage_lbl,
        ]

        is_stalled = _item_is_stalled(it)
        retry_depth = max(0, _safe_int(getattr(it, "retry_depth", 0), 0))
        if is_stalled:
            stalled_lbl = f"STALLED_LOOP (retry#{retry_depth})" if retry_depth > 0 else "STALLED_LOOP"
            search_tokens.append("STALLED_LOOP")
            search_tokens.append(stalled_lbl)
            badge_parts.append(
                '<span class="badge badge-conflict" '
                'title="Circuit breaker tripped after repeated unprogressed auto-resumes">'
                f"{escape_html(stalled_lbl)}</span>"
            )

        for peer in peers:
            peer_lbl = f"CONFLICT:{peer[:8]}"
            search_tokens.append(peer)
            search_tokens.append(peer_lbl)
            badge_parts.append(
                f'<span class="badge badge-conflict" title="Shared worktree conflict with {escape_html(peer)}">'
                f"{escape_html(peer_lbl)}</span>"
            )

        git_branch = clean_untrusted_text(enrich.get("git_branch", ""))
        git_head = clean_untrusted_text(enrich.get("git_head", ""))
        if git_branch:
            dirty_mark = "*" if enrich.get("git_dirty") is True else ""
            head_suffix = f"@{git_head[:7]}" if git_head else ""
            branch_lbl = f"git:{git_branch}{dirty_mark}{head_suffix}"
            search_tokens.append(branch_lbl)
            badge_parts.append(f'<span class="badge badge-enrich">{escape_html(branch_lbl)}</span>')

        if enrich.get("branch_merged") is True:
            search_tokens.append("MERGED")
            badge_parts.append('<span class="badge badge-ok">MERGED</span>')

        if enrich.get("near_context_cliff") is True:
            ctx_tok = _safe_int(enrich.get("last_ctx_tokens", 0), 0)
            ctx_lbl = f"CTX>=260K ({ctx_tok // 1000}K)" if ctx_tok > 0 else "CTX>=260K"
            search_tokens.append(ctx_lbl)
            badge_parts.append(f'<span class="badge badge-warn">{escape_html(ctx_lbl)}</span>')

        if enrich.get("anchor_git_drift") is True:
            search_tokens.append("GIT_DRIFT")
            badge_parts.append('<span class="badge badge-warn">GIT_DRIFT</span>')

        pr_num = _safe_int(enrich.get("pr_number", 0), 0)
        if pr_num > 0:
            pr_ready = enrich.get("pr_ready") is True
            pr_lbl = f"PR#{pr_num} {'READY' if pr_ready else 'WAIT'}"
            pr_cls = "badge badge-ok" if pr_ready else "badge badge-warn"
            search_tokens.append(pr_lbl)
            badge_parts.append(f'<span class="{pr_cls}">{escape_html(pr_lbl)}</span>')

        resume_cmd = (
            build_resume_command(
                orig_cid,
                cat,
                script_cmd=script_cmd,
                limit=limit,
                max_age_hours=max_age_hours,
                max_retries=max_retries,
                stalled_loop=is_stalled,
            )
            if cid_safe
            else ""
        )

        if cat in {"RUNNING", "DONE"}:
            status_note = "Currently executing — skipped by --resume" if cat == "RUNNING" else "Completed leaf session"
            cmd_html = f'<div class="cmd-row"><span class="cmd-note">{escape_html(status_note)}</span></div>'
        elif not cid_safe or not resume_cmd:
            cmd_html = (
                '<div class="cmd-row">'
                '<span class="badge badge-conflict">Unsafe CID blocked (shell copy disabled)</span>'
                '<button type="button" class="copy-btn" disabled aria-disabled="true">Copy Blocked</button>'
                "</div>"
            )
        else:
            cmd_id = f"session-cmd-{idx}"
            cmd_html = (
                '<div class="cmd-row">'
                f'<code id="{cmd_id}" class="cmd-code">{escape_html(resume_cmd)}</code>'
                '<span class="copy-wrap">'
                f'<button type="button" class="copy-btn" command="--copy" commandfor="{cmd_id}" '
                f'data-cid="{escape_html(raw_cid)}" '
                f'aria-label="Copy resume command for session {escape_html(cid_short)}">'
                "Copy Command</button>"
                '<span class="copy-tip" role="status"></span>'
                "</span>"
                "</div>"
            )

        meta_bits = [
            f"<span>proj={escape_html(proj)}</span>",
            f"<span>steps={steps}</span>",
        ]
        if model:
            meta_bits.append(f"<span>model={escape_html(model)}</span>")
        if ws_path:
            meta_bits.append(f"<span>ws={escape_html(ws_path)}</span>")

        accent = color_by_cat.get(cat, "#64748b")
        reason_html = f'<p class="session-reason">{escape_html(reason)}</p>' if reason else ""

        card_html_parts.append(
            f'<article class="session-card" data-session-idx="{idx}" data-cat="{escape_html(cat)}" style="--state-accent: {accent};">'
            '<div class="session-head">'
            '<div class="session-title-wrap">'
            f'<span class="session-cid" title="{escape_html(raw_cid)}">{escape_html(cid_short)}</span>'
            f'<h2 class="session-title">{escape_html(title)}</h2>'
            "</div>"
            f'<span class="session-state-tag">{escape_html(cat)}</span>'
            "</div>"
            f'<div class="session-meta">{"".join(meta_bits)}</div>'
            f"{reason_html}"
            f'<div class="badge-row">{"".join(badge_parts)}</div>'
            f"{cmd_html}"
            "</article>"
        )

        js_sessions.append(
            {
                "cid": raw_cid,
                "project_name": proj,
                "category": cat,
                "lineage_depth": depth,
                "has_conflicts": bool(peers),
                # 同步序列化斷路器狀態，讓前端 Auto-Resumable 篩選與頂端膠囊計數一致排除 STALLED_LOOP
                "stalled_loop": bool(is_stalled),
                "search_blob": " ".join(t for t in search_tokens if t).lower(),
            }
        )

    sorted_projects = sorted(
        project_totals.keys(),
        key=lambda p: (-project_active.get(p, 0), -project_totals.get(p, 0), p.lower()),
    )

    fleet_payload = {
        "sessions": js_sessions,
        "projects": sorted_projects,
    }
    safe_json_blob = escape_json_for_script(fleet_payload)

    # 狀態分布比例橫條
    total_for_bar = max(1, len(ordered_items))
    dist_segments: List[str] = []
    for key, label, _, color in _STATE_META:
        cnt = counts.get(key, 0)
        if cnt > 0:
            pct = (cnt / total_for_bar) * 100.0
            dist_segments.append(
                f'<div class="dist-seg" style="width: {pct:.2f}%; background: {color};" '
                f'title="{escape_html(label)} ({escape_html(key)}): {cnt}"></div>'
            )

    # 六態分類摘要卡片（對齊 README Deterministic 6-State Session Classifier）
    summary_specs = [
        ("PAUSED_UNSTARTED", "Unstarted", "Auto-Resumable", str(counts.get("PAUSED_UNSTARTED", 0)), "PAUSED_UNSTARTED", "#38bdf8"),
        ("PAUSED_INTERRUPTED", "Interrupted", "Auto-Resumable", str(counts.get("PAUSED_INTERRUPTED", 0)), "PAUSED_INTERRUPTED", "#fbbf24"),
        ("PAUSED_PENDING_RELAY", "Pending Relay", "Auto-Resumable", str(counts.get("PAUSED_PENDING_RELAY", 0)), "PAUSED_PENDING_RELAY", "#a78bfa"),
        ("WAITING_USER", "Waiting User", "Protected", str(counts.get("WAITING_USER", 0)), "WAITING_USER", "#fb923c"),
        ("BLOCKED_GATE", "Blocked Gate", "Safety Gate", str(counts.get("BLOCKED_GATE", 0)), "BLOCKED_GATE", "#f43f5e"),
        ("RUNNING_DONE", "Running / Done", "Active / Clean", f"{running_cnt} / {done_cnt}", "RUNNING / DONE", "#22c55e"),
    ]
    summary_cards_html: List[str] = []
    for filter_key, label, hint, count_text, code_lbl, accent in summary_specs:
        summary_cards_html.append(
            f'<button type="button" class="summary-card" data-filter-state="{escape_html(filter_key)}" '
            f'aria-pressed="false" style="--card-accent: {accent};">'
            '<span class="summary-card-head">'
            f'<span class="summary-card-title">{escape_html(label)}</span>'
            f'<span class="summary-card-tag">{escape_html(hint)}</span>'
            "</span>"
            f'<span class="summary-card-count">{escape_html(count_text)}</span>'
            f'<span class="summary-card-code">{escape_html(code_lbl)}</span>'
            "</button>"
        )

    # 狀態膠囊篩選列
    state_pill_specs: List[Tuple[str, str, int]] = [
        ("ALL", "All", len(ordered_items)),
        ("ACTIVE", "Active", active_cnt),
        ("AUTO_RESUMABLE", "Auto-Resumable", resumable_cnt),
    ]
    if conflict_cnt > 0:
        state_pill_specs.append(("CONFLICTS", "Conflicts", conflict_cnt))
    for key, _, _, _ in _STATE_META:
        state_pill_specs.append((key, key, counts.get(key, 0)))

    state_pills_html: List[str] = []
    for pill_key, pill_lbl, pill_cnt in state_pill_specs:
        pressed = "true" if pill_key == "ALL" else "false"
        state_pills_html.append(
            f'<button type="button" class="filter-pill" data-state-pill="{escape_html(pill_key)}" '
            f'aria-pressed="{pressed}">'
            f'{escape_html(pill_lbl)} <span class="pill-count">({pill_cnt})</span>'
            "</button>"
        )

    # 專案膠囊篩選列
    project_pills_html: List[str] = [
        '<button type="button" class="filter-pill" data-project-idx="__ALL__" aria-pressed="true">'
        f'All Projects <span class="pill-count">({len(ordered_items)})</span>'
        "</button>"
    ]
    for p_idx, proj_name in enumerate(sorted_projects):
        project_pills_html.append(
            f'<button type="button" class="filter-pill" data-project-idx="{p_idx}" aria-pressed="false">'
            f'{escape_html(proj_name)} <span class="pill-count">({project_totals[proj_name]})</span>'
            "</button>"
        )

    bulk_cmd = build_bulk_resume_command(script_cmd=script_cmd, limit=limit, max_age_hours=max_age_hours, max_retries=max_retries)
    bulk_bar_html = ""
    if resumable_cnt > 0 and bulk_cmd:
        bulk_bar_html = (
            '<section class="bulk-cmd-bar" aria-label="Bulk Auto-Resume Command">'
            f'<span class="bulk-cmd-label">Auto-Resumable PAUSED_* ({resumable_cnt}):</span>'
            f'<code id="bulk-resume-cmd" class="cmd-code">{escape_html(bulk_cmd)}</code>'
            '<span class="copy-wrap">'
            '<button type="button" class="copy-btn" command="--copy" commandfor="bulk-resume-cmd" '
            'aria-label="Copy bulk resume command">Copy Bulk Resume</button>'
            '<span class="copy-tip" role="status"></span>'
            "</span>"
            "</section>"
        )

    empty_fleet_html = (
        '<div id="empty-fleet-state" class="empty-state">No leaf sessions found within scan window.</div>'
        if not ordered_items
        else ""
    )

    subtitle = (
        f"Deterministic 6-State Classifier | Scan: {safe_elapsed:.1f} ms | "
        f"Leaves: {len(ordered_items)} (collapsed {superseded} superseded of {listed}) | "
        f"Conflicts: {conflict_cnt}"
    )

    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '  <meta charset="utf-8">',
        '  <meta name="viewport" content="width=device-width, initial-scale=1">',
        f'  <meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">',
        '  <meta name="referrer" content="no-referrer">',
        '  <meta name="color-scheme" content="light dark">',
        f"  <script>{_HEAD_FOUC_SCRIPT}</script>",
        "  <title>Antigravity Session Radar — Fleet Dashboard</title>",
        f"  <style>{_DASHBOARD_CSS}</style>",
        "</head>",
        "<body>",
        '  <main class="container">',
        '    <header class="top-bar">',
        "      <div>",
        '        <h1 class="brand-title">Antigravity Session Radar — Fleet Dashboard</h1>',
        f'        <p class="brand-subtitle">{escape_html(subtitle)}</p>',
        "      </div>",
        '      <div class="header-actions">',
        '        <button type="button" id="theme-toggle" class="theme-btn" aria-label="Toggle dark and light theme" aria-pressed="false">',
        '          <span id="theme-label">Theme</span>',
        "        </button>",
        "      </div>",
        "    </header>",
        f"    {bulk_bar_html}",
        f'    <div class="dist-bar" role="img" aria-label="Session state distribution">{"".join(dist_segments)}</div>',
        '    <section class="summary-grid" aria-label="6-State Summary Cards">',
        f'      {"".join(summary_cards_html)}',
        "    </section>",
        '    <section class="controls-panel" aria-label="Session Filters">',
        '      <div class="search-row">',
        '        <input type="search" id="session-search" class="search-input" '
        'placeholder="Search CID, title, project, reason, branch, or workspace path..." '
        'autocomplete="off" aria-label="Search sessions">',
        '        <button type="button" id="clear-filters" class="clear-btn">Reset Filters</button>',
        f'        <span id="visible-count" class="results-status" role="status">Showing {len(ordered_items)} of {len(ordered_items)} leaf sessions</span>',
        "      </div>",
        '      <div class="pill-group" role="group" aria-label="Filter by state">',
        '        <span class="pill-group-label">State:</span>',
        f'        {"".join(state_pills_html)}',
        "      </div>",
        '      <div class="pill-group" role="group" aria-label="Filter by project">',
        '        <span class="pill-group-label">Project:</span>',
        f'        {"".join(project_pills_html)}',
        "      </div>",
        "    </section>",
        '    <section class="session-list" aria-label="Leaf Sessions">',
        f"      {empty_fleet_html}",
        '      <div id="empty-filter-state" class="empty-state" hidden>No sessions match the current search or filter pills.</div>',
        f'      {"".join(card_html_parts)}',
        "    </section>",
        '    <footer class="footer">',
        "      <span>100% Offline Single-File Dashboard (Strict CSP · Zero External Requests)</span>",
        "      <span>Generated by antigravity-session-radar</span>",
        "    </footer>",
        "  </main>",
        f'  <script id="radar-fleet-data" type="application/json">{safe_json_blob}</script>',
        f"  <script>{_DASHBOARD_JS}</script>",
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(parts)
