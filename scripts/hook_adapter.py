#!/usr/bin/env python3
"""
檔案用途：提供跨宿主（Antigravity / Claude Code / Codex CLI / Gemini CLI）可攜式 Lifecycle Hook 轉接層，負責嚴格邊界讀取、重複鍵與非有限數值拒絕、靜態 ReDoS 防護、事件正規化、純函式策略評估與宿主原生回應序列化；所在層：scripts/；主要關聯：docs/PORTABLE_HOOKS_SPEC.md、tests/test_hook_adapter.py、scripts/auto_archive_hook.py、hooks.json。
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import io
import json
import math
import os
import re
import shlex
import stat
import sys
from typing import Any, BinaryIO, Dict, List, Mapping, Optional, Pattern, Sequence, Tuple, Union
import unicodedata

SCHEMA_VERSION = "portable-hook-envelope/v1"
# 與 TECHNICAL.md 的 MAX_RPC_BYTES 一致，防止惡意或失控 stdin 撐爆記憶體
MAX_PAYLOAD_BYTES = 256 * 1024
MAX_POLICY_FILE_BYTES = 64 * 1024
MAX_IDENTIFIER_LEN = 256
MAX_PATH_LEN = 4096
MAX_REASON_LEN = 1024
MAX_JSON_DEPTH = 32
MAX_INPUT_WALK_DEPTH = 16
MAX_INPUT_WALK_NODES = 1024
MAX_JOINED_STRING_LEN = 16 * 1024
# 靜態 ReDoS 防護上限，確保單次 Hook 評估遠低於 5 秒超時預算
MAX_REGEX_LEN = 512
MAX_REGEX_GROUP_DEPTH = 8
MAX_REGEX_QUANTIFIER_BOUND = 100
MAX_REGEX_BRANCH_PATHS = 128

SUPPORTED_HOSTS = frozenset({"antigravity", "claude", "codex", "gemini"})
CANONICAL_EVENTS = frozenset({"PreToolUse", "PostToolUse", "Stop", "SessionStart"})
CANONICAL_DECISIONS = frozenset({"allow", "deny", "ask", "stop", "noop"})

# 區分 JSON 鍵缺席與顯式 null，防止 {"tool_input": null} 混過物件型別檢查
_MISSING = object()

# 各宿主原生事件名稱對應到中立事件；僅接受各宿主明確支援的名稱，避免跨宿主語意混淆
HOST_EVENT_TO_CANONICAL: Dict[str, Dict[str, str]] = {
    "antigravity": {
        "PreToolUse": "PreToolUse",
        "PostToolUse": "PostToolUse",
        "Stop": "Stop",
        "SessionStart": "SessionStart",
    },
    "claude": {
        "PreToolUse": "PreToolUse",
        "PostToolUse": "PostToolUse",
        "Stop": "Stop",
        "SessionStart": "SessionStart",
    },
    "codex": {
        "PreToolUse": "PreToolUse",
        "PostToolUse": "PostToolUse",
        "Stop": "Stop",
        "SessionStart": "SessionStart",
    },
    "gemini": {
        "BeforeTool": "PreToolUse",
        "AfterTool": "PostToolUse",
        "AfterAgent": "Stop",
        "SessionStart": "SessionStart",
    },
}

CANONICAL_TO_HOST_EVENT: Dict[str, Dict[str, str]] = {
    host: {canonical: native for native, canonical in mapping.items()}
    for host, mapping in HOST_EVENT_TO_CANONICAL.items()
}

# 常見指令鍵與參數鍵配對，用來偵測 {"cmd": "rm", "args": ["-rf", "/"]} 拆分繞過
_COMMAND_FIELD_NAMES = frozenset(
    {"command", "cmd", "program", "executable", "bin", "binary", "file", "shell"}
)
_ARGS_FIELD_NAMES = frozenset({"args", "arguments", "argv", "flags", "params", "options"})

# 額外封鎖常見視覺空白 / 隱形 Mn 組合記號 / 偽裝字元，避免工具名或 session_id 遭 homoglyph / 隱形填充繞過策略比對
_EXTRA_INVISIBLE_CODEPOINTS = frozenset(
    {
        0x034F,  # COMBINING GRAPHEME JOINER (Mn)
        0x115F,  # HANGUL CHOSEONG FILLER
        0x1160,  # HANGUL JUNGSEONG FILLER
        0x17B4,  # KHMER VOWEL INHERENT AQ (Mn)
        0x17B5,  # KHMER VOWEL INHERENT AA (Mn)
        0x180B,  # MONGOLIAN FREE VARIATION SELECTOR ONE (Mn)
        0x180C,  # MONGOLIAN FREE VARIATION SELECTOR TWO (Mn)
        0x180D,  # MONGOLIAN FREE VARIATION SELECTOR THREE (Mn)
        0x180E,  # MONGOLIAN VOWEL SEPARATOR (Cf in older Unicode, Mn/Zs edge)
        0x180F,  # MONGOLIAN FREE VARIATION SELECTOR FOUR (Mn, Unicode 14.0)
        0x2800,  # BRAILLE PATTERN BLANK
        0x3164,  # HANGUL FILLER
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
)

# 常見西里爾、希臘、亞美尼亞與拉丁無點視覺同形字映射至 ASCII，用於 denylist 與比對副本（絕不用於 allowlist 放行）
_CONFUSABLE_ASCII_MAP = str.maketrans(
    {
        "\u0410": "A", "\u0430": "a",  # Cyrillic A / a
        "\u0412": "B",                  # Cyrillic Ve
        "\u0421": "C", "\u0441": "c",  # Cyrillic Es / es
        "\u0415": "E", "\u0435": "e",  # Cyrillic Ie / ie
        "\u041d": "H",                  # Cyrillic En
        "\u0406": "I", "\u0456": "i",  # Cyrillic I / i
        "\u041a": "K", "\u043a": "k",  # Cyrillic Ka / ka
        "\u041c": "M",                  # Cyrillic Em
        "\u041e": "O", "\u043e": "o",  # Cyrillic O / o
        "\u0420": "P", "\u0440": "p",  # Cyrillic Er / er
        "\u0405": "S", "\u0455": "s",  # Cyrillic Dze / dze
        "\u0422": "T",                  # Cyrillic Te
        "\u0425": "X", "\u0445": "x",  # Cyrillic Ha / ha
        "\u0423": "Y", "\u0443": "y",  # Cyrillic U / u
        "\u04bb": "h", "\u04ba": "H",  # Cyrillic shha
        "\u0501": "d", "\u0500": "D",  # Cyrillic komi de
        "\u04cf": "l", "\u04c0": "I",  # Cyrillic palochka
        "\u0570": "h", "\u0578": "n", "\u0585": "o", "\u057d": "u",  # Armenian confusables
        "\u0131": "i", "\u0261": "g",  # Latin dotless i / script g
        "\u0391": "A", "\u03b1": "a",  # Greek Alpha
        "\u0392": "B",                  # Greek Beta
        "\u0395": "E",                  # Greek Epsilon
        "\u0397": "H",                  # Greek Eta
        "\u0399": "I", "\u03b9": "i",  # Greek Iota
        "\u039a": "K",                  # Greek Kappa
        "\u039c": "M",                  # Greek Mu
        "\u039d": "N",                  # Greek Nu
        "\u039f": "O", "\u03bf": "o",  # Greek Omicron
        "\u03a1": "P",                  # Greek Rho
        "\u03a4": "T",                  # Greek Tau
        "\u03a7": "X",                  # Greek Chi
    }
)

# 7-bit/8-bit CSI 參數範圍不含 \x9b，單趟正則即可線性匹配；OSC/DCS 改由線性掃描函數剝離以防未閉合序列二次方回溯
_ANSI_CSI_ONLY_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_OSC_TERM_RE = re.compile(r"[\x07\x1b\x9c]")
_ANSI_DCS_TERM_RE = re.compile(r"[\x1b\x9c]")


def _strip_ansi_sequences(text: str) -> str:
    """線性掃描並剝離 OSC、DCS/SOS/PM/APC 與 CSI 終端控制序列，防止未閉合 C1 開啟符引發二次方回溯。"""
    if "\x1b" not in text and not any(ch in text for ch in ("\x9d", "\x90", "\x98", "\x9e", "\x9f", "\x9b")):
        return text
    n = len(text)
    i = 0
    osc_no_term_before = -1
    dcs_no_term_before = -1
    out: List[str] = []
    while i < n:
        ch = text[i]
        is_osc = (ch == "\x9d") or (ch == "\x1b" and i + 1 < n and text[i + 1] == "]")
        if is_osc:
            if i >= osc_no_term_before:
                opener_len = 1 if ch == "\x9d" else 2
                m = _ANSI_OSC_TERM_RE.search(text, i + opener_len)
                if m is None:
                    osc_no_term_before = n
                else:
                    j = m.start()
                    term = text[j]
                    if term in ("\x07", "\x9c"):
                        i = j + 1
                        continue
                    if term == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        i = j + 2
                        continue
                    osc_no_term_before = j
            out.append(ch)
            i += 1
            continue
        is_dcs = (ch in ("\x90", "\x98", "\x9e", "\x9f")) or (
            ch == "\x1b" and i + 1 < n and text[i + 1] in ("P", "X", "^")
        )
        if is_dcs:
            if i >= dcs_no_term_before:
                opener_len = 1 if ch != "\x1b" else 2
                m = _ANSI_DCS_TERM_RE.search(text, i + opener_len)
                if m is None:
                    dcs_no_term_before = n
                else:
                    j = m.start()
                    if text[j] == "\x9c":
                        i = j + 1
                        continue
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        i = j + 2
                        continue
                    dcs_no_term_before = j
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return _ANSI_CSI_ONLY_RE.sub("", "".join(out))
_ANSI_C_QUOTE_RE = re.compile(r"\$'((?:\\.|[^'\\])*)'")
_IFS_VAR_RE = re.compile(r"\$\{IFS(?::[^}]*)?\}|\$IFS(?![A-Za-z0-9_])")
_SQL_LINE_COMMENT_RE = re.compile(r"(?:--[^\r\n]*|#[^\r\n]*)")
_MAX_CMD_ARG_COMBOS = 32
_MAX_REGEX_REPEATING_BRANCH_PATHS = 4
_MAX_REGEX_REPEATING_TRAILING_NULLABLE = 1
_MAX_JSON_INT_DIGITS = 100
_ACTION_STRICTNESS_RANK = {"allow": 0, "noop": 1, "ask": 2, "deny": 3}


class HookAdapterError(ValueError):
    """轉接層驗證或解析失敗的基底例外，呼叫端一律以 fail-closed 處置。"""


class UnsupportedHostError(HookAdapterError):
    """宿主不在明確白名單內時拋出。"""


class PayloadTooLargeError(HookAdapterError):
    """輸入位元組超過 MAX_PAYLOAD_BYTES 上限時拋出；保留有界前綴樣本供 PreToolUse fail-closed 判定。"""

    def __init__(self, message: str, *, sample: bytes = b"") -> None:
        super().__init__(message)
        self.sample = sample


class MalformedPayloadError(HookAdapterError):
    """輸入非合法 UTF-8、非嚴格 JSON 物件或型別不符時拋出。"""


class DuplicateKeyError(MalformedPayloadError):
    """JSON 物件含重複鍵時拋出，防止前解析器與後評估器讀到不同值（key-shadowing）。"""


class UnknownEventError(HookAdapterError):
    """事件名稱不在該宿主允許清單內時拋出。"""


class MissingFieldError(HookAdapterError):
    """缺少必要欄位（如 session_id / conversationId 或 tool_name）時拋出。"""


class InvalidIdentifierError(HookAdapterError):
    """識別字包含控制字元、雙向排版字元、隱形字元、空白或超長時拋出。"""


class PolicyEvaluationError(HookAdapterError):
    """策略物件不合法、正則存在 ReDoS 風險或工具輸入結構超出安全遍歷上限時拋出。"""


@dataclass(frozen=True)
class NormalizedHookEvent:
    """跨宿主中立的 Lifecycle Hook 事件封套（純資料、無 I/O）。"""

    host: str
    event: str
    native_event: str
    session_id: str
    tool_name: Optional[str] = None
    tool_input: Optional[Dict[str, Any]] = None
    tool_output: Any = None
    tool_use_id: Optional[str] = None
    cwd: Optional[str] = None
    stop_hook_active: bool = False
    reason: Optional[str] = None
    raw_keys: Tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class HookPolicy:
    """最小純函式策略定義；default_pre_tool_action 預設為 noop，絕不靜默繞過宿主原生人工確認。"""

    default_pre_tool_action: str = "noop"
    denied_tools: Tuple[str, ...] = ()
    ask_tools: Tuple[str, ...] = ()
    allowed_tools: Tuple[str, ...] = ()
    denied_input_patterns: Tuple[str, ...] = ()
    ask_input_patterns: Tuple[str, ...] = ()
    stop_action: str = "stop"
    post_tool_action: str = "noop"
    session_start_action: str = "noop"
    remediation_hint: str = ""


@dataclass(frozen=True)
class HookDecision:
    """中立決策結果；fail_closed=True 代表因輸入或策略異常而觸發安全預設封鎖。"""

    action: str
    reason: str
    remediation: str = ""
    rule_id: str = "default"
    fail_closed: bool = False


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def contains_invisible_or_control_chars(text: str) -> bool:
    """檢查字串是否含控制字元、雙向控制碼、隱形格式字元、行分隔符或變體選擇符。"""
    for ch in text:
        cp = ord(ch)
        if cp in _EXTRA_INVISIBLE_CODEPOINTS or _is_variation_selector(cp):
            return True
        cat = unicodedata.category(ch)
        # Cc/Cf 涵蓋 NUL、換行、ANSI ESC、ZWSP、BOM 與 Bidi override/isolate；Zl/Zp 防斷行注入
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            return True
    return False


def validate_identifier(
    value: Any,
    *,
    field_name: str,
    required: bool = False,
    max_len: int = MAX_IDENTIFIER_LEN,
) -> Optional[str]:
    """嚴格驗證識別字（session_id / tool_name / tool_use_id），不自動 strip 掩蓋控制字元。"""
    if value is None:
        if required:
            raise MissingFieldError(f"Missing required field: {field_name}")
        return None
    if not isinstance(value, str):
        raise InvalidIdentifierError(f"Field '{field_name}' must be a string")
    if not value:
        if required:
            raise MissingFieldError(f"Empty required field: {field_name}")
        return None
    if len(value) > max_len:
        raise InvalidIdentifierError(f"Field '{field_name}' exceeds max length ({max_len})")
    # 在任何正規化前先檢查原始字元，防止頭尾空白或隱形字元被靜默吞掉
    if contains_invisible_or_control_chars(value):
        raise InvalidIdentifierError(
            f"Field '{field_name}' contains invisible, bidi, or control characters"
        )
    if any(ch.isspace() for ch in value):
        raise InvalidIdentifierError(f"Field '{field_name}' must not contain whitespace")
    return value


def _validate_safe_path(value: Any, *, field_name: str) -> Optional[str]:
    """驗證工作目錄路徑：允許一般空格，但嚴格拒絕控制字元、換行與雙向/隱形字元。"""
    if value is None:
        return None
    if not isinstance(value, str):
        raise MalformedPayloadError(f"Field '{field_name}' must be a string")
    if not value:
        return None
    if len(value) > MAX_PATH_LEN:
        raise MalformedPayloadError(f"Field '{field_name}' exceeds max length ({MAX_PATH_LEN})")
    if contains_invisible_or_control_chars(value):
        raise InvalidIdentifierError(
            f"Field '{field_name}' contains invisible, bidi, or control characters"
        )
    return value


def _sanitize_text(text: str, *, max_len: int = MAX_REASON_LEN) -> str:
    """清理回應訊息中的控制與隱形字元，確保序列化到宿主訊息欄位時不破壞版面或終端。"""
    cleaned_chars: List[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in _EXTRA_INVISIBLE_CODEPOINTS or _is_variation_selector(cp):
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            if ch in ("\n", "\r", "\t"):
                cleaned_chars.append(" ")
            continue
        cleaned_chars.append(ch)
    collapsed = " ".join("".join(cleaned_chars).split())
    if len(collapsed) > max_len:
        return collapsed[: max_len - 3] + "..."
    return collapsed


def _validate_host(host: Any) -> str:
    if not isinstance(host, str) or host not in SUPPORTED_HOSTS:
        raise UnsupportedHostError(
            f"Unsupported host {host!r}; allowed hosts: {', '.join(sorted(SUPPORTED_HOSTS))}"
        )
    return host


def _reject_json_constant(token: str) -> Any:
    # Python json.loads 預設接受 NaN/Infinity，但跨語言 protojson/JSON Schema 皆不合法
    raise MalformedPayloadError(f"Non-standard JSON constant rejected: {token}")


def _parse_finite_float(token: str) -> float:
    # 拒絕溢位成 inf/-inf 的浮點數（如 1e999），確保跨語言 JSON 數值邊界一致
    value = float(token)
    if not math.isfinite(value):
        raise MalformedPayloadError(f"Non-finite JSON number rejected: {token}")
    return value


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateKeyError(f"Duplicate JSON key rejected: {key!r}")
        obj[key] = value
    return obj


def read_bounded_bytes(stream: BinaryIO, max_bytes: int = MAX_PAYLOAD_BYTES) -> bytes:
    """以固定上限分塊讀取二進位串流，超過上限立刻中止而不載入整份超長輸入。"""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise MalformedPayloadError("max_bytes must be a positive integer")
    chunks: List[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        chunk = stream.read(min(65536, limit - total))
        if chunk is None:
            # 非阻塞描述符若回傳 None (EAGAIN) 絕不可誤判為 EOF 靜默截斷
            raise MalformedPayloadError("Non-blocking stream returned no data before EOF")
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError(
                f"Hook payload exceeds {max_bytes} bytes limit",
                sample=b"".join(chunks)[:max_bytes],
            )
    return b"".join(chunks)


def _contains_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _assert_bounded_json_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    """顯式檢查解析後 JSON 結構深度（根物件算 depth=1），並拒絕任何鍵或字串中的孤立 UTF-16 surrogate。"""
    stack: List[Tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, str):
            if _contains_lone_surrogate(current):
                raise MalformedPayloadError("Lone UTF-16 surrogate rejected in JSON string")
            continue
        if depth > max_depth:
            raise MalformedPayloadError(f"JSON nesting exceeds max depth ({max_depth})")
        if isinstance(current, dict):
            for key, value in current.items():
                if isinstance(key, str) and _contains_lone_surrogate(key):
                    raise MalformedPayloadError("Lone UTF-16 surrogate rejected in JSON key")
                if isinstance(value, (dict, list, str)):
                    stack.append((value, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list, str)):
                    stack.append((item, depth + 1))


def parse_strict_json_object(
    raw: Union[bytes, str],
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> Dict[str, Any]:
    """嚴格解析單一 JSON 物件：檢查大小上限、UTF-8、重複鍵、深度上限、非有限數值與頂層型別。"""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise MalformedPayloadError("max_bytes must be a positive integer")
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise PayloadTooLargeError(f"Hook payload exceeds {max_bytes} bytes limit")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MalformedPayloadError(f"Invalid UTF-8 payload: {exc}") from exc
    elif isinstance(raw, str):
        try:
            encoded_len = len(raw.encode("utf-8"))
        except UnicodeEncodeError as exc:
            # 阻擋含孤立 surrogate 之 Python str，避免逃逸 HookAdapterError 造成未捕捉例外
            raise MalformedPayloadError(f"Invalid Unicode surrogate in payload: {exc}") from exc
        if encoded_len > max_bytes:
            raise PayloadTooLargeError(f"Hook payload exceeds {max_bytes} bytes limit")
        text = raw
    else:
        raise MalformedPayloadError("Raw payload must be bytes or str")

    if not text.strip():
        raise MalformedPayloadError("Empty hook payload")

    def _parse_bounded_int(raw_int: str) -> int:
        stripped_digits = raw_int.lstrip("-")
        if len(stripped_digits) > _MAX_JSON_INT_DIGITS:
            raise MalformedPayloadError(
                f"Integer literal exceeds max safe digits ({_MAX_JSON_INT_DIGITS})"
            )
        return int(raw_int)

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except DuplicateKeyError:
        raise
    except MalformedPayloadError:
        raise
    except (ValueError, RecursionError) as exc:
        raise MalformedPayloadError(f"Malformed JSON payload: {exc}") from exc

    if not isinstance(parsed, dict):
        raise MalformedPayloadError("Hook payload top-level JSON value must be an object")
    _assert_bounded_json_depth(parsed)
    return parsed


def _get_single_alias(
    payload: Mapping[str, Any],
    keys: Sequence[str],
    *,
    logical_name: str,
    default: Any = None,
) -> Any:
    """讀取欄位並禁止同一語意的多個 camelCase/snake_case 別名同時出現，防止別名夾帶繞過。"""
    present = [k for k in keys if k in payload]
    if len(present) > 1:
        raise MalformedPayloadError(
            f"Conflicting alias keys for '{logical_name}': {', '.join(present)}"
        )
    if not present:
        return default
    return payload[present[0]]


def normalize_event(host: str, raw_payload: Mapping[str, Any]) -> NormalizedHookEvent:
    """將各宿主原生 Hook 物件正規化為中立封套（純函式、零 I/O、缺漏或型別不符即失敗）。"""
    validated_host = _validate_host(host)
    if not isinstance(raw_payload, Mapping):
        raise MalformedPayloadError("raw_payload must be a mapping")
    if any(not isinstance(k, str) for k in raw_payload.keys()):
        raise MalformedPayloadError("raw_payload keys must all be strings")

    # 依各宿主實際 wire schema 定義欄位映射，避免模糊猜測造成跨宿主誤判
    if validated_host == "antigravity":
        event_raw = _get_single_alias(
            raw_payload, ("hookEventName", "hook_event_name"), logical_name="event"
        )
        session_raw = _get_single_alias(
            raw_payload, ("conversationId", "conversation_id"), logical_name="session_id"
        )
        tool_name_raw = _get_single_alias(
            raw_payload, ("toolName", "tool_name"), logical_name="tool_name"
        )
        tool_input_raw = _get_single_alias(
            raw_payload, ("toolInput", "tool_input"), logical_name="tool_input", default=_MISSING
        )
        tool_output_raw = _get_single_alias(
            raw_payload,
            ("toolOutput", "tool_output", "toolResponse", "tool_response"),
            logical_name="tool_output",
        )
        tool_use_id_raw = _get_single_alias(
            raw_payload, ("toolUseId", "tool_use_id"), logical_name="tool_use_id"
        )
        cwd_raw = _get_single_alias(
            raw_payload, ("cwd", "workspacePath", "workspace_path"), logical_name="cwd"
        )
        stop_active_raw = _get_single_alias(
            raw_payload, ("stopHookActive", "stop_hook_active"), logical_name="stop_hook_active"
        )
        reason_raw = _get_single_alias(raw_payload, ("reason", "source"), logical_name="reason")
    else:
        # Claude Code、Codex CLI、Gemini CLI 均採 snake_case 欄位（Gemini 以事件名稱區分）
        event_raw = raw_payload.get("hook_event_name")
        session_raw = raw_payload.get("session_id")
        tool_name_raw = raw_payload.get("tool_name")
        tool_input_raw = raw_payload.get("tool_input", _MISSING)
        tool_output_raw = _get_single_alias(
            raw_payload, ("tool_response", "tool_output"), logical_name="tool_output"
        )
        tool_use_id_raw = raw_payload.get("tool_use_id")
        cwd_raw = raw_payload.get("cwd")
        stop_active_raw = raw_payload.get("stop_hook_active")
        reason_raw = _get_single_alias(raw_payload, ("reason", "source"), logical_name="reason")

    native_event = validate_identifier(event_raw, field_name="event", required=True)
    assert native_event is not None
    host_event_map = HOST_EVENT_TO_CANONICAL[validated_host]
    if native_event not in host_event_map:
        raise UnknownEventError(
            f"Unknown event {native_event!r} for host {validated_host!r}"
        )
    canonical_event = host_event_map[native_event]

    session_id = validate_identifier(session_raw, field_name="session_id", required=True)
    assert session_id is not None

    is_tool_event = canonical_event in ("PreToolUse", "PostToolUse")
    tool_name = validate_identifier(
        tool_name_raw, field_name="tool_name", required=is_tool_event
    )

    tool_input: Optional[Dict[str, Any]]
    if tool_input_raw is _MISSING:
        # 鍵未出現時允許無參數工具預設為空物件，但顯式傳入 null 視為非物件格式錯誤
        tool_input = {} if is_tool_event else None
    elif isinstance(tool_input_raw, dict):
        # 淺複製避免呼叫端在後續修改原始 dict 影響已正規化物件
        tool_input = dict(tool_input_raw)
    else:
        raise MalformedPayloadError("Field 'tool_input' must be a JSON object")

    tool_use_id = validate_identifier(tool_use_id_raw, field_name="tool_use_id", required=False)
    cwd = _validate_safe_path(cwd_raw, field_name="cwd")

    if stop_active_raw is None:
        stop_hook_active = False
    elif isinstance(stop_active_raw, bool):
        stop_hook_active = stop_active_raw
    else:
        # 嚴格拒絕字串 "false" 等真值陷阱
        raise MalformedPayloadError("Field 'stop_hook_active' must be a boolean")

    if reason_raw is None:
        reason = None
    elif isinstance(reason_raw, str):
        reason = _sanitize_text(reason_raw)
    else:
        raise MalformedPayloadError("Field 'reason' must be a string")

    raw_keys = tuple(sorted(raw_payload.keys()))

    return NormalizedHookEvent(
        host=validated_host,
        event=canonical_event,
        native_event=native_event,
        session_id=session_id,
        tool_name=tool_name,
        tool_input=tool_input,
        tool_output=tool_output_raw if canonical_event == "PostToolUse" else None,
        tool_use_id=tool_use_id,
        cwd=cwd,
        stop_hook_active=stop_hook_active,
        reason=reason,
        raw_keys=raw_keys,
    )


def _fail_closed_decision(
    canonical_event: Optional[str],
    reason: str,
    *,
    rule_id: str,
    remediation: str = "",
) -> HookDecision:
    """依事件型別選擇最安全的失敗封閉決策：PreToolUse 必 deny、Stop 必安全停止不循環。"""
    clean_reason = _sanitize_text(reason)
    clean_remediation = _sanitize_text(remediation) if remediation else ""
    if canonical_event == "Stop":
        return HookDecision(
            action="stop",
            reason=clean_reason,
            remediation=clean_remediation
            or "Halt turn safely without retrying; inspect hook payload logs.",
            rule_id=rule_id,
            fail_closed=True,
        )
    if canonical_event in ("PostToolUse", "SessionStart"):
        return HookDecision(
            action="noop",
            reason=clean_reason,
            remediation=clean_remediation
            or "No-op fallback applied; inspect hook input schema and adapter diagnostics.",
            rule_id=rule_id,
            fail_closed=True,
        )
    # 未知事件或 PreToolUse 一律視為高風險工具授權邊界，拒絕放行
    return HookDecision(
        action="deny",
        reason=clean_reason,
        remediation=clean_remediation
        or "Tool call blocked fail-closed; fix malformed hook payload or policy configuration.",
        rule_id=rule_id,
        fail_closed=True,
    )


def _parse_brace_quantifier(pattern: str, start: int) -> Optional[Tuple[int, int, Optional[int]]]:
    """對齊 Python re._parser 解析 {m}、{m,}、{m,n}、{,n}、{,} 量詞；非合法語法（如 {}）回傳 None 視為字面大括號。"""
    n = len(pattern)
    i = start + 1
    if i >= n or pattern[i] == "}":
        return None
    # 靜態掃描僅允許 ASCII 數字，避免 Python str.isdigit() 把 '²' 等字元誤認並於 int() 拋出 ValueError
    m_start = i
    while i < n and ("0" <= pattern[i] <= "9"):
        i += 1
    lo_str = pattern[m_start:i]
    if i < n and pattern[i] == ",":
        i += 1
        n_start = i
        while i < n and ("0" <= pattern[i] <= "9"):
            i += 1
        hi_str = pattern[n_start:i]
        min_rep = int(lo_str) if lo_str else 0
        max_rep: Optional[int] = int(hi_str) if hi_str else None
    else:
        if not lo_str:
            return None
        min_rep = int(lo_str)
        max_rep = min_rep
    if i >= n or pattern[i] != "}":
        return None
    end_idx = i + 1
    # 吸收惰性 (? ) 或佔有 (+ ) 修飾符
    if end_idx < n and pattern[end_idx] in ("?", "+"):
        end_idx += 1
    return (end_idx, min_rep, max_rep)


# 將 Unicode 字元空間劃分為 128 個精確 ASCII 位元與 4 個互斥非 ASCII 類別位元，
# 以單一整數 bitmask 進行 O(1) 交集檢查，確保重複量詞之間的強制分隔字元與前序重複集合完全互斥。
_BUCKET_NON_ASCII_DIGIT = 1 << 128
_BUCKET_NON_ASCII_WORD = 1 << 129
_BUCKET_NON_ASCII_SPACE = 1 << 130
_BUCKET_NON_ASCII_OTHER = 1 << 131
_ASCII_BUCKET_MASK = (1 << 128) - 1
_NON_ASCII_BUCKET_MASK = (
    _BUCKET_NON_ASCII_DIGIT
    | _BUCKET_NON_ASCII_WORD
    | _BUCKET_NON_ASCII_SPACE
    | _BUCKET_NON_ASCII_OTHER
)
_ALL_CHAR_BUCKETS = _ASCII_BUCKET_MASK | _NON_ASCII_BUCKET_MASK

_RE_UNI_DIGIT = re.compile(r"\d")
_RE_UNI_WORD = re.compile(r"\w")
_RE_UNI_SPACE = re.compile(r"\s")

_ASCII_DIGIT_MASK = sum(1 << cp for cp in range(ord("0"), ord("9") + 1))
_ASCII_UPPER_MASK = sum(1 << cp for cp in range(ord("A"), ord("Z") + 1))
_ASCII_LOWER_MASK = sum(1 << cp for cp in range(ord("a"), ord("z") + 1))
_ASCII_WORD_MASK = _ASCII_DIGIT_MASK | _ASCII_UPPER_MASK | _ASCII_LOWER_MASK | (1 << ord("_"))
_ASCII_SPACE_MASK = sum(1 << cp for cp in (9, 10, 11, 12, 13, 32))
# Python Unicode 模式下的 \s 額外涵蓋 ASCII 檔案/群組/紀錄/單元分隔符 (0x1C..0x1F)
_UNICODE_ASCII_SPACE_MASK = _ASCII_SPACE_MASK | sum(1 << cp for cp in (28, 29, 30, 31))

_UNICODE_DIGIT_MASK = _ASCII_DIGIT_MASK | _BUCKET_NON_ASCII_DIGIT
_UNICODE_WORD_MASK = _ASCII_WORD_MASK | _BUCKET_NON_ASCII_DIGIT | _BUCKET_NON_ASCII_WORD
_UNICODE_SPACE_MASK = _UNICODE_ASCII_SPACE_MASK | _BUCKET_NON_ASCII_SPACE
# Unicode 大小寫摺疊中 'i'/'I'、'k'/'K' 與 's'/'S' 會跨邊界匹配非 ASCII（\u0130/\u0131、\u212a、\u017f）
_UNICODE_CASEFOLD_BRIDGE_MASK = (
    (1 << ord("i"))
    | (1 << ord("I"))
    | (1 << ord("k"))
    | (1 << ord("K"))
    | (1 << ord("s"))
    | (1 << ord("S"))
)
MAX_REGEX_TRAILING_NULLABLE = 4
MAX_REGEX_TOTAL_QUANTIFIERS = 16

_SIMPLE_CONTROL_ESCAPES: Dict[str, int] = {
    "a": 0x07,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
}


def _codepoint_bucket(cp: int) -> int:
    """將單一 Unicode codepoint 對應至 132-bit 互斥字元桶。"""
    if 0 <= cp < 128:
        return 1 << cp
    ch = chr(cp)
    if _RE_UNI_DIGIT.match(ch):
        return _BUCKET_NON_ASCII_DIGIT
    if _RE_UNI_WORD.match(ch):
        return _BUCKET_NON_ASCII_WORD
    if _RE_UNI_SPACE.match(ch):
        return _BUCKET_NON_ASCII_SPACE
    return _BUCKET_NON_ASCII_OTHER


def _fold_case_mask(mask: int, ascii_only: bool) -> int:
    """在 (?i) 模式下雙向展開大小寫等價字元集合（涵蓋 ASCII i/k/s <-> NON_ASCII_WORD <-> NON_ASCII_OTHER 跨桶摺疊）。"""
    upper = (mask >> ord("A")) & ((1 << 26) - 1)
    lower = (mask >> ord("a")) & ((1 << 26) - 1)
    letters = upper | lower
    folded = mask | (letters << ord("A")) | (letters << ord("a"))
    if not ascii_only:
        if folded & _UNICODE_CASEFOLD_BRIDGE_MASK:
            folded |= _BUCKET_NON_ASCII_WORD
        if folded & _BUCKET_NON_ASCII_WORD:
            folded |= _UNICODE_CASEFOLD_BRIDGE_MASK | _BUCKET_NON_ASCII_OTHER
        if folded & _BUCKET_NON_ASCII_OTHER:
            folded |= _BUCKET_NON_ASCII_WORD | _UNICODE_CASEFOLD_BRIDGE_MASK
    return folded


def _range_buckets(lo_cp: int, hi_cp: int) -> Tuple[int, int]:
    """計算字元區間 [lo-hi] 的正向超集遮罩與可安全取補集的精確遮罩。"""
    if hi_cp < lo_cp or lo_cp < 0 or hi_cp > 0x10FFFF:
        raise PolicyEvaluationError("Invalid character range in regex pattern")
    pos_mask = 0
    exact_mask = 0
    if lo_cp < 128:
        ascii_hi = min(hi_cp, 127)
        ascii_bits = ((1 << (ascii_hi - lo_cp + 1)) - 1) << lo_cp
        pos_mask |= ascii_bits
        exact_mask |= ascii_bits
    if hi_cp >= 128:
        non_ascii_lo = max(lo_cp, 128)
        if non_ascii_lo == 128 and hi_cp >= 0x10FFFF:
            pos_mask |= _NON_ASCII_BUCKET_MASK
            exact_mask |= _NON_ASCII_BUCKET_MASK
        elif hi_cp - non_ascii_lo <= 256:
            for cp in range(non_ascii_lo, hi_cp + 1):
                pos_mask |= _codepoint_bucket(cp)
        else:
            pos_mask |= _NON_ASCII_BUCKET_MASK
    return pos_mask, exact_mask


def _parse_escape_atom(
    pattern: str,
    idx: int,
    *,
    in_char_class: bool,
    ascii_only: bool,
) -> Tuple[int, int, int, Optional[int], bool]:
    """解析反斜線跳脫序列，回傳 (next_idx, pos_mask, exact_mask, single_cp, is_zero_width)。"""
    n = len(pattern)
    if idx + 1 >= n:
        raise PolicyEvaluationError("Trailing backslash in regex pattern")
    nxt = pattern[idx + 1]

    if not in_char_class:
        if nxt in ("b", "B", "A", "Z"):
            return idx + 2, 0, 0, None, True
        # 反向參照（\1..\9）會讓正則匹配退化為 NP-complete，一律拒絕
        if "1" <= nxt <= "9":
            raise PolicyEvaluationError("Regex backreferences are disallowed for ReDoS safety")

    if nxt in ("d", "D", "w", "W", "s", "S"):
        if nxt in ("d", "D"):
            base = _ASCII_DIGIT_MASK if ascii_only else _UNICODE_DIGIT_MASK
            m = (_ALL_CHAR_BUCKETS ^ base) if nxt == "D" else base
        elif nxt in ("w", "W"):
            base = _ASCII_WORD_MASK if ascii_only else _UNICODE_WORD_MASK
            m = (_ALL_CHAR_BUCKETS ^ base) if nxt == "W" else base
        else:
            base = _ASCII_SPACE_MASK if ascii_only else _UNICODE_SPACE_MASK
            m = (_ALL_CHAR_BUCKETS ^ base) if nxt == "S" else base
        return idx + 2, m, m, None, False

    if in_char_class and nxt == "b":
        cp = 0x08
        b = 1 << cp
        return idx + 2, b, b, cp, False

    if nxt in _SIMPLE_CONTROL_ESCAPES:
        cp = _SIMPLE_CONTROL_ESCAPES[nxt]
        b = 1 << cp
        return idx + 2, b, b, cp, False

    if nxt in ("x", "u", "U"):
        width = 2 if nxt == "x" else (4 if nxt == "u" else 8)
        end_idx = idx + 2 + width
        hex_part = pattern[idx + 2 : end_idx]
        if len(hex_part) != width or any(c not in "0123456789abcdefABCDEF" for c in hex_part):
            raise PolicyEvaluationError(f"Invalid \\{nxt} escape in regex pattern")
        cp = int(hex_part, 16)
        if cp > 0x10FFFF:
            raise PolicyEvaluationError("Unicode escape out of range in regex pattern")
        b = _codepoint_bucket(cp)
        return end_idx, b, (b if cp < 128 else 0), cp, False

    if nxt == "N":
        if idx + 2 >= n or pattern[idx + 2] != "{":
            raise PolicyEvaluationError("Invalid \\N escape in regex pattern")
        close_brace = pattern.find("}", idx + 3)
        if close_brace == -1:
            raise PolicyEvaluationError("Unterminated \\N escape in regex pattern")
        char_name = pattern[idx + 3 : close_brace]
        try:
            ch = unicodedata.lookup(char_name)
        except KeyError as exc:
            raise PolicyEvaluationError(f"Unknown Unicode character name: {char_name}") from exc
        if len(ch) != 1:
            # 拒絕如 KEYCAP DIGIT ONE 等多字元具名序列，避免 ord(ch) 拋出 TypeError 逃逸 fail-closed 邊界
            raise PolicyEvaluationError(
                f"Multi-character Unicode named sequence is unsupported: {char_name}"
            )
        cp = ord(ch)
        b = _codepoint_bucket(cp)
        return close_brace + 1, b, (b if cp < 128 else 0), cp, False

    if "0" <= nxt <= "7":
        end_idx = idx + 2
        while end_idx < min(n, idx + 4) and ("0" <= pattern[end_idx] <= "7"):
            end_idx += 1
        cp = int(pattern[idx + 1 : end_idx], 8) & 0x1FF
        b = _codepoint_bucket(cp)
        return end_idx, b, (b if cp < 128 else 0), cp, False

    cp = ord(nxt)
    b = _codepoint_bucket(cp)
    return idx + 2, b, (b if cp < 128 else 0), cp, False


def _parse_char_class(
    pattern: str,
    start: int,
    *,
    ignorecase: bool,
    ascii_only: bool,
) -> Tuple[int, int]:
    """解析 [...] 或 [^...] 字元類，回傳 (next_idx, Sound 字元桶遮罩)。"""
    n = len(pattern)
    i = start + 1
    negated = False
    if i < n and pattern[i] == "^":
        negated = True
        i += 1

    pos_mask = 0
    exact_mask = 0
    has_pending_single = False
    pending_cp = 0

    def _commit_single(cp: int) -> None:
        nonlocal pos_mask, exact_mask
        b = _codepoint_bucket(cp)
        pos_mask |= b
        if cp < 128:
            exact_mask |= b

    # 字元類開頭緊鄰 [ 或 [^ 的 ] 為字面字元，非結束符號
    if i < n and pattern[i] == "]":
        has_pending_single = True
        pending_cp = ord("]")
        i += 1

    while i < n:
        ch = pattern[i]
        if ch == "]":
            if has_pending_single:
                _commit_single(pending_cp)
            if not negated:
                final_mask = _fold_case_mask(pos_mask, ascii_only) if ignorecase else pos_mask
            else:
                # 取補集時僅排除能保證 100% 覆蓋整個桶的 exact_mask，確保非 ASCII 負向字元類永不低估重疊
                if ignorecase:
                    folded_ascii_excl = _fold_case_mask(
                        exact_mask & _ASCII_BUCKET_MASK, ascii_only=True
                    ) & _ASCII_BUCKET_MASK
                    excl = folded_ascii_excl | (exact_mask & _NON_ASCII_BUCKET_MASK)
                else:
                    excl = exact_mask
                final_mask = _ALL_CHAR_BUCKETS ^ excl
            return i + 1, final_mask

        if ch == "-" and has_pending_single and i + 1 < n and pattern[i + 1] != "]":
            i += 1
            if pattern[i] == "\\":
                next_i, _, _, hi_cp, _ = _parse_escape_atom(
                    pattern, i, in_char_class=True, ascii_only=ascii_only
                )
                if hi_cp is None:
                    raise PolicyEvaluationError("Invalid character range in regex pattern")
                i = next_i
            else:
                hi_cp = ord(pattern[i])
                i += 1
            r_pos, r_exact = _range_buckets(pending_cp, hi_cp)
            pos_mask |= r_pos
            exact_mask |= r_exact
            has_pending_single = False
            continue

        if has_pending_single:
            _commit_single(pending_cp)
            has_pending_single = False

        if ch == "\\":
            next_i, e_pos, e_exact, single_cp, _ = _parse_escape_atom(
                pattern, i, in_char_class=True, ascii_only=ascii_only
            )
            i = next_i
            if single_cp is not None:
                has_pending_single = True
                pending_cp = single_cp
            else:
                pos_mask |= e_pos
                exact_mask |= e_exact
            continue

        has_pending_single = True
        pending_cp = ord(ch)
        i += 1

    raise PolicyEvaluationError("Unterminated character class in regex pattern")


def _validate_safe_regex(pattern: str) -> Pattern[str]:
    """靜態驗證正則無巢狀量詞、重疊分隔重複量詞（如 a*aa*b）、反向參照或超大重複次數，再安全編譯。"""
    if not isinstance(pattern, str) or not pattern:
        raise PolicyEvaluationError("Regex pattern must be a non-empty string")
    if len(pattern) > MAX_REGEX_LEN:
        raise PolicyEvaluationError(f"Regex pattern exceeds max length ({MAX_REGEX_LEN})")

    # 追蹤每個括號層級的有效旗標與前序重複量詞字元集：
    # 唯有遇到與前序重複字元集完全互斥（bitmask 交集為 0）的必填非可空字元，才允許解除重複鏈追蹤，
    # 藉此阻斷 a*aa*aa*aa*aa*b、\w+a\w+、.*x.*、(?i)a*Aa*b 等多項式/超線性回溯。
    def _new_frame(
        *,
        entry_trailing_mask: int = 0,
        entry_nullable_mask: int = 0,
        entry_nullable_count: int = 0,
        ignorecase: bool = False,
        dotall: bool = False,
        ascii_only: bool = False,
        is_zero_width: bool = False,
    ) -> Dict[str, Any]:
        return {
            "ignorecase": ignorecase,
            "dotall": dotall,
            "ascii_only": ascii_only,
            "is_zero_width": is_zero_width,
            "entry_trailing_mask": entry_trailing_mask,
            "trailing_repeating_mask": entry_trailing_mask,
            "out_trailing_mask": 0,
            "entry_nullable_mask": entry_nullable_mask,
            "entry_nullable_count": entry_nullable_count,
            "trailing_nullable_mask": entry_nullable_mask,
            "trailing_nullable_count": entry_nullable_count,
            "out_nullable_mask": 0,
            "out_nullable_count": 0,
            "total_mask": 0,
            # 累積單一分支內展開的選擇路徑乘積與同層分支總和，攔截無 * / + 但展開為 2^k 的 (a|aa)^k 與 a?^k a^k
            "branch_paths": 1,
            "branch_group_count": 0,
            "group_paths_sum": 0,
            "branch_has_non_zw": False,
            "has_empty_branch": False,
            "has_quantifier": False,
            "has_repeating": False,
            "has_alternation": False,
            "pending_atom": False,
            "pending_atom_mask": 0,
            "pending_is_zero_width": False,
            "pending_closed_group": None,
        }

    def _multiply_branch_paths(frame: Dict[str, Any], factor: int) -> None:
        if factor > 1:
            frame["branch_paths"] *= factor
            frame["branch_group_count"] += 1
            if frame["branch_paths"] > MAX_REGEX_BRANCH_PATHS:
                raise PolicyEvaluationError(
                    f"Regex branching complexity exceeds max path budget ({MAX_REGEX_BRANCH_PATHS})"
                )
            # 僅當重複量詞鏈中或已串聯多組分支（避免誤傷尾端 \s+-f 前的單組平鋪 alternation）才套用較嚴上限
            if (
                (frame["trailing_repeating_mask"] != 0 or (frame["has_repeating"] and frame["branch_group_count"] >= 2))
                and frame["branch_paths"] > _MAX_REGEX_REPEATING_BRANCH_PATHS
            ):
                raise PolicyEvaluationError(
                    f"Excessive regex branching combined with repeating quantifier (> {_MAX_REGEX_REPEATING_BRANCH_PATHS})"
                )

    def _flush_pending(frame: Dict[str, Any]) -> None:
        """結算前一個未接量詞的原子是否構成與前序重複量詞完全互斥的強制分隔符。"""
        if not frame["pending_atom"]:
            return
        closed_grp = frame["pending_closed_group"]
        if closed_grp is not None:
            _multiply_branch_paths(frame, closed_grp["group_paths"])
        if frame["pending_is_zero_width"]:
            # 零寬度斷言（\b、^、$、(?=...)）或純空群組（(?:)）不消耗輸入字元，不可解除前序重複追蹤；
            # 若 lookaround 內部自身含重複量詞，保守併入其字元集以防多段 lookaround 疊代回溯。
            if closed_grp is not None and closed_grp["has_repeating"]:
                frame["trailing_repeating_mask"] |= closed_grp["total_mask"]
        elif closed_grp is not None:
            frame["branch_has_non_zw"] = True
            frame["trailing_repeating_mask"] = closed_grp["out_trailing_mask"]
            frame["trailing_nullable_mask"] = closed_grp["out_nullable_mask"]
            if closed_grp.get("is_nullable"):
                # 含空分支群組（如 (?:a|)）雖無 ?/* 仍屬可空，必須計入連續可空上限
                frame["trailing_nullable_count"] += 1
                frame["trailing_nullable_mask"] |= closed_grp["total_mask"]
            else:
                frame["trailing_nullable_count"] = closed_grp["out_nullable_count"]
            if frame["trailing_nullable_count"] > MAX_REGEX_TRAILING_NULLABLE or (
                frame["has_repeating"]
                and frame["trailing_nullable_count"] > _MAX_REGEX_REPEATING_TRAILING_NULLABLE
            ):
                raise PolicyEvaluationError(
                    "Excessive unseparated nullable regex groups are disallowed for ReDoS safety"
                )
            frame["total_mask"] |= closed_grp["total_mask"]
        else:
            frame["branch_has_non_zw"] = True
            atom_mask = frame["pending_atom_mask"]
            frame["total_mask"] |= atom_mask
            if (
                frame["trailing_repeating_mask"] != 0
                and (frame["trailing_repeating_mask"] & atom_mask) == 0
            ):
                frame["trailing_repeating_mask"] = 0
            if (
                frame["trailing_nullable_mask"] != 0
                and (frame["trailing_nullable_mask"] & atom_mask) == 0
            ):
                frame["trailing_nullable_mask"] = 0
                frame["trailing_nullable_count"] = 0
        frame["pending_atom"] = False
        frame["pending_atom_mask"] = 0
        frame["pending_is_zero_width"] = False
        frame["pending_closed_group"] = None

    stack: List[Dict[str, Any]] = [_new_frame()]
    total_quantifiers = 0
    n = len(pattern)
    i = 0

    while i < n:
        ch = pattern[i]
        top = stack[-1]
        if ch == "\\":
            _flush_pending(top)
            next_i, pos_mask, _, _, is_zw = _parse_escape_atom(
                pattern,
                i,
                in_char_class=False,
                ascii_only=top["ascii_only"],
            )
            if not is_zw and top["ignorecase"]:
                pos_mask = _fold_case_mask(pos_mask, top["ascii_only"])
            top["pending_atom"] = True
            top["pending_atom_mask"] = pos_mask
            top["pending_is_zero_width"] = is_zw
            i = next_i
            continue

        if ch == "[":
            _flush_pending(top)
            next_i, class_mask = _parse_char_class(
                pattern,
                i,
                ignorecase=top["ignorecase"],
                ascii_only=top["ascii_only"],
            )
            top["pending_atom"] = True
            top["pending_atom_mask"] = class_mask
            top["pending_is_zero_width"] = False
            i = next_i
            continue

        if ch == "(":
            group_open_idx = i
            _flush_pending(top)
            if len(stack) > MAX_REGEX_GROUP_DEPTH:
                raise PolicyEvaluationError(
                    f"Regex group nesting exceeds max depth ({MAX_REGEX_GROUP_DEPTH})"
                )
            # 拒絕具名反向參照 (?P=name)、內嵌註解 (?#...) 與條件群組 (?(id)...)，消除解析差異與 NP 回溯
            if pattern.startswith("(?P=", i):
                raise PolicyEvaluationError("Named regex backreferences are disallowed for ReDoS safety")
            if pattern.startswith("(?#", i):
                raise PolicyEvaluationError("Regex comment groups (?#...) are disallowed for ReDoS safety")
            if pattern.startswith("(?(", i):
                raise PolicyEvaluationError("Conditional regex groups are disallowed for ReDoS safety")

            child_ic = top["ignorecase"]
            child_dotall = top["dotall"]
            child_ascii = top["ascii_only"]
            child_zw = False

            if i + 1 < n and pattern[i + 1] == "?":
                i += 2
                if i >= n:
                    raise PolicyEvaluationError("Unterminated '(?' group in regex pattern")
                if pattern[i] == "P" and i + 1 < n and pattern[i + 1] == "<":
                    close_name = pattern.find(">", i + 2)
                    if close_name == -1:
                        raise PolicyEvaluationError("Unterminated named group in regex pattern")
                    i = close_name + 1
                elif pattern[i] in (":", ">"):
                    i += 1
                elif pattern[i] in ("=", "!"):
                    child_zw = True
                    i += 1
                elif pattern[i] == "<" and i + 1 < n and pattern[i + 1] in ("=", "!"):
                    child_zw = True
                    i += 2
                else:
                    # 解析全域 (?imsau) 或區間旗標 (?imsau-imsx:...)；拒絕 (?x) verbose 註解模式防偽造分隔符
                    flag_start = i
                    while i < n and pattern[i] not in (":", ")"):
                        i += 1
                    if i >= n:
                        raise PolicyEvaluationError("Unterminated inline flags in regex pattern")
                    flag_spec = pattern[flag_start:i]
                    if not flag_spec:
                        raise PolicyEvaluationError("Empty inline flag group in regex pattern")
                    if "-" in flag_spec:
                        if pattern[i] != ":":
                            raise PolicyEvaluationError("Negated inline flags require a scoped (?flags:...) group")
                        add_flags, sub_flags = flag_spec.split("-", 1)
                    else:
                        add_flags, sub_flags = flag_spec, ""
                    if "x" in add_flags:
                        raise PolicyEvaluationError(
                            "Verbose (?x) regex flag is disallowed for ReDoS safety"
                        )
                    for fc in add_flags:
                        if fc not in ("a", "i", "m", "s", "u"):
                            raise PolicyEvaluationError(f"Unsupported inline regex flag: {fc!r}")
                    for fc in sub_flags:
                        if fc not in ("i", "m", "s", "x"):
                            raise PolicyEvaluationError(f"Unsupported negated inline regex flag: -{fc!r}")

                    if "i" in add_flags:
                        child_ic = True
                    if "i" in sub_flags:
                        child_ic = False
                    if "s" in add_flags:
                        child_dotall = True
                    if "s" in sub_flags:
                        child_dotall = False
                    if "a" in add_flags:
                        child_ascii = True
                    if "u" in add_flags:
                        child_ascii = False

                    if pattern[i] == ")":
                        # 全域旗標（如開頭 (?i)）僅允許位於模式起點，防止舊版 Python 中途開啟 (?i) 破壞前序大小寫互斥假設
                        if group_open_idx != 0:
                            raise PolicyEvaluationError(
                                "Global inline regex flags are only allowed at the start of the pattern"
                            )
                        for fr in stack:
                            fr["ignorecase"] = child_ic
                            fr["dotall"] = child_dotall
                            fr["ascii_only"] = child_ascii
                        i += 1
                        continue
                    i += 1
            else:
                i += 1

            stack.append(
                _new_frame(
                    entry_trailing_mask=top["trailing_repeating_mask"],
                    entry_nullable_mask=top["trailing_nullable_mask"],
                    entry_nullable_count=top["trailing_nullable_count"],
                    ignorecase=child_ic,
                    dotall=child_dotall,
                    ascii_only=child_ascii,
                    is_zero_width=child_zw,
                )
            )
            continue

        if ch == ")":
            if len(stack) <= 1:
                raise PolicyEvaluationError("Unbalanced ')' in regex pattern")
            _flush_pending(top)
            closed = stack.pop()
            parent = stack[-1]
            if closed["has_quantifier"]:
                parent["has_quantifier"] = True
            if closed["has_repeating"]:
                parent["has_repeating"] = True
            if closed["has_alternation"]:
                parent["has_alternation"] = True
            closed_group_paths = closed["group_paths_sum"] + closed["branch_paths"]
            if closed_group_paths > MAX_REGEX_BRANCH_PATHS:
                raise PolicyEvaluationError(
                    f"Regex branching complexity exceeds max path budget ({MAX_REGEX_BRANCH_PATHS})"
                )
            closed_out_trailing = closed["out_trailing_mask"] | closed["trailing_repeating_mask"]
            closed_out_nullable_mask = closed["out_nullable_mask"] | closed["trailing_nullable_mask"]
            closed_out_nullable_count = max(closed["out_nullable_count"], closed["trailing_nullable_count"])
            # 純空或僅含零寬斷言之群組（total_mask == 0，例如 (?:) 或 (\b)）等同零寬原子，不可套用量詞或充當分隔符
            closed_is_zw = closed["is_zero_width"] or (closed["total_mask"] == 0)
            parent["pending_atom"] = True
            parent["pending_is_zero_width"] = closed_is_zw
            if not closed["branch_has_non_zw"]:
                closed["has_empty_branch"] = True
            closed_is_nullable = closed["has_empty_branch"] or (
                closed["out_nullable_count"] > closed["entry_nullable_count"]
            )
            parent["pending_closed_group"] = {
                "has_quantifier": closed["has_quantifier"],
                "has_repeating": closed["has_repeating"],
                "has_alternation": closed["has_alternation"],
                "is_nullable": closed_is_nullable,
                "group_paths": closed_group_paths,
                "out_trailing_mask": (
                    parent["trailing_repeating_mask"]
                    if closed_is_zw
                    else closed_out_trailing
                ),
                "out_nullable_mask": (
                    parent["trailing_nullable_mask"]
                    if closed_is_zw
                    else closed_out_nullable_mask
                ),
                "out_nullable_count": (
                    parent["trailing_nullable_count"]
                    if closed_is_zw
                    else closed_out_nullable_count
                ),
                "total_mask": closed["total_mask"],
            }
            i += 1
            continue

        if ch == "|":
            _flush_pending(top)
            if not top["branch_has_non_zw"]:
                top["has_empty_branch"] = True
            top["branch_has_non_zw"] = False
            top["out_trailing_mask"] |= top["trailing_repeating_mask"]
            top["trailing_repeating_mask"] = top["entry_trailing_mask"]
            top["out_nullable_mask"] |= top["trailing_nullable_mask"]
            top["out_nullable_count"] = max(top["out_nullable_count"], top["trailing_nullable_count"])
            top["trailing_nullable_mask"] = top["entry_nullable_mask"]
            top["trailing_nullable_count"] = top["entry_nullable_count"]
            top["group_paths_sum"] += top["branch_paths"]
            if top["group_paths_sum"] > MAX_REGEX_BRANCH_PATHS:
                raise PolicyEvaluationError(
                    f"Regex branching complexity exceeds max path budget ({MAX_REGEX_BRANCH_PATHS})"
                )
            top["branch_paths"] = 1
            top["has_alternation"] = True
            i += 1
            continue

        quant_detected = False
        is_repeating_quant = False
        is_nullable_quant = False
        is_zero_count_quant = False
        is_optional_single_quant = False
        next_i = i + 1

        if ch in ("+", "*", "?"):
            quant_detected = True
            is_repeating_quant = ch in ("+", "*")
            is_nullable_quant = ch in ("*", "?")
            is_optional_single_quant = ch == "?"
            if next_i < n and pattern[next_i] in ("?", "+"):
                next_i += 1
        elif ch == "{":
            parsed_brace = _parse_brace_quantifier(pattern, i)
            if parsed_brace is not None:
                next_i, min_rep, max_rep = parsed_brace
                if min_rep > MAX_REGEX_QUANTIFIER_BOUND or (
                    max_rep is not None and max_rep > MAX_REGEX_QUANTIFIER_BOUND
                ):
                    raise PolicyEvaluationError(
                        f"Regex repetition bound exceeds max ({MAX_REGEX_QUANTIFIER_BOUND})"
                    )
                if max_rep is not None and max_rep < min_rep:
                    raise PolicyEvaluationError("Regex quantifier max < min")
                quant_detected = True
                is_repeating_quant = (max_rep is None) or (max_rep > 1)
                is_nullable_quant = min_rep == 0
                is_zero_count_quant = max_rep == 0
                is_optional_single_quant = min_rep == 0 and max_rep == 1

        if quant_detected:
            total_quantifiers += 1
            if total_quantifiers > MAX_REGEX_TOTAL_QUANTIFIERS:
                raise PolicyEvaluationError(
                    f"Regex quantifier count exceeds max ({MAX_REGEX_TOTAL_QUANTIFIERS}) for ReDoS safety"
                )
            if not top["pending_atom"] or top["pending_is_zero_width"]:
                raise PolicyEvaluationError(
                    "Quantifier applied to empty or zero-width assertion in regex pattern"
                )
            closed_grp = top["pending_closed_group"]
            # 若被量化的群組內部已含任意量詞，或含分支且受重複量詞修飾，立即視為潛在指數級回溯（ReDoS）
            if closed_grp is not None:
                if closed_grp["has_quantifier"]:
                    raise PolicyEvaluationError(
                        "Nested regex quantifiers are disallowed for ReDoS safety"
                    )
                if closed_grp["has_alternation"] and is_repeating_quant:
                    raise PolicyEvaluationError(
                        "Repeated regex alternation groups are disallowed for ReDoS safety"
                    )
                atom_mask = 0 if is_zero_count_quant else closed_grp["total_mask"]
                base_paths = closed_grp["group_paths"]
            else:
                atom_mask = 0 if is_zero_count_quant else top["pending_atom_mask"]
                base_paths = 1

            if is_zero_count_quant:
                quant_paths = 1
            elif is_optional_single_quant:
                quant_paths = 1 + base_paths
            elif not is_repeating_quant:
                quant_paths = base_paths
            else:
                quant_paths = 1
            _multiply_branch_paths(top, quant_paths)

            top["total_mask"] |= atom_mask
            if not is_zero_count_quant:
                top["branch_has_non_zw"] = True
            if is_repeating_quant:
                # 若前序重複量詞尚未被完全互斥的必填字元隔開（如 a*a*b、a*aa*b、.*x.*、\w+a\w+），一律拒絕
                if top["trailing_repeating_mask"] != 0:
                    raise PolicyEvaluationError(
                        "Overlapping or adjacent repeating regex quantifiers are disallowed for ReDoS safety"
                    )
                # 反向順序（多組分支或可空群組在重複量詞之前，如 (?:a|aa){7}a+Z、(a?){4}a+Z）亦須即時收緊上限；
                # 保留單一平鋪 alternation（如 (?:rm|...|gdisk)\s+-f）之既有相容契約
                if top["branch_group_count"] >= 2 and top["branch_paths"] > _MAX_REGEX_REPEATING_BRANCH_PATHS:
                    raise PolicyEvaluationError(
                        f"Excessive regex branching combined with repeating quantifier (> {_MAX_REGEX_REPEATING_BRANCH_PATHS})"
                    )
                if top["trailing_nullable_count"] > _MAX_REGEX_REPEATING_TRAILING_NULLABLE:
                    raise PolicyEvaluationError(
                        "Excessive unseparated nullable regex quantifiers before repeating quantifier"
                    )
                top["has_repeating"] = True
                top["trailing_repeating_mask"] = atom_mask
            elif not is_nullable_quant:
                # {1} / {1,1} 等同單次必填原子，僅在所有分支皆與前序重複集合完全互斥時才可解除追蹤
                if closed_grp is not None:
                    top["trailing_repeating_mask"] = closed_grp["out_trailing_mask"]
                    top["trailing_nullable_mask"] = closed_grp["out_nullable_mask"]
                    top["trailing_nullable_count"] = closed_grp["out_nullable_count"]
                else:
                    if (
                        top["trailing_repeating_mask"] != 0
                        and (top["trailing_repeating_mask"] & atom_mask) == 0
                    ):
                        top["trailing_repeating_mask"] = 0
                    if (
                        top["trailing_nullable_mask"] != 0
                        and (top["trailing_nullable_mask"] & atom_mask) == 0
                    ):
                        top["trailing_nullable_mask"] = 0
                        top["trailing_nullable_count"] = 0

            # 追蹤連續可空量詞（如 a?a?a?...），避免指數級回溯（2^n）或與重複量詞組合繞過檢查
            if is_nullable_quant:
                top["trailing_nullable_count"] += 1
                top["trailing_nullable_mask"] |= atom_mask
                if top["trailing_nullable_count"] > MAX_REGEX_TRAILING_NULLABLE or (
                    top["has_repeating"]
                    and top["trailing_nullable_count"] > _MAX_REGEX_REPEATING_TRAILING_NULLABLE
                ):
                    raise PolicyEvaluationError(
                        f"Excessive unseparated nullable regex quantifiers (> {MAX_REGEX_TRAILING_NULLABLE}) are disallowed for ReDoS safety"
                    )

            top["has_quantifier"] = True
            top["pending_atom"] = False
            top["pending_atom_mask"] = 0
            top["pending_is_zero_width"] = False
            top["pending_closed_group"] = None
            i = next_i
            continue

        _flush_pending(top)
        top["pending_atom"] = True
        if ch in ("^", "$"):
            top["pending_atom_mask"] = 0
            top["pending_is_zero_width"] = True
        elif ch == ".":
            top["pending_atom_mask"] = (
                _ALL_CHAR_BUCKETS
                if top["dotall"]
                else (_ALL_CHAR_BUCKETS ^ (1 << ord("\n")))
            )
            top["pending_is_zero_width"] = False
        else:
            lit_mask = _codepoint_bucket(ord(ch))
            if top["ignorecase"]:
                lit_mask = _fold_case_mask(lit_mask, top["ascii_only"])
            top["pending_atom_mask"] = lit_mask
            top["pending_is_zero_width"] = False
        i += 1

    if len(stack) != 1:
        raise PolicyEvaluationError("Unbalanced '(' in regex pattern")
    _flush_pending(stack[-1])

    try:
        return re.compile(pattern)
    except (re.error, OverflowError, RecursionError) as exc:
        raise PolicyEvaluationError(f"Invalid or unsafe regex pattern: {exc}") from exc


def _validate_policy_and_compile(
    policy: Any,
) -> Tuple[HookPolicy, Tuple[Pattern[str], ...], Tuple[Pattern[str], ...]]:
    """驗證策略欄位並預先靜態檢查與編譯所有正則，任何異常由呼叫端 fail-closed。"""
    allowed_fields = {
        "default_pre_tool_action",
        "denied_tools",
        "ask_tools",
        "allowed_tools",
        "denied_input_patterns",
        "ask_input_patterns",
        "stop_action",
        "post_tool_action",
        "session_start_action",
        "remediation_hint",
    }
    if isinstance(policy, Mapping):
        unknown_keys = set(policy.keys()) - allowed_fields
        if unknown_keys:
            raise PolicyEvaluationError(
                f"Unknown policy fields: {', '.join(sorted(str(k) for k in unknown_keys))}"
            )
        kwargs: Dict[str, Any] = {}
        for k, v in policy.items():
            if k in (
                "denied_tools",
                "ask_tools",
                "allowed_tools",
                "denied_input_patterns",
                "ask_input_patterns",
            ):
                if isinstance(v, (str, bytes)) or not isinstance(v, Sequence):
                    raise PolicyEvaluationError(f"Policy field '{k}' must be a sequence of strings")
                kwargs[k] = tuple(v)
            else:
                kwargs[k] = v
        try:
            policy_obj = HookPolicy(**kwargs)
        except TypeError as exc:
            raise PolicyEvaluationError(f"Invalid policy definition: {exc}") from exc
    elif isinstance(policy, HookPolicy):
        policy_obj = policy
    else:
        raise PolicyEvaluationError("Policy must be a HookPolicy or mapping")

    if not isinstance(policy_obj.default_pre_tool_action, str) or policy_obj.default_pre_tool_action not in (
        "noop",
        "allow",
        "deny",
        "ask",
    ):
        raise PolicyEvaluationError(
            f"Invalid default_pre_tool_action: {policy_obj.default_pre_tool_action!r}"
        )
    if not isinstance(policy_obj.stop_action, str) or policy_obj.stop_action not in ("stop", "noop"):
        raise PolicyEvaluationError(f"Invalid stop_action: {policy_obj.stop_action!r}")
    if not isinstance(policy_obj.post_tool_action, str) or policy_obj.post_tool_action not in (
        "noop",
        "allow",
        "deny",
        "stop",
    ):
        raise PolicyEvaluationError(f"Invalid post_tool_action: {policy_obj.post_tool_action!r}")
    if not isinstance(policy_obj.session_start_action, str) or policy_obj.session_start_action not in (
        "noop",
        "allow",
        "deny",
        "stop",
    ):
        raise PolicyEvaluationError(
            f"Invalid session_start_action: {policy_obj.session_start_action!r}"
        )
    if not isinstance(policy_obj.remediation_hint, str):
        raise PolicyEvaluationError("remediation_hint must be a string")

    for seq_name in ("denied_tools", "ask_tools", "allowed_tools"):
        seq = getattr(policy_obj, seq_name)
        if isinstance(seq, (str, bytes)) or not isinstance(seq, Sequence):
            raise PolicyEvaluationError(f"Policy field '{seq_name}' must be a sequence of strings")
        for item in seq:
            validate_identifier(item, field_name=seq_name, required=True)

    compiled_deny: List[Pattern[str]] = []
    compiled_ask: List[Pattern[str]] = []
    for pat_name, bucket in (
        ("denied_input_patterns", compiled_deny),
        ("ask_input_patterns", compiled_ask),
    ):
        pats = getattr(policy_obj, pat_name)
        if isinstance(pats, (str, bytes)) or not isinstance(pats, Sequence):
            raise PolicyEvaluationError(f"Policy field '{pat_name}' must be a sequence of strings")
        for pat in pats:
            bucket.append(_validate_safe_regex(pat))

    return policy_obj, tuple(compiled_deny), tuple(compiled_ask)


BUILTIN_POLICY_PRESETS: Dict[str, HookPolicy] = {
    "observe-only": HookPolicy(
        default_pre_tool_action="noop",
        remediation_hint="",
    ),
    "destructive-guard": HookPolicy(
        default_pre_tool_action="noop",
        denied_input_patterns=(
            # 第一段字元類排除分隔字元 'r'/'f'，搭配 matcher 空白壓平以單一 \s 隔開重複量詞，維持線性比對不觸發 ReDoS
            r"\brm\s+-[A-Za-qs-z]*r[A-Za-eg-z]*f[A-Za-z]*\b",
            r"\brm\s+-[A-Za-eg-z]*f[A-Za-qs-z]*r[A-Za-z]*\b",
            r"\brm\s+-[A-Za-qs-z]*r[A-Za-eg-z]*\s-[A-Za-eg-z]*f[A-Za-z]*\b",
            r"\brm\s+-[A-Za-eg-z]*f[A-Za-qs-z]*\s-[A-Za-qs-z]*r[A-Za-z]*\b",
            r"\brm\s+--recursive\s+--force\b",
            r"\brm\s+--force\s+--recursive\b",
            r"\brm\s+--recursive\s+-[A-Za-eg-z]*f[A-Za-z]*\b",
            r"\brm\s+--force\s+-[A-Za-qs-z]*r[A-Za-z]*\b",
            r"\brm\s+-[A-Za-qs-z]*r[A-Za-eg-z]*\s--force\b",
            r"\brm\s+-[A-Za-eg-z]*f[A-Za-qs-z]*\s--recursive\b",
            r"\bgit\s+reset\s+--hard\b",
            r"\bgit\s+-C\s\S+\sreset\s+--hard\b",
            r"\bgit\s+clean\s+-[A-Za-z]*f",
            r"\bgit\s+-C\s\S+\sclean\s+-[A-Za-z]*f",
            r"(?i)(?<!-)\b(?:drop|truncate)\s+table\b",
            r"\bsupabase\s+db\s+(?:reset|push)\b",
            r"\bvercel\s+deploy\s+--prod\b",
        ),
        remediation_hint="Destructive command blocked by destructive-guard preset; request explicit human approval first.",
    ),
    "read-only-audit": HookPolicy(
        default_pre_tool_action="deny",
        denied_tools=(
            "Bash",
            "Write",
            "Edit",
            "MultiEdit",
            "NotebookEdit",
            "run_command",
            "write_file",
            "edit_file",
        ),
        allowed_tools=(
            "Read",
            "Glob",
            "Grep",
            "LS",
            "read_file",
            "find_by_name",
            "grep_search",
            "list_resources",
            "read_resource",
        ),
        remediation_hint="Read-only audit preset active: use read/search inspection tools without mutating files or running commands.",
    ),
}

_POLICY_SEQ_FIELDS = (
    "denied_tools",
    "ask_tools",
    "allowed_tools",
    "denied_input_patterns",
    "ask_input_patterns",
)
_POLICY_SCALAR_FIELDS = (
    "default_pre_tool_action",
    "stop_action",
    "post_tool_action",
    "session_start_action",
    "remediation_hint",
)


def _dedupe_tuple(items: Sequence[str]) -> Tuple[str, ...]:
    seen: set[str] = set()
    ordered: List[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


def get_builtin_policy_preset(name: Any) -> HookPolicy:
    """取得內建策略範本，未知範本名稱一律拋出 PolicyEvaluationError 以觸發 fail-closed。"""
    if not isinstance(name, str) or name not in BUILTIN_POLICY_PRESETS:
        raise PolicyEvaluationError(
            f"Unknown policy preset {name!r}; expected one of: {', '.join(sorted(BUILTIN_POLICY_PRESETS))}"
        )
    preset = BUILTIN_POLICY_PRESETS[name]
    _validate_policy_and_compile(preset)
    return preset


def merge_hook_policies(base: HookPolicy, override_fields: Mapping[str, Any]) -> HookPolicy:
    """合併基底策略與覆寫欄位：規則清單採保序聯集（避免子設定意外洗掉基底 deny 規則），純量欄位由覆寫端優先。"""
    valid_base, _, _ = _validate_policy_and_compile(base)
    allowed_keys = set(_POLICY_SEQ_FIELDS) | set(_POLICY_SCALAR_FIELDS)
    unknown = set(override_fields.keys()) - allowed_keys
    if unknown:
        raise PolicyEvaluationError(
            f"Unknown policy fields: {', '.join(sorted(str(k) for k in unknown))}"
        )

    merged_kwargs: Dict[str, Any] = {}
    for seq_key in _POLICY_SEQ_FIELDS:
        base_seq = list(getattr(valid_base, seq_key))
        if seq_key in override_fields:
            raw_seq = override_fields[seq_key]
            if isinstance(raw_seq, (str, bytes)) or not isinstance(raw_seq, Sequence):
                raise PolicyEvaluationError(f"Policy field '{seq_key}' must be a sequence of strings")
            for elem in raw_seq:
                if not isinstance(elem, str):
                    raise PolicyEvaluationError(f"Policy field '{seq_key}' elements must be strings")
            base_seq.extend(raw_seq)
        merged_kwargs[seq_key] = _dedupe_tuple(base_seq)

    for scalar_key in _POLICY_SCALAR_FIELDS:
        if scalar_key in override_fields:
            if override_fields[scalar_key] is None:
                raise PolicyEvaluationError(f"Policy scalar field '{scalar_key}' must not be null")
            merged_kwargs[scalar_key] = override_fields[scalar_key]
        else:
            merged_kwargs[scalar_key] = getattr(valid_base, scalar_key)

    merged = HookPolicy(**merged_kwargs)
    _validate_policy_and_compile(merged)
    return merged


def load_policy_file(
    path: Union[str, os.PathLike[str]],
    *,
    max_bytes: int = MAX_POLICY_FILE_BYTES,
    base_policy: Optional[HookPolicy] = None,
) -> HookPolicy:
    """以 O_NOFOLLOW 與權限檢查安全載入 JSON 策略檔，拒絕符號連結、全域可寫檔、重複鍵與不安全正則。"""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0 or max_bytes > MAX_PAYLOAD_BYTES:
        raise PolicyEvaluationError(f"Invalid policy file max_bytes: {max_bytes!r}")

    raw_path = os.fspath(path)
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PolicyEvaluationError("Policy file path must be a non-empty string")
    _validate_safe_path(raw_path, field_name="policy_file")

    # 檢查父目錄鏈是否含非系統 symlink（放行 macOS /var、/tmp、/etc -> /private/* 系統別名），防止跨目錄掉包策略檔
    abs_parent = os.path.dirname(os.path.abspath(raw_path))
    cur = abs_parent
    while cur and cur != os.path.dirname(cur):
        if os.path.islink(cur):
            real_cur = os.path.realpath(cur)
            if not (cur in ("/var", "/tmp", "/etc") and real_cur == f"/private{cur}"):
                raise PolicyEvaluationError("Symlinked policy parent directory rejected for security")
        cur = os.path.dirname(cur)

    try:
        lstat_res = os.lstat(raw_path)
    except OSError as exc:
        raise PolicyEvaluationError(f"Unable to stat policy file: {exc}") from exc

    if stat.S_ISLNK(lstat_res.st_mode):
        raise PolicyEvaluationError("Symlinked policy file rejected for security")
    if not stat.S_ISREG(lstat_res.st_mode):
        raise PolicyEvaluationError("Policy file must be a regular file")

    # 加入 O_NONBLOCK 防止攻擊者在 lstat 與 open 之間將路徑替換為無寫入端之 FIFO (named pipe) 造成無限阻塞
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = -1
    try:
        fd = os.open(raw_path, open_flags)
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise PolicyEvaluationError("Opened policy descriptor is not a regular file")
        if hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        # 在 POSIX 系統上拒絕 world-writable 策略檔，防止同機低權限行程篡改共用目錄下的規則
        if os.name == "posix" and (fstat_res.st_mode & stat.S_IWOTH) != 0:
            raise PolicyEvaluationError("World-writable policy file rejected for security")
        if fstat_res.st_size > max_bytes:
            raise PayloadTooLargeError(f"Policy file exceeds {max_bytes} bytes limit")
        with io.FileIO(fd, mode="rb", closefd=True) as stream:
            fd = -1
            raw_bytes = read_bounded_bytes(stream, max_bytes=max_bytes)
    except HookAdapterError as exc:
        raise PolicyEvaluationError(f"Invalid policy file: {exc}") from exc
    except OSError as exc:
        raise PolicyEvaluationError(f"Unable to open policy file safely: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    try:
        parsed = parse_strict_json_object(raw_bytes, max_bytes=max_bytes)
    except HookAdapterError as exc:
        raise PolicyEvaluationError(f"Malformed policy JSON: {exc}") from exc

    file_fields = dict(parsed)
    preset_name = file_fields.pop("preset", _MISSING)
    effective_base = HookPolicy() if base_policy is None else base_policy
    if preset_name is not _MISSING:
        file_preset = get_builtin_policy_preset(preset_name)
        if base_policy is None:
            effective_base = file_preset
        else:
            # 策略檔顯式指定 preset 時，預設動作取較嚴格者且不清空基底補救提示，避免 observe-only 靜默降級 read-only-audit
            base_rank = _ACTION_STRICTNESS_RANK.get(effective_base.default_pre_tool_action, 3)
            file_rank = _ACTION_STRICTNESS_RANK.get(file_preset.default_pre_tool_action, 3)
            stricter_default = (
                effective_base.default_pre_tool_action
                if base_rank >= file_rank
                else file_preset.default_pre_tool_action
            )
            effective_base = merge_hook_policies(
                effective_base,
                {
                    "default_pre_tool_action": stricter_default,
                    "denied_tools": file_preset.denied_tools,
                    "ask_tools": file_preset.ask_tools,
                    "allowed_tools": file_preset.allowed_tools,
                    "denied_input_patterns": file_preset.denied_input_patterns,
                    "ask_input_patterns": file_preset.ask_input_patterns,
                    "stop_action": file_preset.stop_action,
                    "post_tool_action": file_preset.post_tool_action,
                    "session_start_action": file_preset.session_start_action,
                    "remediation_hint": file_preset.remediation_hint or effective_base.remediation_hint,
                },
            )

    return merge_hook_policies(effective_base, file_fields)


def _decode_ansi_c_quotes_for_matching(text: str) -> str:
    """線性解碼 Bash $'...' ANSI-C 字串（含 \\xHH / \\uHHHH / \\UHHHHHHHH / 八進位跳脫），僅供 matcher 副本使用。"""
    def _decode_match(m: re.Match[str]) -> str:
        raw = m.group(1)
        out: List[str] = []
        idx = 0
        ln = len(raw)
        hex_digits = "0123456789abcdefABCDEF"
        while idx < ln:
            if raw[idx] == "\\" and idx + 1 < ln:
                nxt = raw[idx + 1]
                # Bash/Zsh ANSI-C 跳脫支援變長十六進位（\x 1..2、\u 1..4、\U 1..8），避免 \u72\u6d 或 \x9 繞過
                if nxt in ("x", "u", "U"):
                    max_hex = 2 if nxt == "x" else (4 if nxt == "u" else 8)
                    j = idx + 2
                    while j < ln and j < idx + 2 + max_hex and raw[j] in hex_digits:
                        j += 1
                    if j > idx + 2:
                        cp = int(raw[idx + 2:j], 16)
                        if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                            out.append(chr(cp))
                        idx = j
                        continue
                elif nxt in "01234567":
                    j = idx + 1
                    while j < ln and j < idx + 4 and raw[j] in "01234567":
                        j += 1
                    val = int(raw[idx + 1:j], 8)
                    out.append(chr(val) if val <= 0x10FFFF else "")
                    idx = j
                    continue
                out.append({"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b"}.get(nxt, nxt))
                idx += 2
                continue
            out.append(raw[idx])
            idx += 1
        return "".join(out)

    return _ANSI_C_QUOTE_RE.sub(_decode_match, text)


def _strip_invisible_for_matching(text: str) -> str:
    """移除 ANSI 終端序列、零寬／雙向／隱形控制字元並摺疊退格鍵 (\x08)，將垂直與 Unicode 空白轉為一般空白。"""
    no_ansi = _strip_ansi_sequences(text)
    out: List[str] = []
    for ch in no_ansi:
        if ch == "\x08":
            if out:
                out.pop()
            continue
        if ch in ("\x0b", "\x0c", "\x85", "\u2028", "\u2029"):
            out.append(" ")
            continue
        cp = ord(ch)
        if cp in _EXTRA_INVISIBLE_CODEPOINTS or _is_variation_selector(cp):
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            if ch in ("\n", "\r", "\t"):
                out.append(ch)
            continue
        if cat == "Zs":
            out.append(" ")
            continue
        out.append(ch)
    return "".join(out)


def _unwrap_mysql_conditional_comments(text: str) -> str:
    """單次線性掃描展開 MySQL 條件註解（含無版號 /*!TABLE*/），防堵未閉合 /*!1 重複回溯至 EOF 的 O(N^2) ReDoS。"""
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        pos = text.find("/*!", i)
        if pos == -1:
            out.append(text[i:])
            break
        out.append(text[i:pos])
        j = pos + 3
        while j < n and "0" <= text[j] <= "9":
            j += 1
        end = text.find("*/", j)
        if end == -1:
            # 未閉合條件註解僅會延伸至 EOF，直接以單次線性取代移除後續 /*! 開頭並結束，杜絕重複 find("*/") 退化為 O(N^2)
            out.append(" ")
            out.append(re.sub(r"/\*!\d*", " ", text[j:]))
            break
        out.append(" ")
        out.append(text[j:end])
        out.append(" ")
        i = end + 2
    return "".join(out)


def _strip_posix_line_continuations(text: str) -> str:
    """僅在單引號外移除 POSIX 反斜線接行（\\\r?\\n），避免 r\\\nm 或 \"r\\\nm\" 繞過命令語意檢查。"""
    out: List[str] = []
    i = 0
    n = len(text)
    quote: Optional[str] = None
    while i < n:
        ch = text[i]
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and text[i + 1] == "\r" and text[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                out.append(ch)
                out.append(text[i + 1])
                i += 2
                continue
        elif quote is None and ch in ("'", '"'):
            quote = ch
        elif ch == quote:
            quote = None
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_shell_quotes_for_matching(text: str) -> str:
    """僅展開 ${IFS}、移除單引號外接行與 shell 引號／反斜線跳脫，保留 CLI 長旗標 `--hard` 等字樣以免被 SQL 註解規則誤刪。"""
    expanded = _IFS_VAR_RE.sub(" ", _strip_posix_line_continuations(text))
    parts = [ch for ch in expanded if ch not in ("'", '"', "\\")]
    return " ".join("".join(parts).split())


def _normalize_shell_and_sql_for_matching(text: str) -> str:
    """以線性掃描將 SQL 註解與 ${IFS} 轉空白（先移除 SQL 行註解再摺疊 shell 續行，同時防堵註解吞噬與 DR\\nOP/**/TABLE 繞過），僅供 matcher 副本使用。"""
    expanded = _IFS_VAR_RE.sub(" ", text)
    expanded = _SQL_LINE_COMMENT_RE.sub(" ", expanded)
    expanded = _strip_posix_line_continuations(expanded)
    parts: List[str] = []
    i = 0
    n = len(expanded)
    while i < n:
        if expanded[i] == "/" and i + 1 < n and expanded[i + 1] == "*":
            end = expanded.find("*/", i + 2)
            if end != -1:
                parts.append(" ")
                i = end + 2
                continue
        ch = expanded[i]
        if ch not in ("'", '"', "\\"):
            parts.append(ch)
        i += 1
    return " ".join("".join(parts).split())


def _fold_denylist_text(text: str) -> str:
    """將文字做 NFD 去組合音標（Mn/Me）、NFKC 與同形字摺疊，僅用於 deny/ask 比對（絕不用於 allowlist）。"""
    nfd = unicodedata.normalize("NFD", text)
    no_marks = "".join(ch for ch in nfd if unicodedata.category(ch) not in ("Mn", "Me"))
    return unicodedata.normalize("NFKC", no_marks).translate(_CONFUSABLE_ASCII_MAP)


def _fold_identifier_for_denylist(name: str) -> str:
    """將工具名稱做去音標、NFKC、同形字摺疊與 casefold，僅用於 deny/ask 清單比對。"""
    return _fold_denylist_text(name).casefold()


def _append_candidate_string(results: List[str], value: str) -> None:
    """將候選字串（含去隱形字元、ANSI-C 解碼、同形字摺疊與 MySQL/SQL 註解副本）加入比對清單；超長一律 fail-closed。"""
    if not value:
        return
    if len(value) > MAX_JOINED_STRING_LEN:
        raise PolicyEvaluationError(
            f"tool_input candidate string exceeds max inspection length ({MAX_JOINED_STRING_LEN})"
        )
    results.append(value)
    stripped = _strip_invisible_for_matching(value)
    if stripped != value:
        results.append(stripped)
    # 針對以非 ASCII 空白（如 U+2000）切開單字（如 r\u2000m）的混淆，額外產生移除版本供黑名單比對
    if any(ch != " " and unicodedata.category(ch) == "Zs" for ch in value):
        zs_removed = "".join(
            ch for ch in value if ch == " " or unicodedata.category(ch) != "Zs"
        )
        zs_stripped = _strip_invisible_for_matching(zs_removed)
        if zs_stripped and zs_stripped not in results:
            results.append(zs_stripped)
        zs_shell_norm = _normalize_shell_quotes_for_matching(zs_stripped)
        if zs_shell_norm and zs_shell_norm not in results:
            results.append(zs_shell_norm)
    nfkc = unicodedata.normalize("NFKC", stripped)
    if nfkc != stripped and nfkc != value:
        results.append(nfkc)
    # 額外保留 MySQL /*!50000...*/ 與無版號 /*!TABLE*/ 條件註解內文副本，避免 /*...*/ 轉空白誤刪 SQL 關鍵字
    if "/*!" in nfkc:
        mysql_unwrapped = _unwrap_mysql_conditional_comments(nfkc)
        if mysql_unwrapped not in results:
            results.append(mysql_unwrapped)
        mysql_norm = _normalize_shell_and_sql_for_matching(mysql_unwrapped)
        if mysql_norm and mysql_norm not in results:
            results.append(mysql_norm)
    if "$'" in nfkc:
        ansi_decoded = _decode_ansi_c_quotes_for_matching(nfkc)
        # 解碼後的 ANSI-C 字串仍須完整執行隱形字元／ANSI／退格與同形字摺疊，防堵 $'r\u200bm' 與 git $'\u0441lean'
        ansi_stripped = _strip_invisible_for_matching(ansi_decoded)
        ansi_nfkc = unicodedata.normalize("NFKC", ansi_stripped)
        ansi_variants = [ansi_decoded, ansi_stripped, ansi_nfkc]
        if any(ch != " " and unicodedata.category(ch) == "Zs" for ch in ansi_decoded):
            ansi_zs_rm = "".join(
                ch for ch in ansi_decoded if ch == " " or unicodedata.category(ch) != "Zs"
            )
            ansi_variants.append(_strip_invisible_for_matching(ansi_zs_rm))
        ansi_folded = _fold_denylist_text(ansi_nfkc)
        if ansi_folded != ansi_nfkc:
            ansi_variants.append(ansi_folded)
        if "\u04cf" in ansi_nfkc:
            ansi_variants.append(_fold_denylist_text(ansi_nfkc.replace("\u04cf", "i")))
        for av in ansi_variants:
            if not av:
                continue
            if av not in results:
                results.append(av)
            av_shell = _normalize_shell_quotes_for_matching(av)
            if av_shell and av_shell not in results:
                results.append(av_shell)
            av_norm = _normalize_shell_and_sql_for_matching(av)
            if av_norm and av_norm not in results:
                results.append(av_norm)
    shell_norm = _normalize_shell_quotes_for_matching(nfkc)
    if shell_norm and shell_norm not in results:
        results.append(shell_norm)
    dequoted = _normalize_shell_and_sql_for_matching(nfkc)
    if dequoted and dequoted not in results:
        results.append(dequoted)
    folded = _fold_denylist_text(nfkc)
    if folded != nfkc:
        if folded not in results:
            results.append(folded)
        folded_norm = _normalize_shell_and_sql_for_matching(folded)
        if folded_norm and folded_norm not in results:
            results.append(folded_norm)
        folded_shell = _normalize_shell_quotes_for_matching(folded)
        if folded_shell and folded_shell not in results:
            results.append(folded_shell)
    if "\u04cf" in nfkc:
        # Cyrillic palochka（ӏ）在無襯線字體同時近似 l 與 i，額外產生 i 映射副本防堵 wrӏte_file 繞過
        palochka_i = _fold_denylist_text(nfkc.replace("\u04cf", "i"))
        if palochka_i and palochka_i not in results:
            results.append(palochka_i)


def _split_shell_segments_with_sep_linear(cmd: str) -> List[Tuple[str, List[str]]]:
    """以簡單引號感知線性切分 shell 管線／串接段落並保留前導分隔符，避免把 `;` 或 `&&` 誤判為 pipe `|`。"""
    segments: List[Tuple[str, List[str]]] = []
    cur_tokens: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    prev_sep = ""
    i = 0
    n = len(cmd)

    def _flush_tok() -> None:
        if buf:
            cur_tokens.append("".join(buf))
            buf.clear()

    def _flush_seg(next_sep: str) -> None:
        nonlocal prev_sep
        _flush_tok()
        if cur_tokens:
            segments.append((prev_sep, cur_tokens.copy()))
            cur_tokens.clear()
            prev_sep = next_sep
        elif not (next_sep == "\n" and prev_sep in ("|", "|&")):
            # 多行管線（如 `base64 -d | #c\nsh`）遇空段換行不可洗掉前導管線狀態
            prev_sep = next_sep

    while i < n:
        ch = cmd[i]
        if quote is not None:
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < n:
                if cmd[i + 1] == "\n":
                    i += 2
                    continue
                if cmd[i + 1] == "\r" and i + 2 < n and cmd[i + 2] == "\n":
                    i += 3
                    continue
                buf.append(cmd[i + 1])
                i += 2
                continue
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if cmd[i + 1] == "\n":
                i += 2
                continue
            if cmd[i + 1] == "\r" and i + 2 < n and cmd[i + 2] == "\n":
                i += 3
                continue
            buf.append(cmd[i + 1])
            i += 2
            continue
        # 未加引號的 `#` 註解僅於行首或空白後生效，直接跳至換行避免遮蔽或覆寫管線狀態
        if ch == "#" and not buf:
            nl = cmd.find("\n", i)
            if nl == -1:
                break
            i = nl
            continue
        if ch in ("(", ")"):
            _flush_seg(ch)
            i += 1
            continue
        if ch in (";", "\n", "|"):
            if ch == "|" and i + 1 < n and cmd[i + 1] == "|":
                _flush_seg("||")
                i += 2
                continue
            if ch == "|" and i + 1 < n and cmd[i + 1] == "&":
                _flush_seg("|&")
                i += 2
                continue
            _flush_seg(ch)
            i += 1
            continue
        if ch == "&":
            if i + 1 < n and cmd[i + 1] == "&":
                _flush_seg("&&")
                i += 2
                continue
            prev_is_redir = bool(buf) and buf[-1] in (">", "<")
            next_is_redir = i + 1 < n and cmd[i + 1] == ">"
            if not prev_is_redir and not next_is_redir:
                _flush_seg("&")
                i += 1
                continue
        if ch.isspace():
            _flush_tok()
            i += 1
            continue
        buf.append(ch)
        i += 1
    _flush_seg("")
    return segments


def _split_shell_segments_linear(cmd: str) -> List[List[str]]:
    """保留既有純段落切分介面，內部委派含分隔符版本避免重複邏輯。"""
    return [tokens for _, tokens in _split_shell_segments_with_sep_linear(cmd)]


def _enabled_destructive_families(patterns: Sequence[str]) -> frozenset[str]:
    """僅比對內建 destructive-guard 精確樣式來啟用語意檢查家族，避免自訂正則（如 cache clean -f）被誤放寬為 git clean -f。"""
    dg_pats = set(BUILTIN_POLICY_PRESETS["destructive-guard"].denied_input_patterns)
    pat_set = set(patterns)
    matched = pat_set & dg_pats
    if not matched:
        return frozenset()
    enabled: set[str] = set()
    for pat in matched:
        if pat.startswith(r"\brm\s+"):
            enabled.add("rm")
        elif "reset\\s+--hard" in pat:
            enabled.add("git_reset")
        elif "clean\\s+-" in pat:
            enabled.add("git_clean")
        elif pat == r"\bsupabase\s+db\s+(?:reset|push)\b":
            enabled.add("supabase")
        elif pat == r"\bvercel\s+deploy\s+--prod\b":
            enabled.add("vercel")
    # 內建 destructive-guard 同時含完整五大破壞性樣式時一併啟用 base64|sh 管線語意防護
    if {"rm", "git_reset", "git_clean", "supabase", "vercel"}.issubset(enabled):
        enabled.add("pipe_shell")
    return frozenset(enabled)


def _extract_command_substitutions(text: str) -> List[str]:
    """有界線性且外層與內層皆引號感知地擷取 $(...) 與反引號子命令，避免單引號內字面 '$(' 吞沒後續命令。"""
    subs: List[str] = []
    i = 0
    n = len(text)
    outer_q: Optional[str] = None
    while i < n:
        ch = text[i]
        if outer_q == "'":
            if ch == "'":
                outer_q = None
            i += 1
            continue
        if outer_q == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                outer_q = None
                i += 1
                continue
        else:
            # 略過未加引號的 shell 註解，避免註解內的撇號（如 `# don't`）誤開單引號吞沒後續命令替換
            if ch == "#" and (i == 0 or text[i - 1] in " \t\r\n;|&("):
                nl = text.find("\n", i)
                if nl == -1:
                    break
                i = nl
                continue
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ("'", '"'):
                outer_q = ch
                i += 1
                continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            depth = 1
            j = i + 2
            sub_q: Optional[str] = None
            while j < n and depth > 0:
                cj = text[j]
                if sub_q is not None:
                    if cj == sub_q:
                        sub_q = None
                    elif cj == "\\" and sub_q == '"' and j + 1 < n:
                        j += 2
                        continue
                elif cj in ("'", '"'):
                    sub_q = cj
                elif cj == "\\" and j + 1 < n:
                    j += 2
                    continue
                elif cj == "(":
                    depth += 1
                elif cj == ")":
                    depth -= 1
                j += 1
            if depth == 0 and j - 1 > i + 2:
                subs.append(text[i + 2:j - 1])
            i = j
            continue
        if ch == "`":
            end = text.find("`", i + 1)
            if end != -1 and end > i + 1:
                subs.append(text[i + 1:end])
                i = end + 1
                continue
        i += 1
    return subs


def _matches_destructive_shell_semantics(
    candidates: Sequence[str],
    enabled_families: Optional[frozenset[str]] = None,
    _depth: int = 0,
) -> bool:
    """線性檢查 destructive-guard 旗標語意（依家族門控，支援 env/sudo 帶值旗標、git -C/path、$(...) 與 sh -c）。"""
    if _depth > 4:
        return False
    families = (
        enabled_families
        if enabled_families is not None
        else frozenset({"rm", "git_reset", "git_clean", "supabase", "vercel", "pipe_shell"})
    )
    if not families:
        return False
    sudo_value_flags = frozenset({"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t"})
    env_value_flags = frozenset({"-u", "-C", "-S"})
    for cand in candidates:
        for sub_cmd in _extract_command_substitutions(cand):
            if _matches_destructive_shell_semantics([sub_cmd], families, _depth + 1):
                return True
        segments = _split_shell_segments_with_sep_linear(cand)
        prev_was_decoder = False
        for prev_sep, tokens in segments:
            # 管線 `|` 與 `|&` 皆會將解碼輸出導向 shell；其餘分隔符必須重置解碼狀態
            if prev_sep not in ("|", "|&"):
                prev_was_decoder = False
            if not tokens:
                prev_was_decoder = False
                continue
            # 略過 `{` 群組開頭、env VAR=val、sudo -u root 與 command/builtin/exec/nohup 包裝
            idx = 0
            while idx < len(tokens):
                tok = tokens[idx]
                if tok == "{":
                    idx += 1
                    continue
                base_tok = os.path.basename(tok)
                if base_tok == "env":
                    idx += 1
                    while idx < len(tokens):
                        et = tokens[idx]
                        if et in env_value_flags:
                            idx += 2
                        elif et.startswith("-"):
                            idx += 1
                        elif "=" in et and not et.startswith("="):
                            idx += 1
                        else:
                            break
                    continue
                if base_tok == "sudo":
                    idx += 1
                    while idx < len(tokens):
                        st = tokens[idx]
                        if st in sudo_value_flags:
                            idx += 2
                        elif st.startswith("-"):
                            idx += 1
                        else:
                            break
                    continue
                if base_tok in ("command", "builtin", "exec", "nohup"):
                    idx += 1
                    while idx < len(tokens) and tokens[idx].startswith("-"):
                        idx += 1
                    continue
                break
            if idx >= len(tokens):
                prev_was_decoder = False
                continue
            cmd = os.path.basename(tokens[idx])
            args = tokens[idx + 1:]

            if "pipe_shell" in families and prev_was_decoder and cmd in ("sh", "bash", "zsh", "dash"):
                return True
            prev_was_decoder = cmd in ("base64", "xxd")

            # 遞迴檢查 eval（含 eval --）與 sh/bash/zsh/dash -c '<body>' 內層指令
            if cmd == "eval" and args:
                eval_args = args[1:] if args[0] == "--" else args
                if eval_args and _matches_destructive_shell_semantics([" ".join(eval_args)], families, _depth + 1):
                    return True
            elif cmd in ("sh", "bash", "zsh", "dash"):
                for ai, at in enumerate(args):
                    if at == "-c" and ai + 1 < len(args):
                        if _matches_destructive_shell_semantics([args[ai + 1]], families, _depth + 1):
                            return True
                        break
                    if at.startswith("-") and not at.startswith("--") and "c" in at[1:] and ai + 1 < len(args):
                        if _matches_destructive_shell_semantics([args[ai + 1]], families, _depth + 1):
                            return True
                        break

            if cmd == "rm" and "rm" in families:
                has_r = False
                has_f = False
                for tok in args:
                    if tok == "--":
                        break
                    if tok == "--recursive":
                        has_r = True
                    elif tok == "--force":
                        has_f = True
                    elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                        flags = tok[1:]
                        if "r" in flags or "R" in flags:
                            has_r = True
                        if "f" in flags:
                            has_f = True
                if has_r and has_f:
                    return True
            elif cmd == "git" and ("git_reset" in families or "git_clean" in families):
                j = 0
                while j < len(args):
                    a = args[j]
                    if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
                        j += 2
                        continue
                    if (
                        (a.startswith("-C") and len(a) > 2)
                        or (a.startswith("-c") and len(a) > 2)
                        or a.startswith(
                            (
                                "--git-dir=",
                                "--work-tree=",
                                "--namespace=",
                                "--no-pager",
                                "--paginate",
                                "--no-optional-locks",
                                "--bare",
                                "-P",
                                "-p",
                            )
                        )
                    ):
                        j += 1
                        continue
                    break
                if j < len(args):
                    sub = args[j]
                    sub_args = args[j + 1:]
                    if sub == "reset" and "git_reset" in families and "--hard" in sub_args:
                        return True
                    if sub == "clean" and "git_clean" in families:
                        for sa in sub_args:
                            if sa == "--":
                                break
                            if sa == "--force" or (sa.startswith("-") and not sa.startswith("--") and "f" in sa[1:]):
                                return True
            elif cmd == "supabase" and "supabase" in families:
                j = 0
                while j < len(args):
                    a = args[j]
                    if a in ("--project-ref", "--workdir", "--db-url"):
                        j += 2
                        continue
                    if a.startswith("-"):
                        j += 1
                        continue
                    break
                if j + 1 < len(args) and args[j] == "db" and args[j + 1] in ("reset", "push"):
                    return True
            elif cmd == "vercel" and "vercel" in families:
                j = 0
                while j < len(args):
                    a = args[j]
                    if a in ("--scope", "--token", "--cwd"):
                        j += 2
                        continue
                    if a.startswith("-"):
                        j += 1
                        continue
                    break
                if j < len(args) and args[j] == "deploy":
                    d_args = args[j + 1:]
                    for di, da in enumerate(d_args):
                        if da in ("--prod", "--target=production") or (
                            da == "--target" and di + 1 < len(d_args) and d_args[di + 1] == "production"
                        ):
                            return True
    return False


def _collect_string_leaves(
    node: Any,
    *,
    max_depth: int,
    max_nodes: int,
) -> List[str]:
    """在深度與節點上限內遞迴收集子結構中的字串葉節點，忽略數字／布林／null 等混型雜訊。"""
    leaves: List[str] = []
    stack: List[Tuple[Any, int]] = [(node, 0)]
    visited = 0
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise PolicyEvaluationError(f"tool_input nesting exceeds max depth ({max_depth})")
        visited += 1
        if visited > max_nodes:
            raise PolicyEvaluationError(f"tool_input node count exceeds max limit ({max_nodes})")
        if isinstance(current, str):
            if current:
                leaves.append(current)
        elif isinstance(current, dict):
            for v in reversed(list(current.values())):
                stack.append((v, depth + 1))
        elif isinstance(current, (list, tuple)):
            for item in reversed(current):
                stack.append((item, depth + 1))
    return leaves


def _extract_input_strings(
    obj: Any,
    *,
    max_depth: int = MAX_INPUT_WALK_DEPTH,
    max_nodes: int = MAX_INPUT_WALK_NODES,
) -> List[str]:
    """遍歷 tool_input 並額外合成字串陣列與 cmd+args 串接視圖，超長或過深一律 fail-closed。"""
    results: List[str] = []
    ordered_leaves: List[str] = []
    total_leaf_chars = 0
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    visited = 0

    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise PolicyEvaluationError(f"tool_input nesting exceeds max depth ({max_depth})")
        visited += 1
        if visited > max_nodes:
            raise PolicyEvaluationError(f"tool_input node count exceeds max limit ({max_nodes})")

        if isinstance(current, str):
            _append_candidate_string(results, current)
            if current:
                ordered_leaves.append(current)
                total_leaf_chars += len(current)
                # 連同空白分隔符計算合併長度，防止大量短欄位或前綴填充把惡意參數擠出比對窗口
                joined_len = total_leaf_chars + max(0, len(ordered_leaves) - 1)
                if joined_len > MAX_JOINED_STRING_LEN:
                    raise PolicyEvaluationError(
                        f"tool_input combined leaf length exceeds max inspection length ({MAX_JOINED_STRING_LEN})"
                    )
        elif isinstance(current, dict):
            # 針對 {"cmd": "rm", "args": ["-rf", "/", 0]} 或巢狀 args 鍵合成有界 cmd × args 視圖；超過預算一律 fail-closed
            cmd_views: List[List[str]] = []
            arg_views: List[List[str]] = []
            has_cmd_key = any(isinstance(k, str) and k.lower() in _COMMAND_FIELD_NAMES for k in current.keys())
            for k, v in current.items():
                if not isinstance(k, str):
                    continue
                k_lower = k.lower()
                if k_lower in _COMMAND_FIELD_NAMES:
                    leaves = _collect_string_leaves(v, max_depth=max_depth, max_nodes=max_nodes)
                    if leaves:
                        cmd_views.append(leaves)
                elif k_lower in _ARGS_FIELD_NAMES:
                    leaves = _collect_string_leaves(v, max_depth=max_depth, max_nodes=max_nodes)
                    if leaves:
                        arg_views.append(leaves)
                elif has_cmd_key and isinstance(v, (dict, list, tuple)):
                    # 僅當兄弟層確實存在命令鍵時才蒐集巢狀子物件內的 args 欄位，超深分支採 continue 避免跳過同層後續兄弟
                    sub_stack: List[Tuple[Any, int]] = [(v, depth + 1)]
                    sub_seen = 0
                    while sub_stack:
                        sn, sd = sub_stack.pop()
                        if sd > max_depth:
                            continue
                        sub_seen += 1
                        if sub_seen > max_nodes:
                            break
                        if isinstance(sn, dict):
                            for sk, sv in sn.items():
                                if isinstance(sk, str) and sk.lower() in _ARGS_FIELD_NAMES:
                                    sub_leaves = _collect_string_leaves(sv, max_depth=max_depth, max_nodes=max_nodes)
                                    if sub_leaves:
                                        arg_views.append(sub_leaves)
                                elif isinstance(sv, (dict, list, tuple)):
                                    sub_stack.append((sv, sd + 1))
                        elif isinstance(sn, (list, tuple)):
                            for si in sn:
                                if isinstance(si, (dict, list, tuple)):
                                    sub_stack.append((si, sd + 1))
            if cmd_views and arg_views:
                if len(cmd_views) * len(arg_views) > _MAX_CMD_ARG_COMBOS:
                    raise PolicyEvaluationError(
                        f"cmd/args combination count exceeds safe inspection budget ({_MAX_CMD_ARG_COMBOS})"
                    )
                for c_parts in cmd_views:
                    for a_parts in arg_views:
                        combined = c_parts + a_parts
                        _append_candidate_string(results, " ".join(combined))
                        _append_candidate_string(results, shlex.join(combined))

            # 反序壓棧以維持原始插入順序遍歷，同時為 {"rm": "-rf /tmp"} 合成 key + value 檢視副本
            items = list(current.items())
            for k, v in reversed(items):
                if isinstance(k, str) and isinstance(v, str) and k and v:
                    _append_candidate_string(results, f"{k} {v}")
                stack.append((v, depth + 1))
                if isinstance(k, str):
                    _append_candidate_string(results, k)
        elif isinstance(current, (list, tuple)):
            # 針對混型或巢狀陣列（如 ["rm", {"x": "noise"}, "-rf", "/"]）同時合成純字串過濾視圖與遞迴葉視圖
            if current:
                str_only = [item for item in current if isinstance(item, str) and item]
                if str_only:
                    _append_candidate_string(results, " ".join(str_only))
                    _append_candidate_string(results, shlex.join(str_only))
                if any(isinstance(item, (dict, list, tuple)) for item in current):
                    rec_leaves = _collect_string_leaves(current, max_depth=max_depth, max_nodes=max_nodes)
                    if rec_leaves:
                        _append_candidate_string(results, " ".join(rec_leaves))
            for item in reversed(current):
                stack.append((item, depth + 1))

    # 最後附上整份 tool_input 依序串接摘要，涵蓋非標準鍵名的跨欄位拆分
    if len(ordered_leaves) > 1:
        _append_candidate_string(results, " ".join(ordered_leaves))

    return results


def _validate_normalized_event(event: Any) -> NormalizedHookEvent:
    """再次驗證傳入策略評估的事件物件，避免手動建構或塞入不可雜湊型別繞過防護。"""
    if not isinstance(event, NormalizedHookEvent):
        raise MalformedPayloadError("event must be a NormalizedHookEvent")
    _validate_host(event.host)
    if not isinstance(event.event, str) or event.event not in CANONICAL_EVENTS:
        raise UnknownEventError(f"Invalid canonical event: {event.event!r}")
    validate_identifier(event.session_id, field_name="session_id", required=True)
    if event.event in ("PreToolUse", "PostToolUse"):
        validate_identifier(event.tool_name, field_name="tool_name", required=True)
        if event.tool_input is not None and not isinstance(event.tool_input, dict):
            raise MalformedPayloadError("tool_input must be a dict")
    if not isinstance(event.stop_hook_active, bool):
        raise MalformedPayloadError("stop_hook_active must be a bool")
    return event


def evaluate_policy_decision(
    event: Any,
    policy: Any,
) -> HookDecision:
    """純函式策略評估：支援 allow/deny/ask/stop/noop 與補救提示，遇無效輸入或策略一律 fail-closed。"""
    event_hint: Optional[str] = None
    if isinstance(event, NormalizedHookEvent) and isinstance(event.event, str):
        if event.event in CANONICAL_EVENTS:
            event_hint = event.event

    try:
        valid_event = _validate_normalized_event(event)
    except HookAdapterError as exc:
        return _fail_closed_decision(
            event_hint,
            f"Invalid hook event: {exc}",
            rule_id="fail_closed_invalid_event",
        )

    try:
        valid_policy, compiled_deny, compiled_ask = _validate_policy_and_compile(policy)
    except HookAdapterError as exc:
        return _fail_closed_decision(
            valid_event.event,
            f"Invalid hook policy: {exc}",
            rule_id="fail_closed_invalid_policy",
        )

    hint = _sanitize_text(valid_policy.remediation_hint) if valid_policy.remediation_hint else ""

    if valid_event.event == "PreToolUse":
        tool_name = valid_event.tool_name or ""
        folded_tool_name = _fold_identifier_for_denylist(tool_name)
        folded_tool_candidates = {folded_tool_name}
        if "\u04cf" in tool_name:
            # Cyrillic palochka（ӏ）在無襯線字體兼似 l 與 i，黑名單識別同時檢查兩種摺疊結果
            folded_tool_candidates.add(_fold_identifier_for_denylist(tool_name.replace("\u04cf", "i")))
        denied_folded = {_fold_identifier_for_denylist(t) for t in valid_policy.denied_tools}
        ask_folded = {_fold_identifier_for_denylist(t) for t in valid_policy.ask_tools}
        # 優先順序：deny 工具 > deny 輸入樣式 > ask 工具 > ask 輸入樣式 > allowlist > 預設動作（預設 noop）
        if tool_name in valid_policy.denied_tools or (folded_tool_candidates & denied_folded):
            return HookDecision(
                action="deny",
                reason=f"Tool '{tool_name}' is denied by policy.",
                remediation=hint or f"Do not invoke '{tool_name}'; use an approved alternative.",
                rule_id="policy_denied_tool",
            )

        try:
            input_strings = _extract_input_strings(valid_event.tool_input or {})
        except PolicyEvaluationError as exc:
            return _fail_closed_decision(
                "PreToolUse",
                f"Unable to inspect tool_input safely: {exc}",
                rule_id="fail_closed_input_inspection",
            )

        for rx in compiled_deny:
            if any(rx.search(val) for val in input_strings):
                return HookDecision(
                    action="deny",
                    reason=f"Tool '{tool_name}' input matched denied pattern.",
                    remediation=hint or "Remove restricted arguments or obtain explicit manual approval.",
                    rule_id="policy_denied_input_pattern",
                )

        # 僅依策略實際宣告之樣式家族啟用線性語意檢查，避免自訂單一規則誤攔無關指令
        enabled_families = _enabled_destructive_families(valid_policy.denied_input_patterns)
        if enabled_families and _matches_destructive_shell_semantics(input_strings, enabled_families):
            return HookDecision(
                action="deny",
                reason=f"Tool '{tool_name}' input matched destructive shell guard.",
                remediation=hint or "Remove restricted arguments or obtain explicit manual approval.",
                rule_id="policy_denied_input_pattern",
            )

        if tool_name in valid_policy.ask_tools or (folded_tool_candidates & ask_folded):
            return HookDecision(
                action="ask",
                reason=f"Tool '{tool_name}' requires user confirmation.",
                remediation=hint or f"Confirm before executing '{tool_name}'.",
                rule_id="policy_ask_tool",
            )

        for rx in compiled_ask:
            if any(rx.search(val) for val in input_strings):
                return HookDecision(
                    action="ask",
                    reason=f"Tool '{tool_name}' input requires user confirmation.",
                    remediation=hint or "Review the flagged tool arguments before proceeding.",
                    rule_id="policy_ask_input_pattern",
                )

        if tool_name in valid_policy.allowed_tools:
            return HookDecision(
                action="allow",
                reason=f"Tool '{tool_name}' explicitly allowed by policy.",
                rule_id="policy_allowed_tool",
            )

        default_action = valid_policy.default_pre_tool_action
        if default_action == "deny":
            return HookDecision(
                action="deny",
                reason=f"Tool '{tool_name}' denied by default PreToolUse policy.",
                remediation=hint or f"Add '{tool_name}' to allowed_tools if execution is intended.",
                rule_id="policy_default_deny",
            )
        if default_action == "ask":
            return HookDecision(
                action="ask",
                reason=f"Tool '{tool_name}' requires confirmation under default policy.",
                remediation=hint or f"Approve or reject '{tool_name}' interactively.",
                rule_id="policy_default_ask",
            )
        if default_action == "allow":
            return HookDecision(
                action="allow",
                reason=f"Tool '{tool_name}' allowed under explicit default-allow policy.",
                rule_id="policy_default_allow",
            )
        # 預設 noop：回傳 {} 交回宿主原生權限審批流程，不自動繞過互動式確認
        return HookDecision(
            action="noop",
            reason=f"Tool '{tool_name}' deferred to host native permission policy.",
            rule_id="policy_default_noop",
        )

    if valid_event.event == "Stop":
        # 防循環保護：stop_hook_active=True 時無條件回傳 stop，絕不觸發再次續跑
        if valid_event.stop_hook_active:
            return HookDecision(
                action="stop",
                reason="Stop hook already active; halting to prevent infinite loop.",
                remediation="Allow agent turn to terminate.",
                rule_id="stop_anti_loop",
            )
        return HookDecision(
            action=valid_policy.stop_action,
            reason="Safe stop acknowledged.",
            rule_id="stop_default",
        )

    if valid_event.event == "PostToolUse":
        return HookDecision(
            action=valid_policy.post_tool_action,
            reason="PostToolUse evaluated.",
            remediation=hint if valid_policy.post_tool_action in ("deny", "stop") else "",
            rule_id="post_tool_default",
        )

    return HookDecision(
        action=valid_policy.session_start_action,
        reason="SessionStart evaluated.",
        remediation=hint if valid_policy.session_start_action in ("deny", "stop") else "",
        rule_id="session_start_default",
    )


def _format_decision_message(decision: HookDecision) -> str:
    reason = _sanitize_text(decision.reason)
    remediation = _sanitize_text(decision.remediation)
    if reason and remediation and remediation not in reason:
        return _sanitize_text(f"{reason} Remediation: {remediation}")
    return reason or remediation


def render_host_response(
    host: str,
    event: Union[NormalizedHookEvent, str],
    decision: HookDecision,
) -> Tuple[int, Dict[str, Any]]:
    """將中立決策序列化為各宿主精確 wire contract（回傳 (exit_code, json_payload)）。"""
    validated_host = _validate_host(host)

    canonical_event: Optional[str] = None
    if isinstance(event, NormalizedHookEvent):
        if isinstance(event.event, str) and event.event in CANONICAL_EVENTS:
            canonical_event = event.event
    elif isinstance(event, str) and event in CANONICAL_EVENTS:
        canonical_event = event

    if canonical_event is None:
        canonical_event = "PreToolUse"
        decision = _fail_closed_decision(
            "PreToolUse",
            "Unknown canonical event supplied to render_host_response.",
            rule_id="fail_closed_render_event",
        )

    if (
        not isinstance(decision, HookDecision)
        or not isinstance(decision.action, str)
        or decision.action not in CANONICAL_DECISIONS
    ):
        decision = _fail_closed_decision(
            canonical_event,
            "Invalid HookDecision supplied to render_host_response.",
            rule_id="fail_closed_render_decision",
        )

    action = decision.action
    msg = _format_decision_message(decision)

    # 1. Antigravity：嚴格 protojson，禁止輸出任何未定義欄位；Stop 永遠輸出 {"decision":"stop"}
    if validated_host == "antigravity":
        if canonical_event == "Stop":
            # 不變量：無論決策為何，Antigravity Stop 永遠只輸出 {"decision":"stop"}，杜絕 parse error 與無窮迴圈
            return (0, {"decision": "stop"})
        if canonical_event == "SessionStart":
            return (0, {})
        if canonical_event == "PostToolUse":
            return (0, {})
        # PreToolUse：allow/noop 採空物件放行；deny/stop/ask（降級為 deny）皆以 exit 2 + 精簡 protojson 阻斷
        if action in ("allow", "noop"):
            return (0, {})
        return (2, {"decision": "deny"})

    # 2. Claude Code：唯一原生支援 PreToolUse permissionDecision="ask" 與 continue=false 的宿主
    if validated_host == "claude":
        if canonical_event == "Stop":
            # Claude 語意與 Antigravity 相反：回傳 {} (exit 0) 才是允許停止；回傳 block 會強制續跑造成迴圈
            return (0, {})
        if canonical_event == "SessionStart":
            if action in ("deny", "stop"):
                return (0, {"continue": False, "stopReason": msg or "SessionStart stopped by policy."})
            return (0, {})
        if canonical_event == "PostToolUse":
            if action == "deny":
                return (0, {"decision": "block", "reason": msg or "PostToolUse flagged by policy."})
            if action == "stop":
                return (0, {"continue": False, "stopReason": msg or "Stopped after tool execution."})
            return (0, {})
        # PreToolUse
        if action == "noop":
            return (0, {})
        if action == "allow":
            out: Dict[str, Any] = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                }
            }
            if msg:
                out["hookSpecificOutput"]["permissionDecisionReason"] = msg
            return (0, out)
        if action == "ask":
            return (
                0,
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "ask",
                        "permissionDecisionReason": msg or "User confirmation required.",
                    }
                },
            )
        if action == "stop":
            return (
                2 if decision.fail_closed else 0,
                {
                    "continue": False,
                    "stopReason": msg or "Execution halted by PreToolUse policy.",
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": msg or "Execution halted by PreToolUse policy.",
                    },
                },
            )
        return (
            2 if decision.fail_closed else 0,
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": msg or "Tool call denied by policy.",
                }
            },
        )

    # 3. Codex CLI：不支援 PreToolUse ask 或 continue:false，一律安全降級為 exit 2 + deny 防止 fail-open
    if validated_host == "codex":
        if canonical_event == "Stop":
            return (0, {})
        if canonical_event == "SessionStart":
            # Codex CLI SessionStart 可用性視版本而定且不可靠阻斷；採安全 noop 降級，強制規則應掛載於 PreToolUse
            return (0, {})
        if canonical_event == "PostToolUse":
            if action in ("deny", "stop"):
                return (0, {"decision": "block", "reason": msg or "PostToolUse flagged by policy."})
            return (0, {})
        # PreToolUse
        if action == "noop":
            return (0, {})
        if action == "allow":
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                }
            }
            if msg:
                out["hookSpecificOutput"]["permissionDecisionReason"] = msg
            return (0, out)
        # deny / ask（不支援，fail-closed 降級為 deny）/ stop（不支援 continue:false，降級為 deny）一律 exit 2 阻斷
        degraded_note = msg or "Tool call denied by policy."
        if action == "ask":
            degraded_note = _sanitize_text(
                f"Codex CLI does not support PreToolUse 'ask'; degraded fail-closed to deny. {degraded_note}"
            )
        elif action == "stop":
            degraded_note = _sanitize_text(
                f"Codex CLI does not support PreToolUse 'continue:false'; degraded fail-closed to deny. {degraded_note}"
            )
        return (
            2,
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": degraded_note,
                }
            },
        )

    # 4. Gemini CLI：BeforeTool / AfterTool / AfterAgent / SessionStart 頂層 decision 格式
    if canonical_event == "Stop":
        # Gemini AfterAgent：回傳 {"decision":"allow"} 允許結束；回傳 deny 會強制重試造成無窮迴圈
        return (0, {"decision": "allow"})
    if canonical_event == "SessionStart":
        # Gemini CLI SessionStart 無法阻斷啟動（會忽略 continue:false / decision）；一律明確降級為 (0, {}) noop，強制檢查應掛載於 BeforeTool
        return (0, {})
    if canonical_event == "PostToolUse":
        if action == "deny":
            return (0, {"decision": "deny", "reason": msg or "AfterTool flagged by policy."})
        if action == "stop":
            return (0, {"continue": False, "stopReason": msg or "Stopped after tool execution."})
        return (0, {})
    # BeforeTool (PreToolUse)：僅支援 allow / deny；ask 與 stop 均 fail-closed 降級為 exit 2 + deny
    if action == "noop":
        return (0, {})
    if action == "allow":
        payload: Dict[str, Any] = {"decision": "allow"}
        if msg:
            payload["reason"] = msg
        return (0, payload)
    if action == "ask":
        degraded_note = _sanitize_text(
            f"Gemini CLI BeforeTool 'ask' degraded fail-closed to deny. {msg or 'User confirmation required.'}"
        )
        return (2, {"decision": "deny", "reason": degraded_note})
    if action == "stop":
        degraded_note = _sanitize_text(
            f"Gemini CLI BeforeTool 'stop' degraded fail-closed to deny. {msg or 'Execution halted by policy.'}"
        )
        return (2, {"decision": "deny", "reason": degraded_note})
    return (
        2 if decision.fail_closed else 0,
        {"decision": "deny", "reason": msg or "Tool call denied by policy."},
    )


def resolve_fallback_event(host: str, event_arg: Optional[str]) -> str:
    """解析 CLI --event 備援事件（接受中立名稱或宿主原生名稱），未提供時預設最高風險 PreToolUse。"""
    validated_host = _validate_host(host)
    if event_arg is None:
        return "PreToolUse"
    clean = validate_identifier(event_arg, field_name="event", required=True)
    assert clean is not None
    if clean in CANONICAL_EVENTS:
        return clean
    host_map = HOST_EVENT_TO_CANONICAL[validated_host]
    if clean in host_map:
        return host_map[clean]
    raise UnknownEventError(f"Invalid fallback event {event_arg!r} for host {validated_host!r}")


_PEEK_EVENT_PAIR_RE = re.compile(
    r'"((?:\\u[0-9a-fA-F]{4}|[^"\r\n\\]){1,128})"\s*:\s*"((?:\\u[0-9a-fA-F]{4}|[^"\r\n\\]){1,128})"'
)


def _peek_is_pre_tool_use(
    validated_host: str,
    raw_data: Union[bytes, bytearray, str],
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> bool:
    """在解析或策略載入失敗時探測（支援 RFC 8259 \\uXXXX 跳脫與完整上限視窗）是否為 PreToolUse/BeforeTool，防止被 fallback_event 降級放行。"""
    if isinstance(raw_data, (bytes, bytearray)):
        scan_limit = max(max_bytes, MAX_PAYLOAD_BYTES)
        if len(raw_data) > scan_limit:
            sample = (
                bytes(raw_data[:scan_limit]).decode("utf-8", errors="ignore")
                + "\n"
                + bytes(raw_data[-65536:]).decode("utf-8", errors="ignore")
            )
        else:
            sample = bytes(raw_data).decode("utf-8", errors="ignore")
    elif isinstance(raw_data, str):
        scan_limit = max(max_bytes, MAX_PAYLOAD_BYTES)
        sample = (raw_data[:scan_limit] + "\n" + raw_data[-65536:]) if len(raw_data) > scan_limit else raw_data
    else:
        return False
    host_map = HOST_EVENT_TO_CANONICAL.get(validated_host, {})
    for m in _PEEK_EVENT_PAIR_RE.finditer(sample):
        raw_k, raw_v = m.group(1), m.group(2)
        try:
            key = json.loads(f'"{raw_k}"') if "\\u" in raw_k else raw_k
            if key not in ("hook_event_name", "hookEventName", "event"):
                continue
            ev_name = json.loads(f'"{raw_v}"') if "\\u" in raw_v else raw_v
        except ValueError:
            continue
        if ev_name == "PreToolUse" or host_map.get(ev_name) == "PreToolUse":
            return True
    return False


def _resolve_pinned_policy_error_event(
    validated_host: str,
    raw_bytes: bytes,
    safe_fallback: str,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> str:
    """策略載入失敗且 CLI 已釘選 --event 時，若 JSON 可嚴格解析則僅讀頂層事件欄，避免巢狀 tool_input.event 誤轉為 PreToolUse。"""
    try:
        parsed = parse_strict_json_object(raw_bytes, max_bytes=max_bytes)
    except HookAdapterError:
        return "PreToolUse" if _peek_is_pre_tool_use(validated_host, raw_bytes, max_bytes=max_bytes) else safe_fallback
    host_map = HOST_EVENT_TO_CANONICAL.get(validated_host, {})
    for ev_key in ("hook_event_name", "hookEventName", "event"):
        ev_val = parsed.get(ev_key)
        if isinstance(ev_val, str) and (ev_val == "PreToolUse" or host_map.get(ev_val) == "PreToolUse"):
            return "PreToolUse"
    return safe_fallback


def process_hook_bytes(
    host: str,
    raw_bytes: bytes,
    *,
    policy: Optional[Union[HookPolicy, Mapping[str, Any]]] = None,
    fallback_event: Optional[str] = None,
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> Tuple[int, Dict[str, Any], HookDecision]:
    """端到端純處理流程：嚴格解析 -> 正規化 -> 策略評估 -> 宿主回應序列化（零副作用）。"""
    validated_host = _validate_host(host)
    try:
        safe_fallback = resolve_fallback_event(validated_host, fallback_event)
    except HookAdapterError as exc:
        decision = _fail_closed_decision(
            "PreToolUse",
            f"Invalid fallback event: {exc}",
            rule_id="fail_closed_invalid_fallback_event",
        )
        code, payload = render_host_response(validated_host, "PreToolUse", decision)
        return (code, payload, decision)

    effective_policy: Union[HookPolicy, Mapping[str, Any]] = HookPolicy() if policy is None else policy

    parsed: Optional[Dict[str, Any]] = None
    try:
        parsed = parse_strict_json_object(raw_bytes, max_bytes=max_bytes)
        normalized = normalize_event(validated_host, parsed)
    except HookAdapterError as exc:
        # 解析已成功時優先直接讀解碼後的 event 欄位，避免 \uXXXX 或位移超過 64 KiB 遭 fallback_event 降級放行
        is_pre = False
        if isinstance(parsed, dict):
            host_map = HOST_EVENT_TO_CANONICAL[validated_host]
            for ev_key in ("hook_event_name", "hookEventName", "event"):
                ev_val = parsed.get(ev_key)
                if isinstance(ev_val, str) and (ev_val == "PreToolUse" or host_map.get(ev_val) == "PreToolUse"):
                    is_pre = True
                    break
        if not is_pre:
            is_pre = _peek_is_pre_tool_use(validated_host, raw_bytes, max_bytes=max_bytes)
        err_event = "PreToolUse" if is_pre else safe_fallback
        decision = _fail_closed_decision(
            err_event,
            f"Hook payload rejected fail-closed: {exc}",
            rule_id="fail_closed_payload_error",
        )
        code, payload = render_host_response(validated_host, err_event, decision)
        return (code, payload, decision)

    decision = evaluate_policy_decision(normalized, effective_policy)
    # PreToolUse 失敗絕不可因外部釘選 fallback_event="SessionStart" 而降級為 noop；
    # 僅在非 PreToolUse 且顯式釘選 fallback_event 時才鎖回 safe_fallback（保留既有 PreToolUse 釘選保護）。
    if decision.fail_closed and normalized.event == "PreToolUse":
        response_event: Union[NormalizedHookEvent, str] = normalized
    elif fallback_event is not None and decision.fail_closed:
        response_event = safe_fallback
    else:
        response_event = normalized
    code, payload = render_host_response(validated_host, response_event, decision)
    return (code, payload, decision)


_CACHED_VALUE_TAKING_CLI_FLAGS: Optional[frozenset[str]] = None


def _get_value_taking_cli_flags() -> frozenset[str]:
    """從 _build_arg_parser() 動態收集並快取所有會消耗下一個參數值的 CLI 旗標，避免與 parser 定義脫鉤。"""
    global _CACHED_VALUE_TAKING_CLI_FLAGS
    if _CACHED_VALUE_TAKING_CLI_FLAGS is None:
        parser = _build_arg_parser()
        parser_flags = {
            opt
            for action in parser._actions
            if action.nargs != 0
            for opt in action.option_strings
        }
        _CACHED_VALUE_TAKING_CLI_FLAGS = frozenset(parser_flags)
    return _CACHED_VALUE_TAKING_CLI_FLAGS


def _extract_raw_argv_option(argv: Sequence[str], flag: str) -> Optional[str]:
    """在 argparse 失敗時安全掃描原始參數：遇到 `--` 立即停止、跳過帶值旗標消耗的參數、遇前置未知旗標拒絕 --event。"""
    value_flags = _get_value_taking_cli_flags()
    seen_values: List[str] = []
    saw_unknown_option = False
    idx = 0
    n = len(argv)
    while idx < n:
        token = argv[idx]
        if not isinstance(token, str):
            idx += 1
            continue
        # `--` 之後皆為位置參數，防止 `--bad-flag -- --event Stop` 偽造事件降級放行
        if token == "--":
            break
        if token.startswith("--") and "=" in token:
            opt_name, opt_val = token.split("=", 1)
            if opt_name not in value_flags:
                saw_unknown_option = True
            elif opt_name == flag:
                if flag == "--event" and saw_unknown_option:
                    return None
                seen_values.append(opt_val)
            idx += 1
            continue
        if token in value_flags:
            if idx + 1 >= n or argv[idx + 1] == "--":
                # 帶值旗標在結尾或 `--` 前缺漏值時記錄空字串，使尾端殘缺的 `--host` / `--event` 觸發 fail-closed
                if token == flag:
                    seen_values.append("")
                break
            next_val = argv[idx + 1]
            if token == flag:
                # 未知旗標若出現在 --event 之前（可能為會吞參數的旗標），保守回傳 None 退回 PreToolUse
                if flag == "--event" and saw_unknown_option:
                    return None
                seen_values.append(next_val if isinstance(next_val, str) else "")
            idx += 2
            continue
        if token.startswith("-") and token != "-":
            saw_unknown_option = True
        idx += 1

    if not seen_values:
        return None
    if flag == "--event":
        # 多次傳入相異 --event 時拒絕採信並回傳 None，由呼叫端回退最高風險 PreToolUse；--host 維持既有 last-wins 契約
        if len(set(seen_values)) > 1:
            return None
        return seen_values[0]
    return seen_values[-1]


def _resolve_event_from_raw_bytes(
    host: str,
    raw_bytes: bytes,
    fallback_event: str,
    *,
    max_bytes: int,
) -> str:
    """在策略載入失敗時從有界且合法的 stdin payload 推導正規化事件，無法解析則回退 safe_fallback。"""
    try:
        parsed = parse_strict_json_object(raw_bytes, max_bytes=max_bytes)
        return normalize_event(host, parsed).event
    except HookAdapterError:
        return fallback_event


def _emit_wire_json(payload: Dict[str, Any]) -> None:
    """強制使用 ensure_ascii=True 輸出單行 JSON，防止非 UTF-8 管線拋出 UnicodeEncodeError 造成 fail-open。"""
    sys.stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n")
    sys.stdout.flush()


def _emit_cli_fallback_on_error(
    raw_argv: Sequence[str],
    reason: str,
    *,
    rule_id: str,
) -> int:
    """當 CLI 參數解析或未預期例外發生時，若能辨識合法宿主仍輸出 fail-closed wire JSON（確保 Antigravity Stop 不中斷）。"""
    raw_host = _extract_raw_argv_option(raw_argv, "--host")
    if not isinstance(raw_host, str) or raw_host not in SUPPORTED_HOSTS:
        sys.stderr.write(_sanitize_text(reason) + "\n")
        return 2

    raw_event = _extract_raw_argv_option(raw_argv, "--event")
    try:
        fallback_event = resolve_fallback_event(raw_host, raw_event)
    except HookAdapterError:
        fallback_event = "PreToolUse"

    decision = _fail_closed_decision(fallback_event, reason, rule_id=rule_id)
    code, payload = render_host_response(raw_host, fallback_event, decision)
    _emit_wire_json(payload)
    sys.stderr.write(_format_decision_message(decision) + "\n")
    return code


class _RejectConflictingOptionAction(argparse.Action):
    """拒絕同一純量 CLI 旗標重複傳入相異值，防止覆寫繞過（例如 --preset read-only-audit --preset observe-only）。"""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: Optional[str] = None,
    ) -> None:
        current = getattr(namespace, self.dest, None)
        if current is not None and current != values:
            parser.error(f"Conflicting values for {option_string or self.dest}: {current!r} vs {values!r}")
        setattr(namespace, self.dest, values)


def _build_arg_parser() -> argparse.ArgumentParser:
    # 停用前綴縮寫（如 --ev -> --event），確保正式解析與錯誤回退掃描器對未知縮寫一致 fail-closed
    parser = argparse.ArgumentParser(
        prog="hook_adapter.py",
        description="Portable, zero-dependency, fail-closed Lifecycle Hook adapter across Antigravity, Claude Code, Codex CLI, and Gemini CLI.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--host",
        required=True,
        action=_RejectConflictingOptionAction,
        help="Target host wire protocol (antigravity, claude, codex, gemini).",
    )
    parser.add_argument(
        "--event",
        default=None,
        action=_RejectConflictingOptionAction,
        help="Fallback canonical or host-native event used when stdin is malformed/oversized.",
    )
    parser.add_argument(
        "--preset",
        default=None,
        action=_RejectConflictingOptionAction,
        choices=tuple(sorted(BUILTIN_POLICY_PRESETS)),
        help="Built-in HookPolicy preset (observe-only, destructive-guard, read-only-audit).",
    )
    parser.add_argument(
        "--policy-file",
        default=None,
        action=_RejectConflictingOptionAction,
        help=f"Path to strict JSON HookPolicy file (<= {MAX_POLICY_FILE_BYTES} bytes; symlinks & world-writable files rejected).",
    )
    parser.add_argument(
        "--default-pre-tool",
        default=None,
        action=_RejectConflictingOptionAction,
        choices=("noop", "allow", "deny", "ask"),
        help="Override default PreToolUse decision when no explicit rule matches (default: preset/file value or noop).",
    )
    parser.add_argument(
        "--deny-tool",
        action="append",
        default=[],
        help="Tool name to deny on PreToolUse (repeatable).",
    )
    parser.add_argument(
        "--ask-tool",
        action="append",
        default=[],
        help="Tool name requiring confirmation on PreToolUse (repeatable; degrades to deny on non-Claude hosts).",
    )
    parser.add_argument(
        "--allow-tool",
        action="append",
        default=[],
        help="Tool name explicitly allowed on PreToolUse (repeatable).",
    )
    parser.add_argument(
        "--deny-pattern",
        action="append",
        default=[],
        help="Regex pattern denied when matched in PreToolUse tool_input (repeatable).",
    )
    parser.add_argument(
        "--ask-pattern",
        action="append",
        default=[],
        help="Regex pattern escalated to ask when matched in PreToolUse tool_input (repeatable).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        action=_RejectConflictingOptionAction,
        help=f"Maximum stdin payload bytes (1..{MAX_PAYLOAD_BYTES}, default: {MAX_PAYLOAD_BYTES}).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_arg_parser()
    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        return _emit_cli_fallback_on_error(
            raw_argv,
            "Invalid CLI arguments supplied to hook_adapter.py.",
            rule_id="fail_closed_cli_args",
        )

    try:
        if args.host not in SUPPORTED_HOSTS:
            sys.stderr.write(
                f"Unsupported host {args.host!r}; expected one of: {', '.join(sorted(SUPPORTED_HOSTS))}\n"
            )
            return 2

        try:
            safe_fallback = resolve_fallback_event(args.host, args.event)
        except HookAdapterError as exc:
            decision = _fail_closed_decision(
                "PreToolUse",
                f"Invalid --event argument: {exc}",
                rule_id="fail_closed_invalid_fallback_event",
            )
            code, payload = render_host_response(args.host, "PreToolUse", decision)
            _emit_wire_json(payload)
            sys.stderr.write(_format_decision_message(decision) + "\n")
            return code

        effective_max_bytes = MAX_PAYLOAD_BYTES if args.max_bytes is None else args.max_bytes
        if effective_max_bytes <= 0 or effective_max_bytes > MAX_PAYLOAD_BYTES:
            decision = _fail_closed_decision(
                safe_fallback,
                f"--max-bytes must be between 1 and {MAX_PAYLOAD_BYTES}.",
                rule_id="fail_closed_invalid_max_bytes",
            )
            code, payload = render_host_response(args.host, safe_fallback, decision)
            _emit_wire_json(payload)
            sys.stderr.write(_format_decision_message(decision) + "\n")
            return code

        try:
            raw_bytes = read_bounded_bytes(sys.stdin.buffer, max_bytes=effective_max_bytes)
        except HookAdapterError as exc:
            sample = exc.sample if isinstance(exc, PayloadTooLargeError) else b""
            err_event = (
                "PreToolUse"
                if _peek_is_pre_tool_use(args.host, sample, max_bytes=effective_max_bytes)
                else safe_fallback
            )
            decision = _fail_closed_decision(
                err_event,
                f"Hook stdin rejected fail-closed: {exc}",
                rule_id="fail_closed_bounded_read",
            )
            code, payload = render_host_response(args.host, err_event, decision)
            _emit_wire_json(payload)
            if code != 0 or decision.fail_closed:
                sys.stderr.write(_format_decision_message(decision) + "\n")
            return code

        try:
            policy = get_builtin_policy_preset(args.preset) if args.preset else HookPolicy()
            if args.policy_file is not None:
                # 傳入 base_policy 保留檔案省略欄位（例如 read-only-audit 的 default_pre_tool_action="deny"）
                policy = load_policy_file(args.policy_file, base_policy=policy)
            cli_overrides: Dict[str, Any] = {
                "denied_tools": tuple(args.deny_tool),
                "ask_tools": tuple(args.ask_tool),
                "allowed_tools": tuple(args.allow_tool),
                "denied_input_patterns": tuple(args.deny_pattern),
                "ask_input_patterns": tuple(args.ask_pattern),
            }
            if args.default_pre_tool is not None:
                cli_overrides["default_pre_tool_action"] = args.default_pre_tool
            policy = merge_hook_policies(policy, cli_overrides)
        except HookAdapterError as exc:
            # 僅當 CLI 未顯式指定 --event 時才從已驗證 stdin 推導實際事件（如 Stop）；
            # 若呼叫端已顯式釘選 --event PreToolUse，絕不允許 stdin 的 Stop 覆寫降級為放行
            error_event = (
                _resolve_event_from_raw_bytes(
                    args.host,
                    raw_bytes,
                    safe_fallback,
                    max_bytes=effective_max_bytes,
                )
                if args.event is None
                else _resolve_pinned_policy_error_event(
                    args.host,
                    raw_bytes,
                    safe_fallback,
                    max_bytes=effective_max_bytes,
                )
            )
            # 策略檔載入失敗屬於明確設定錯誤，Claude SessionStart 以 continue:false fail-closed（其他宿主仍安全降級）
            if error_event == "SessionStart":
                decision = HookDecision(
                    action="stop",
                    reason=_sanitize_text(f"Hook policy load failed closed: {exc}"),
                    remediation="Fix missing or invalid --policy-file before starting the session.",
                    rule_id="fail_closed_policy_load",
                    fail_closed=True,
                )
            else:
                decision = _fail_closed_decision(
                    error_event,
                    f"Hook policy load failed closed: {exc}",
                    rule_id="fail_closed_policy_load",
                )
            code, payload = render_host_response(args.host, error_event, decision)
            _emit_wire_json(payload)
            if code != 0 or decision.fail_closed:
                sys.stderr.write(_format_decision_message(decision) + "\n")
            return code

        code, payload, decision = process_hook_bytes(
            args.host,
            raw_bytes,
            policy=policy,
            fallback_event=safe_fallback,
            max_bytes=effective_max_bytes,
        )
        _emit_wire_json(payload)
        if code != 0 or decision.fail_closed:
            msg = _format_decision_message(decision)
            if msg:
                sys.stderr.write(msg + "\n")
        return code
    except Exception as exc:
        # 頂層兜底：即使遇到非預期系統錯誤也不外洩 traceback，且對 Antigravity Stop 維持安全輸出
        return _emit_cli_fallback_on_error(
            raw_argv,
            f"Unexpected adapter error: {exc}",
            rule_id="fail_closed_unexpected_error",
        )


if __name__ == "__main__":
    sys.exit(main())
