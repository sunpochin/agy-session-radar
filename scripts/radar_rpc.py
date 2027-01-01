#!/usr/bin/env python3
"""
檔案用途：提供抗 SSRF 的本機 Loopback ConversationService RPC 呼叫器，以及防禦型 JSON／時間戳欄位驗證輔助函式。
設計邊界：僅依賴 Python 3.9+ 標準函式庫、嚴格限制 127.0.0.1 / ::1 loopback 且禁止 HTTP 3xx 重導向，絕不外洩 ANTIGRAVITY_CSRF_TOKEN。
"""

from __future__ import annotations

from datetime import datetime
import ipaddress
import json
import math
import os
import re
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.parse
import urllib.request

__all__ = [
    "MAX_RPC_BYTES",
    "LoopbackRpcError",
    "_NoRedirectHandler",
    "validate_loopback_url",
    "call_conversation_rpc",
    "_as_dict",
    "_optional_dict",
    "_validated_run_state",
    "_as_str_list",
    "_parse_nonneg_int",
    "parse_iso_epoch",
    "_finite_epoch",
]

MAX_RPC_BYTES = 256 * 1024


class LoopbackRpcError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    # 禁止重導向，防止本機 CSRF token 被惡意重導向洩漏至外部位址
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        fp.close()
        raise LoopbackRpcError("REDIRECT_REFUSED", f"HTTP {code}")


def validate_loopback_url(raw_address: str) -> str:
    """驗證位址必須為本機 loopback，杜絕 SSRF 或憑證外洩至非本機端點。"""
    addr = (raw_address or "").strip()
    if not addr:
        raise LoopbackRpcError("NOT_CONFIGURED", "ANTIGRAVITY_LS_ADDRESS is unset")
    parsed = urllib.parse.urlsplit(addr if "://" in addr else f"http://{addr}")
    if (
        not parsed.hostname
        or parsed.scheme not in ("http", "https")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
    ):
        raise LoopbackRpcError("INVALID_ADDRESS", addr)
    host = "127.0.0.1" if parsed.hostname.lower() == "localhost" else parsed.hostname
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise LoopbackRpcError("NON_LOOPBACK_REFUSED", host) from exc
    if not ip.is_loopback:
        raise LoopbackRpcError("NON_LOOPBACK_REFUSED", host)
    netloc = f"[{ip}]" if ip.version == 6 else str(ip)
    port_suffix = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme}://{netloc}{port_suffix}"


def call_conversation_rpc(
    method: str,
    payload: Dict[str, Any],
    *,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
    timeout_sec: float = 5.0,
) -> Dict[str, Any]:
    base_url = validate_loopback_url(
        ls_address if ls_address is not None else os.getenv("ANTIGRAVITY_LS_ADDRESS", "")
    )
    token = csrf_token if csrf_token is not None else os.getenv("ANTIGRAVITY_CSRF_TOKEN", "")
    if not token:
        raise LoopbackRpcError("AUTH_REQUIRED", "ANTIGRAVITY_CSRF_TOKEN is unset")

    req = urllib.request.Request(
        f"{base_url}/product.v1.ConversationService/{method}",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
        },
        method="POST",
    )
    req.add_unredirected_header("x-antigravity-csrf-token", token)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(MAX_RPC_BYTES + 1)
            if len(raw) > MAX_RPC_BYTES:
                raise LoopbackRpcError("RESPONSE_TOO_LARGE", method)
            return json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raise LoopbackRpcError(f"HTTP_{exc.code}", method) from exc
    except urllib.error.URLError as exc:
        raise LoopbackRpcError("SERVICE_OFFLINE_OR_SANDBOX_BLOCKED", str(exc.reason)) from exc


def _as_dict(value: Any) -> Dict[str, Any]:
    """確保解析後的 JSON 欄位為 dict，防止異常型別引發 AttributeError。"""
    return value if isinstance(value, dict) else {}


def _optional_dict(value: Any) -> Optional[Dict[str, Any]]:
    """將省略欄位（None）視為空 dict；若欄位存在卻非 dict，回傳 None 以利封存路徑 fail-closed。"""
    if value is None:
        return {}
    return value if isinstance(value, dict) else None


def _validated_run_state(state: Dict[str, Any]) -> Optional[str]:
    """讀取並驗證 runState；省略或空值時沿用預設 IDLE，非字串異常型別回傳 None 避免誤封存。"""
    raw_run_state = state.get("runState")
    if raw_run_state is None:
        return "RUN_STATE_IDLE"
    if not isinstance(raw_run_state, str):
        return None
    return raw_run_state or "RUN_STATE_IDLE"


def _as_str_list(value: Any) -> List[str]:
    """只接受真正的 list 並抽出字串元素，避免將字串拆成字元或對 int 迭代而崩潰。"""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _parse_nonneg_int(value: Any) -> int:
    """安全轉型非負整數序號，拒絕 bool、負數、浮點字串與超長數字字串。"""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if value >= 0 else 0
    if isinstance(value, str):
        s = value.strip()
        if not s or not s.isascii() or not s.isdigit() or len(s) > 12:
            return 0
        try:
            return int(s)
        except ValueError:
            return 0
    return 0


def parse_iso_epoch(ts: Any) -> float:
    if not isinstance(ts, str) or not ts:
        return 0.0
    clean = ts.strip()
    if not clean:
        return 0.0
    if clean.endswith(("Z", "z")):
        clean = clean[:-1] + "+00:00"
    # Python 3.9/3.10 的 fromisoformat 僅支援 3 或 6 位小數秒，先正規化至 6 位相容 RFC3339 奈秒時間戳
    clean = re.sub(r"\.(\d+)(?=[+-])", lambda m: "." + (m.group(1) + "000000")[:6], clean, count=1)
    try:
        dt = datetime.fromisoformat(clean)
        # 拒絕無時區資訊之 naive ISO 時間戳，與 radar_circuit_breaker 維持 fail-closed 一致性
        if dt.tzinfo is None:
            return 0.0
        epoch = dt.timestamp()
    except (ValueError, OverflowError, OSError):
        return 0.0
    return epoch if math.isfinite(epoch) else 0.0


def _finite_epoch(value: Any) -> float:
    """將時間戳正規化為有限且大於 0 的 epoch 秒數，拒絕 bool/NaN/Inf/負數/超大整數溢位以維持 fail-closed。"""
    if isinstance(value, bool):
        return 0.0
    try:
        num = float(value or 0.0)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return num if math.isfinite(num) and num > 0 else 0.0
