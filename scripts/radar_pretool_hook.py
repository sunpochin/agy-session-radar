#!/usr/bin/env python3
"""
檔案用途：極窄版 PreToolUse Hook，僅攔截跨對話暴力批量掃描 transcript.jsonl 或原始 relay 目錄的 run_command，
引導 Agent 改用 resume_paused.py --scan（< 0.3 s、0 LLM discovery tokens）；平時零 I/O、零子行程、fail-open。
所在層：scripts/；主要關聯：hooks.json、scripts/resume_paused.py、tests/test_pretool_hook.py。
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Dict, Mapping, Optional, Tuple

MAX_STDIN_BYTES = 65536
ESCAPE_ENV = "AGY_ALLOW_RAW_TRANSCRIPT_SCAN"

# 提供明確逃生門，避免鑑識分析或例外除錯時被 Hook 卡死而無法繼續。
RE_ESCAPE = re.compile(r"\bAGY_ALLOW_RAW_TRANSCRIPT_SCAN=1\b")

# 放行 radar / compaction-guard 開發、測試與 /scratch/ 一次性分析，降低誤傷率。
RE_ALLOW_CONTEXT = re.compile(
    r"resume_paused\.py|auto_archive_hook\.py|hook_adapter\.py|radar_pretool_hook\.py|"
    r"agy-session-radar|antigravity-session-radar|radar-worktrees|compaction-guard|"
    r"antigravity-compaction-guard|/scratch/"
)

RE_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
RE_TRANSCRIPT = re.compile(r"transcript(?:_full)?\.jsonl")
RE_WILDCARD_OR_ITER = re.compile(
    r"(?:antigravity[/\\]brain[/\\]\*.*transcript|"
    r"brain[/\\]\*.*transcript|"
    r"(?:glob|rglob|iterdir)\b[^\n]*transcript)"
)
RE_SEARCH_BRAIN_TRANSCRIPT = re.compile(
    r"(?:find|ls|rg|grep|ag|fd)\b[^\n|]*antigravity[/\\]brain[^\n|]*transcript"
)
# 單一 UUID 路徑（如 grep ... antigravity/brain/<cid>/.../transcript.jsonl）屬合法定點查詢，不可誤擋。
RE_BRAIN_UUID_PATH = re.compile(
    r"antigravity[/\\]brain[/\\][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[/\\]",
    re.IGNORECASE,
)
RE_BULK_RELAYS = re.compile(
    r"antigravity-anchors[/\\]\.(?:relays|bindings|operations|ops)"
)


def evaluate_pretool_command(
    command: str,
    cwd: str = "",
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[str, str]:
    """純函式判定 run_command 是否屬於跨對話暴力掃描（回傳 allow/deny 與短原因碼）。"""
    effective_env = os.environ if env is None else env
    if effective_env.get(ESCAPE_ENV) == "1":
        return "allow", "escape_or_empty"
    if not command or RE_ESCAPE.search(command):
        return "allow", "escape_or_empty"
    # 同步檢查 cwd（正規化斜線），確保在 radar / compaction-guard repo 內跑指令不會被誤擋。
    normalized_cwd = cwd.replace("\\", "/") if cwd else ""
    if RE_ALLOW_CONTEXT.search(command) or (
        normalized_cwd and RE_ALLOW_CONTEXT.search(normalized_cwd)
    ):
        return "allow", "allowed_radar_or_scratch"
    if RE_WILDCARD_OR_ITER.search(command):
        return "deny", "bulk_transcript_scan"
    if RE_TRANSCRIPT.search(command):
        unique_cids = {u.lower() for u in RE_UUID.findall(command)}
        # 單一 UUID（例如查詢當前對話或指定 subagent）屬合法用途，僅攔截同時掃 >= 2 個對話。
        if len(unique_cids) >= 2:
            return "deny", "multi_cid_transcript_scan"
        if RE_SEARCH_BRAIN_TRANSCRIPT.search(command):
            if len(unique_cids) == 1 and RE_BRAIN_UUID_PATH.search(command):
                return "allow", "single_cid_or_contextual_transcript"
            return "deny", "bulk_transcript_scan"
        return "allow", "single_cid_or_contextual_transcript"
    if RE_BULK_RELAYS.search(command):
        return "deny", "raw_anchor_relay_scan"
    return "allow", "unrelated"


def _extract_run_command(payload: Mapping[str, object]) -> Tuple[str, str, str]:
    """兼容 toolCall/args 與 tool_name/tool_input 兩種 Hook payload 欄位格式。"""
    tool_name = ""
    args: object = None
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        raw_name = tool_call.get("name")
        if isinstance(raw_name, str):
            tool_name = raw_name
        args = tool_call.get("args")
    if not tool_name:
        raw_name = payload.get("tool_name")
        if isinstance(raw_name, str):
            tool_name = raw_name
        args = payload.get("tool_input")

    if tool_name != "run_command" or not isinstance(args, dict):
        return tool_name, "", ""

    command = ""
    for key in ("CommandLine", "commandLine", "command"):
        value = args.get(key)
        if isinstance(value, str):
            command = value
            break

    raw_cwd = payload.get("cwd")
    cwd = raw_cwd if isinstance(raw_cwd, str) else ""
    return tool_name, command, cwd


def handle_payload(
    raw_bytes: bytes,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """解析 stdin JSON 並回傳 Antigravity PreToolUse protojson；任何解析異常皆 fail-open。"""
    if not raw_bytes or len(raw_bytes) > MAX_STDIN_BYTES:
        return {"decision": "allow"}
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {"decision": "allow"}
    if not isinstance(payload, dict):
        return {"decision": "allow"}

    tool_name, command, cwd = _extract_run_command(payload)
    if tool_name != "run_command":
        return {"decision": "allow"}

    decision, reason = evaluate_pretool_command(command, cwd=cwd, env=env)
    if decision != "deny":
        return {"decision": "allow"}

    return {
        "decision": "deny",
        "reason": (
            f"[agy-session-radar] Blocked raw cross-session transcript/relay scan ({reason}). "
            "Run `python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --scan` "
            "(add `--mobile` for compact output) for sub-second 0-token discovery instead. "
            "Prefix with `AGY_ALLOW_RAW_TRANSCRIPT_SCAN=1` only for intentional raw forensics."
        ),
    }


def main() -> int:
    try:
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        result = handle_payload(raw_bytes)
    except Exception:
        # 輔助性省 Token 護欄不可因非預期例外導致宿主所有工具癱瘓，故一律 fail-open。
        result = {"decision": "allow"}
    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
