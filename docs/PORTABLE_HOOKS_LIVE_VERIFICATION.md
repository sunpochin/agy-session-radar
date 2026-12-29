<!-- 檔案用途：記錄跨宿主可攜式 Hook 轉接層於真實 Claude Code、Codex CLI、Gemini CLI 與 Antigravity 整合介面之實測證據與邊界；所在層：docs/；主要關聯：scripts/verify_live_hooks.py、scripts/hook_adapter.py、scripts/auto_archive_hook.py、docs/PORTABLE_HOOKS_SPEC.md。 -->
# Portable Lifecycle Hooks — Live Host Verification Report

> **Verification Mode**: Real host CLI binaries (`claude`, `codex`, `gemini`) invoked end-to-end inside isolated temporary `HOME` / `CODEX_HOME` directories against isolated localhost mock LLM SSE endpoints (Anthropic Messages SSE, OpenAI Responses SSE, Gemini `streamGenerateContent?alt=sse`), leaving user global configs (`~/.claude/`, `~/.codex/`, `~/.gemini/`) untouched.

## 1. Environment & Observed Results

Command executed: `python3 scripts/verify_live_hooks.py --json`

| Host | Binary Version | Triggered Events (Allow Path) | Safe Tool Executed (`allow_executed`) | Dangerous Tool Blocked (`--deny-pattern 'rm\s+-rf'`) | Antigravity Stop / In-Process Latency |
| --- | --- | --- | --- | --- | --- |
| Claude Code | `2.1.336 (Claude Code)` | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop` | `true` (`rc=0`) | `deny_executed=false` (`rc=0`, hook exit `0`, `permissionDecision: "deny"`) | N/A |
| Gemini CLI | `0.22.5` | `SessionStart`, `AfterAgent`, `BeforeTool`, `AfterTool` | `true` (`rc=0`) | `deny_executed=false` (`rc=0`, hook exit `0`, `decision: "deny"`) | N/A |
| Codex CLI | `codex-cli 0.166.0` | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop` | `true` (`rc=0`) | `deny_executed=false` (`rc=0`, hook exit `2`, `permissionDecision: "deny"`) | N/A |
| Antigravity (`auto_archive_hook.py`) | Local adapter integration | `Stop`, `SessionStart` | N/A | N/A | `{"decision":"stop"}`, `0.0671 ms` avg (`< 5ms`) |

## 2. Captured Real Wire-Schema Findings

1. **Claude Code (`2.1.336`)**:
   - `PreToolUse` sends `cwd`, `effort`, `hook_event_name`, `permission_mode`, `prompt_id`, `session_id`, `tool_input`, `tool_name`, `tool_use_id`, `transcript_path`.
   - `PostToolUse` adds `duration_ms` and `tool_response` (object); `Stop` adds `background_tasks`, `last_assistant_message`, `session_crons`, `stop_hook_active`.
   - Returning `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",...}}` stops tool execution and feeds the denial back to the turn cleanly.
2. **Gemini CLI (`0.22.5`)**:
   - Requires `"tools": {"enableHooks": true}` in `settings.json` (see `examples/hooks/gemini.settings.json`).
   - Uses `BeforeTool`, `AfterTool`, `AfterAgent`, `SessionStart`, with `timestamp`, `transcript_path`, and `AfterAgent` fields `prompt`, `prompt_response`, `stop_hook_active`.
   - `BeforeTool` returning `{"decision":"deny","reason":...}` blocks tool execution before shell execution.
3. **Codex CLI (`0.166.0`)**:
   - `features.hooks` is `stable = true`; reading `hooks.json` in `CODEX_HOME` during non-interactive `codex exec` requires `--dangerously-bypass-hook-trust` (or persisted hook trust).
   - Normalizes tool invocation (`exec_command`) on the wire to `tool_name: "Bash"` with `tool_input: {"command": ...}` and emits `turn_id`, `model`, `permission_mode`, `tool_use_id`, plus string `tool_response` on `PostToolUse`.
   - Returning exit `2` with `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",...}}` blocks tool execution cleanly.
4. **Antigravity (`scripts/auto_archive_hook.py`)**:
   - Wired through `scripts/hook_adapter.py` (`parse_strict_json_object` + `render_host_response("antigravity", ...)`), preserving O(1) single-stat checking, strict `{"decision":"stop"}` output on `Stop`, and `0.0671 ms` average in-process execution.

## 3. Example Configurations

Ready-to-adapt configurations live under `examples/hooks/` (replace the quoted `"/ABS/PATH/TO/antigravity-session-radar/scripts/hook_adapter.py"` placeholder in every hook command with your actual checkout path before copying into global settings such as `~/.claude/settings.json`, `~/.codex/hooks.json`, or `~/.gemini/settings.json`):
- [claude.settings.json](../examples/hooks/claude.settings.json)
- [codex.hooks.json](../examples/hooks/codex.hooks.json)
- [gemini.settings.json](../examples/hooks/gemini.settings.json)

## 4. Honest Limitations

- Live hook firing used isolated localhost mock LLM SSE servers rather than upstream vendor cloud endpoints, so host CLI response rendering, wire JSON schemas, and local hook blocking were exercised on real binaries without relying on external network state or live OAuth tokens.
- Antigravity `auto_archive_hook.py` was verified via unit tests and direct Python contract checks (`handle_raw_payload`) rather than spawning the Antigravity desktop runtime.
