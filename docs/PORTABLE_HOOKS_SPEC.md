<!-- 檔案用途：定義跨宿主（Antigravity / Claude Code / Codex CLI / Gemini CLI）可攜式 Lifecycle Hook 封套規格、事件語意對照表、能力降級與 fail-closed 矩陣；所在層：docs/；主要關聯：scripts/hook_adapter.py、tests/test_hook_adapter.py、hooks.json、scripts/auto_archive_hook.py。 -->
# Portable Lifecycle Hooks Specification (`portable-hook-envelope/v1`)

## 1. Quick Start & Usage

`scripts/hook_adapter.py` is a zero-dependency (Python 3.9+ standard library only), read-only CLI and library adapter that normalizes host-specific Lifecycle Hook payloads into a vendor-neutral envelope, evaluates a pure deterministic policy, and renders each host's exact wire response.

```sh
# Antigravity Stop hook (always emits strict protojson {"decision":"stop"})
printf '{"hookEventName":"Stop","conversationId":"conv-demo-001"}' \
  | python3 scripts/hook_adapter.py --host antigravity --event Stop

# Claude Code PreToolUse hook denying a specific tool
printf '{"hook_event_name":"PreToolUse","session_id":"sess-demo-001","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}' \
  | python3 scripts/hook_adapter.py --host claude --event PreToolUse --deny-pattern 'rm\s+-rf'

# Codex CLI PreToolUse hook requiring confirmation
printf '{"hook_event_name":"PreToolUse","session_id":"sess-demo-001","tool_name":"shell","tool_input":{"cmd":"git push"}}' \
  | python3 scripts/hook_adapter.py --host codex --event PreToolUse --ask-tool shell

# Gemini CLI BeforeTool hook
printf '{"hook_event_name":"BeforeTool","session_id":"sess-demo-001","tool_name":"run_shell_command","tool_input":{"command":"ls"}}' \
  | python3 scripts/hook_adapter.py --host gemini --event BeforeTool
```

> **Phase 1 Scope & Honest Boundary**: Upstream hook schemas across Claude Code, Codex CLI, Gemini CLI, and Antigravity evolve independently. Phase 1 verifies the documented synthetic fixture schemas offline via `tests/test_hook_adapter.py` and does **not** perform live invocation inside Claude Code, Codex CLI, or Gemini CLI binaries, nor does it modify the installed `hooks.json` or `scripts/auto_archive_hook.py`.

---

## 2. Motivation

`antigravity-session-radar` and `Compaction Guard` originally coupled directly to Antigravity's local `ConversationService` RPC and protojson `Stop`/`SessionStart` hooks. Reusing safety-gated `PreToolUse`, `PostToolUse`, `Stop`, and `SessionStart` policies across Claude Code, Codex CLI, and Gemini CLI fails if a hook naively emits one host's JSON to another:

- **Stop-Decision Semantic Inversion**:
  - In **Antigravity**, `Stop` MUST emit `{"decision":"stop"}` (exit `0`); emitting `"continue"` causes infinite continuation loops, and emitting unknown keys causes protojson parse errors.
  - In **Claude Code** and **Codex CLI**, `Stop` MUST emit `{}` (exit `0`) to allow the turn to stop; emitting `{"decision":"block"}` prevents stopping and forces another turn.
  - In **Gemini CLI**, `AfterAgent` MUST emit `{"decision":"allow"}` (exit `0`) to allow finishing; emitting `{"decision":"deny"}` forces a retry turn.
- **Permission Decision Wire Format Differences**:
  - **Claude Code / Codex CLI** use `hookSpecificOutput.permissionDecision` (`allow` / `deny` / `ask`).
  - **Gemini CLI** uses top-level `decision` (`allow` / `deny` / `ask`) on `BeforeTool`.
  - **Antigravity** requires strict protojson with zero unknown keys (`{}` for allow/noop, exit `2` + `{"decision":"deny"}` for deny/stop/degraded ask).

Separating **wire parsing**, **pure policy evaluation**, and **wire rendering** keeps all safety decisions host-independent while strictly honoring every host's protocol invariants.

---

## 3. Vendor-Neutral Normalized Envelope (`NormalizedHookEvent`)

All 4 supported hosts (`antigravity`, `claude`, `codex`, `gemini` — explicit allowlist) normalize into `NormalizedHookEvent` (`schema_version = "portable-hook-envelope/v1"`):

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | `str` | Always | `"portable-hook-envelope/v1"` |
| `host` | `str` | Always | One of `antigravity`, `claude`, `codex`, `gemini` |
| `event` | `str` | Always | Canonical event: `PreToolUse`, `PostToolUse`, `Stop`, or `SessionStart` |
| `native_event` | `str` | Always | Exact wire event name received from the host (e.g., `BeforeTool`, `AfterAgent`) |
| `session_id` | `str` | Always | Validated session / conversation identifier (`conversationId` on Antigravity, `session_id` elsewhere) |
| `tool_name` | `str \| None` | `PreToolUse`, `PostToolUse` | Validated tool identifier |
| `tool_input` | `dict \| None` | Optional (`{}` default on tool events) | Shallow-copied tool arguments object (non-dict values fail closed) |
| `tool_output` | `Any` | Optional (`PostToolUse` only) | Observed tool response / output |
| `tool_use_id` | `str \| None` | Optional | Validated invocation correlation ID |
| `cwd` | `str \| None` | Optional | Workspace path (spaces allowed; control/bidi/invisible chars rejected) |
| `stop_hook_active` | `bool` | Optional (default `False`) | Strict boolean anti-loop guard (`"false"` strings rejected) |
| `reason` | `str \| None` | Optional | Sanitized trigger/source note |
| `raw_keys` | `tuple[str, ...]` | Always | Sorted top-level keys seen in raw input for auditability |

### Canonical Decisions (`HookDecision`)

| Action | Meaning |
| --- | --- |
| `allow` | Explicitly allow the tool call or lifecycle step |
| `deny` | Block the tool call (or flag `PostToolUse`) with remediation message |
| `ask` | Escalate to interactive user confirmation (degrades fail-closed to `deny` on hosts without `ask`) |
| `stop` | Halt execution / complete turn safely without looping |
| `noop` | Transparent pass-through; defer to host default behavior |

---

## 4. Exact Cross-Host Semantic Mapping

### 4.1 Event & Input Field Mapping

| Canonical Event | Antigravity (`antigravity`) | Claude Code (`claude`) | Codex CLI (`codex`) | Gemini CLI (`gemini`) |
| --- | --- | --- | --- | --- |
| `PreToolUse` | `hookEventName: "PreToolUse"` | `hook_event_name: "PreToolUse"` | `hook_event_name: "PreToolUse"` | `hook_event_name: "BeforeTool"` |
| `PostToolUse` | `hookEventName: "PostToolUse"` | `hook_event_name: "PostToolUse"` | `hook_event_name: "PostToolUse"` | `hook_event_name: "AfterTool"` |
| `Stop` | `hookEventName: "Stop"` | `hook_event_name: "Stop"` | `hook_event_name: "Stop"` | `hook_event_name: "AfterAgent"` |
| `SessionStart` | `hookEventName: "SessionStart"` | `hook_event_name: "SessionStart"` | `hook_event_name: "SessionStart"` | `hook_event_name: "SessionStart"` |
| Session ID | `conversationId` | `session_id` | `session_id` | `session_id` |
| Tool Name | `toolName` | `tool_name` | `tool_name` | `tool_name` |
| Tool Input | `toolInput` | `tool_input` | `tool_input` | `tool_input` |
| Tool Output | `toolOutput` / `toolResponse` | `tool_response` / `tool_output` | `tool_response` / `tool_output` | `tool_response` / `tool_output` |
| Loop Guard | `stopHookActive` | `stop_hook_active` | `stop_hook_active` | `stop_hook_active` |

*Note on Antigravity alias safety*: Although proto3 JSON mappings exist in both camelCase and snake_case, simultaneously supplying both aliases for the same logical field (e.g., both `conversationId` and `conversation_id`) is rejected as `MalformedPayloadError` to prevent key-smuggling.

### 4.2 Output Wire Contract (`render_host_response`)

#### Antigravity (`antigravity`) — Protojson Contract
- **Timeout budget**: `<= 5s` (existing `hooks.json` sets `"timeout": 5`; fast path `< 5ms`).
- **Strict key discipline**: Never emit non-protojson keys on stdout. Diagnostics are written only to `stderr`.
- **`Stop`**: **Always** returns `(0, {"decision": "stop"})` regardless of decision action (`allow`, `deny`, `ask`, `stop`, `noop`, or fail-closed).
- **`SessionStart`**: **Always** returns `(0, {})`.
- **`PostToolUse`**: **Always** returns `(0, {})` (advisory post-tool feedback degrades to no-op rather than risking protojson parse errors).
- **`PreToolUse`**:
  - `allow` / `noop` -> `(0, {})`
  - `deny` / `stop` -> `(2, {"decision": "deny"})`
  - `ask` -> degrades fail-closed to `(2, {"decision": "deny"})`

#### Claude Code (`claude`) — Hook JSON stdin/stdout
- **`PreToolUse`**:
  - `allow` -> `(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", ...}})`
  - `ask` -> `(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": ...}})`
  - `deny` -> `(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": ...}})` (exit `2` + stderr remediation when `fail_closed=True`)
  - `stop` -> `(0, {"continue": false, "stopReason": ..., "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", ...}})` (exit `2` when `fail_closed=True`)
  - `noop` -> `(0, {})`
- **`PostToolUse`**:
  - `allow` / `noop` / `ask` -> `(0, {})`
  - `deny` -> `(0, {"decision": "block", "reason": ...})`
  - `stop` -> `(0, {"continue": false, "stopReason": ...})`
- **`Stop`**:
  - All decisions (including fail-closed) -> `(0, {})` (permits clean stop; never emits `decision: "block"` so stop hooks cannot loop).
- **`SessionStart`**:
  - `allow` / `noop` -> `(0, {})`
  - `deny` / `stop` -> `(0, {"continue": false, "stopReason": ...})`

#### Codex CLI (`codex`) — `hooks.json` Lifecycle Events
- Shares the `hooks.json` JSON stdin/stdout decision structure (`PreToolUse`, `PostToolUse`, `Stop`, `SessionStart`) and exit code `0`/`2` semantics with Claude Code above.
- **Strict Workspace Boundary Notes**:
  - Codex CLI enforces its own OS sandbox and approval policy independently of hooks; a hook returning `allow` can **never** weaken Codex's sandbox or expand write boundaries outside the configured workspace.
  - Because `SessionStart` hook availability varies across Codex CLI versions, policies requiring session initialization checks should be enforced idempotently on `PreToolUse` as well.

#### Gemini CLI (`gemini`) — Hook JSON Events
- **`BeforeTool`** (`PreToolUse`):
  - `allow` -> `(0, {"decision": "allow", ...})`
  - `ask` -> `(0, {"decision": "ask", "reason": ...})`
  - `deny` -> `(0, {"decision": "deny", "reason": ...})` (exit `2` + stderr remediation when `fail_closed=True`)
  - `stop` -> `(0, {"continue": false, "stopReason": ..., "decision": "deny", "reason": ...})` (exit `2` when `fail_closed=True`)
  - `noop` -> `(0, {})` (transparent fallback to Gemini CLI's native policy)
- **`AfterTool`** (`PostToolUse`):
  - `allow` / `noop` / `ask` -> `(0, {})`
  - `deny` -> `(0, {"decision": "deny", "reason": ...})`
  - `stop` -> `(0, {"continue": false, "stopReason": ...})`
- **`AfterAgent`** (`Stop`):
  - All decisions (including fail-closed) -> `(0, {"decision": "allow"})` (explicitly permits turn completion; never emits `"deny"`, which would trigger a retry loop).
- **`SessionStart`**:
  - `allow` / `noop` -> `(0, {})`
  - `deny` / `stop` -> `(0, {"continue": false, "stopReason": ...})`

---

## 5. Capability-Degradation & Fail-Closed Matrix

### 5.1 Failure Mode Matrix

| Failure / Edge Condition | Canonical `PreToolUse` | Canonical `Stop` | Canonical `PostToolUse` / `SessionStart` |
| --- | --- | --- | --- |
| Oversized payload (`> 256 KiB`) | `deny` (`fail_closed=True`, exit `2`) | `stop` (Antigravity: `{"decision":"stop"}`, Claude/Codex: `{}`, Gemini: `{"decision":"allow"}`, exit `0`) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Malformed / truncated / empty / non-UTF-8 JSON | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Non-object top-level JSON (`[]`, `null`, `"x"`, `1`) | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Duplicate JSON keys (top-level or nested) | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Non-standard JSON constants (`NaN`, `Infinity`) | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Unknown event name for host | `deny` (`fail_closed=True`, exit `2`) | Safe halt if `--event Stop` fallback set; else `deny` | Safe `noop` if fallback is `PostToolUse`/`SessionStart`; else `deny` |
| Missing `conversationId` / `session_id` or `tool_name` | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Invisible / bidi / control chars in identifiers or `cwd` | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Invalid `HookPolicy` or invalid regex or overly deep `tool_input` (`> 16` levels / `> 1024` nodes) | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| `stop_hook_active: true` | N/A | Forced `stop` (`rule_id="stop_anti_loop"`) | N/A |
| Unknown `--host` | CLI rejects immediately with exit `2` (no fabricated stdout JSON) | CLI rejects immediately with exit `2` | CLI rejects immediately with exit `2` |
| Host hook timeout (`> 5s` on Antigravity) | Host enforces timeout; adapter performs zero I/O/network/subprocesses so runtime stays `< 10ms` | Same (`< 10ms`) | Same (`< 10ms`) |

### 5.2 Capability Degradation Matrix

| Capability | Antigravity | Claude Code | Codex CLI | Gemini CLI |
| --- | --- | --- | --- | --- |
| `PreToolUse` `ask` interactive confirmation | Degrades fail-closed to `deny` (`exit 2`, `{"decision":"deny"}`) | Native `permissionDecision: "ask"` | Native `permissionDecision: "ask"` | Native `decision: "ask"` |
| `PostToolUse` advisory feedback (`deny`/`block`) | Degrades to `{}` (strict protojson) | Native `decision: "block"` | Native `decision: "block"` | Native `decision: "deny"` |
| `SessionStart` hook availability | Native (`{}`) | Native (`{}`) | Version-dependent; enforce policies on `PreToolUse` too | Native (`{}`) |
| Remediation text on `PreToolUse` `deny` | Written to `stderr` only (never adds non-protojson stdout keys) | `hookSpecificOutput.permissionDecisionReason` (+ `stderr` on exit `2`) | `hookSpecificOutput.permissionDecisionReason` (+ `stderr` on exit `2`) | Top-level `reason` (+ `stderr` on exit `2`) |

---

## 6. Security Invariants & Honest Limitations

### Security Invariants
1. **Bounded Memory & Depth**: Stdin reading stops immediately at `MAX_PAYLOAD_BYTES + 1` (`256 KiB + 1`), and parsed JSON nesting depth is capped at `MAX_JSON_DEPTH = 32` deterministically across Python versions.
2. **Duplicate-Key Immunity**: `json.loads(..., object_pairs_hook=_reject_duplicate_keys)` rejects duplicate keys at every nesting depth, eliminating parser-differential smuggling.
3. **Identifier & Bidi Hygiene**: Rejects Unicode `Cc`, `Cf`, `Cs`, `Co`, `Cn`, `Zl`, `Zp`, variation selectors, and invisible Hangul/Braille fillers before any string normalization.
4. **Zero Side Effects**: `scripts/hook_adapter.py` performs zero RPC calls, zero filesystem writes, and zero subprocess invocations.

### Honest Limitations (Phase 1)
- **Offline Synthetic Verification Only**: All tests in `tests/test_hook_adapter.py` exercise synthetic JSON fixtures matching the documented host contracts above. Live execution inside real Claude Code, Codex CLI, Gemini CLI, or Antigravity runtimes is out of scope for Phase 1.
- **Upstream Schema Evolution**: Host CLIs may introduce new event names, rename fields, or alter exit-code precedence in future versions. Any unrecognized field or event fails closed by design until explicitly added to `HOST_EVENT_TO_CANONICAL`.
- **No Existing Hook Migration Yet**: `hooks.json`, `scripts/auto_archive_hook.py`, and `scripts/resume_paused.py` remain untouched in Phase 1 to preserve 100% compatibility with installed plugins.
