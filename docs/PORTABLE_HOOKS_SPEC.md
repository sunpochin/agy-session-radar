<!-- 檔案用途：定義跨宿主（Antigravity / Claude Code / Codex CLI / Gemini CLI）可攜式 Lifecycle Hook 封套規格、事件語意對照表、能力降級與 fail-closed 矩陣；所在層：docs/；主要關聯：scripts/hook_adapter.py、tests/test_hook_adapter.py、hooks.json、scripts/auto_archive_hook.py。 -->
# Portable Lifecycle Hooks Specification (`portable-hook-envelope/v1`)

## 1. Quick Start & Usage

`scripts/hook_adapter.py` is a zero-dependency (Python 3.9+ standard library only), read-only CLI and library adapter that normalizes host-specific Lifecycle Hook payloads into a vendor-neutral envelope, evaluates a pure deterministic policy, and renders each host's exact wire response.

By default, `PreToolUse` defaults to **`noop`** (emitting `{}` with exit `0`), transparently deferring unmatched tool calls to each host's native interactive approval prompts so the adapter never silently auto-approves arbitrary commands. Explicit `allow` is emitted **only** when a tool matches `allowed_tools` or the caller explicitly sets `--default-pre-tool allow`.

```sh
# Antigravity Stop hook (always emits strict protojson {"decision":"stop"})
printf '{"hookEventName":"Stop","conversationId":"conv-demo-001"}' \
  | python3 scripts/hook_adapter.py --host antigravity --event Stop

# Claude Code PreToolUse hook denying a dangerous pattern (unmatched commands defer with {})
printf '{"hook_event_name":"PreToolUse","session_id":"sess-demo-001","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}' \
  | python3 scripts/hook_adapter.py --host claude --event PreToolUse --deny-pattern 'rm\s+-rf'

# Codex CLI PreToolUse hook (ask degrades fail-closed to deny with exit 2 because Codex lacks ask)
printf '{"hook_event_name":"PreToolUse","session_id":"sess-demo-001","tool_name":"shell","tool_input":{"cmd":"git","args":["push"]}}' \
  | python3 scripts/hook_adapter.py --host codex --event PreToolUse --ask-tool shell

# Gemini CLI BeforeTool hook with explicit allowlist
printf '{"hook_event_name":"BeforeTool","session_id":"sess-demo-001","tool_name":"read_file","tool_input":{"path":"README.md"}}' \
  | python3 scripts/hook_adapter.py --host gemini --event BeforeTool --allow-tool read_file

# Built-in preset (`destructive-guard`, `read-only-audit`, or `observe-only`) or strict JSON `--policy-file`
printf '{"hook_event_name":"PreToolUse","session_id":"sess-demo-001","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~1"}}' \
  | python3 scripts/hook_adapter.py --host claude --event PreToolUse --preset destructive-guard

printf '{"hook_event_name":"PreToolUse","session_id":"sess-demo-001","tool_name":"Bash","tool_input":{"command":"ls"}}' \
  | python3 scripts/hook_adapter.py --host codex --event PreToolUse --policy-file ./hook-policy.json
```

JSON policy files (`--policy-file <path>`, `<= 64 KiB`, regular non-symlink, non-FIFO, non-world-writable file opened with `O_NOFOLLOW | O_NONBLOCK`, strict duplicate-key & finite-number JSON validation) accept any `HookPolicy` field plus an optional `"preset"` base (`"observe-only"`, `"destructive-guard"`, or `"read-only-audit"`). Rule lists (`denied_tools`, `ask_tools`, `allowed_tools`, `denied_input_patterns`, `ask_input_patterns`) compose additively across `--preset` -> `--policy-file` -> CLI flags so base `deny` rules cannot be silently erased; missing, symlinked, FIFO, world-writable, or invalid policy files fail closed (`fail_closed_policy_load`) according to the pinned `--event` (or inferring the event from valid stdin only when `--event` was omitted, preserving Antigravity `Stop` `{"decision":"stop"}`).

> **Verification Scope & Honest Boundary**: `tests/test_hook_adapter.py` verifies all policy invariants, fail-closed parsing, and capability degradation offline, while `scripts/verify_live_hooks.py` invokes real `claude`, `codex`, and `gemini` CLI binaries against isolated localhost mock LLM SSE servers (never mutating `~/.claude/`, `~/.codex/`, or `~/.gemini/`). Live verification results are recorded in [PORTABLE_HOOKS_LIVE_VERIFICATION.md](./PORTABLE_HOOKS_LIVE_VERIFICATION.md).

---

## 2. Motivation

`antigravity-session-radar` and `Compaction Guard` originally coupled directly to Antigravity's local `ConversationService` RPC and protojson `Stop`/`SessionStart` hooks. Reusing safety-gated `PreToolUse`, `PostToolUse`, `Stop`, and `SessionStart` policies across Claude Code, Codex CLI, and Gemini CLI fails if a hook naively emits one host's JSON to another:

- **Stop-Decision Semantic Inversion**:
  - In **Antigravity**, `Stop` MUST emit `{"decision":"stop"}` (exit `0`); emitting `"continue"` causes infinite continuation loops, and emitting unknown keys causes protojson parse errors.
  - In **Claude Code** and **Codex CLI**, `Stop` MUST emit `{}` (exit `0`) to allow the turn to stop; emitting `{"decision":"block"}` prevents stopping and forces another turn.
  - In **Gemini CLI**, `AfterAgent` MUST emit `{"decision":"allow"}` (exit `0`) to allow finishing; emitting `{"decision":"deny"}` forces a retry turn.
- **Permission Decision & Capability Differences**:
  - **Claude Code** is the only host supporting native `hookSpecificOutput.permissionDecision: "ask"` and `continue: false` on `PreToolUse`.
  - **Codex CLI** does **not** support `permissionDecision: "ask"` or `continue: false` on `PreToolUse`; emitting unsupported `"ask"` risks failing open, so `ask` and `stop` degrade fail-closed to `deny` (exit `2`).
  - **Gemini CLI** `BeforeTool` uses top-level `decision` (`allow` / `deny`); `ask` and `stop` degrade fail-closed to `deny` (exit `2`), and `SessionStart` cannot block startup (blocking checks must attach to `BeforeTool`).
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
| `tool_input` | `dict \| None` | Optional (absent defaults to `{}` on tool events; explicit `null` fails closed) | Shallow-copied tool arguments object (non-dict values including explicit `null` fail closed) |
| `tool_output` | `Any` | Optional (`PostToolUse` only) | Observed tool response / output |
| `tool_use_id` | `str \| None` | Optional | Validated invocation correlation ID |
| `cwd` | `str \| None` | Optional | Workspace path (spaces allowed; control/bidi/invisible chars rejected) |
| `stop_hook_active` | `bool` | Optional (default `False`) | Strict boolean anti-loop guard (`"false"` strings rejected) |
| `reason` | `str \| None` | Optional | Sanitized trigger/source note |
| `raw_keys` | `tuple[str, ...]` | Always | Sorted top-level keys seen in raw input for auditability |

### Canonical Decisions (`HookDecision`)

| Action | Meaning |
| --- | --- |
| `noop` | Transparent pass-through (`{}`); defers to host native permission flow (default for unmatched `PreToolUse`) |
| `allow` | Explicitly allow the tool call (emitted only when `allowed_tools` or explicit `default_pre_tool_action="allow"` matches) |
| `deny` | Block the tool call (or flag `PostToolUse`) with remediation message |
| `ask` | Escalate to interactive user confirmation (native on Claude Code; degrades fail-closed to `deny` with exit `2` on Antigravity, Codex CLI, and Gemini CLI) |
| `stop` | Halt execution / complete turn safely without looping |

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

All stdout JSON is emitted with `ensure_ascii=True` on a single line so non-UTF-8 pipes cannot raise `UnicodeEncodeError` and fail open.

#### Antigravity (`antigravity`) — Protojson Contract
- **Timeout budget**: `<= 5s` (existing `hooks.json` sets `"timeout": 5`; fast path `< 5ms`).
- **Strict key discipline**: Never emit non-protojson keys on stdout. Diagnostics are written only to `stderr`.
- **`Stop`**: **Always** returns `(0, {"decision": "stop"})` regardless of decision action (`allow`, `deny`, `ask`, `stop`, `noop`, fail-closed, or CLI argument error when `--host antigravity --event Stop` is supplied).
- **`SessionStart`**: **Always** returns `(0, {})`.
- **`PostToolUse`**: **Always** returns `(0, {})` (advisory post-tool feedback degrades to no-op rather than risking protojson parse errors).
- **`PreToolUse`**:
  - `noop` / `allow` -> `(0, {})`
  - `deny` / `stop` -> `(2, {"decision": "deny"})`
  - `ask` -> degrades fail-closed to `(2, {"decision": "deny"})`

#### Claude Code (`claude`) — Hook JSON stdin/stdout
- **`PreToolUse`**:
  - `noop` -> `(0, {})` (defers to Claude Code's native approval prompts)
  - `allow` -> `(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", ...}})`
  - `ask` -> `(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": ...}})`
  - `deny` -> `(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": ...}})` (exit `2` + stderr remediation when `fail_closed=True`)
  - `stop` -> `(0, {"continue": false, "stopReason": ..., "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", ...}})` (exit `2` when `fail_closed=True`)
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
- **`PreToolUse`**:
  - `noop` -> `(0, {})` (defers to Codex CLI's native approval and sandbox policy)
  - `allow` -> `(0, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", ...}})`
  - `deny` -> `(2, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": ...}})` (+ stderr remediation)
  - `ask` -> degrades fail-closed to `(2, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": ...}})` (Codex CLI does not support `permissionDecision: "ask"`)
  - `stop` -> degrades fail-closed to `(2, {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": ...}})` (Codex CLI does not support `continue: false` on `PreToolUse`)
- **`PostToolUse`**:
  - `allow` / `noop` / `ask` / `stop` -> `(0, {})`
  - `deny` -> `(0, {"decision": "block", "reason": ...})`
- **`Stop`**:
  - All decisions (including fail-closed) -> `(0, {})` (permits turn completion; never emits `decision: "block"`).
- **`SessionStart`**:
  - Always `(0, {})` (version-dependent availability; blocking policies MUST be enforced on `PreToolUse`).
- **Strict Workspace Boundary Notes**:
  - Codex CLI enforces its own OS sandbox and approval policy independently of hooks; a hook returning `allow` can **never** weaken Codex's sandbox or expand write boundaries outside the configured workspace.

#### Gemini CLI (`gemini`) — Hook JSON Events
- **`BeforeTool`** (`PreToolUse`):
  - `noop` -> `(0, {})` (transparent fallback to Gemini CLI's native policy)
  - `allow` -> `(0, {"decision": "allow", ...})`
  - `deny` -> `(0, {"decision": "deny", "reason": ...})` (exit `2` + stderr remediation when `fail_closed=True`)
  - `ask` -> degrades fail-closed to `(2, {"decision": "deny", "reason": ...})` (never emits unsupported `"ask"`)
  - `stop` -> degrades fail-closed to `(2, {"decision": "deny", "reason": ...})`
- **`AfterTool`** (`PostToolUse`):
  - `allow` / `noop` / `ask` -> `(0, {})`
  - `deny` -> `(0, {"decision": "deny", "reason": ...})`
  - `stop` -> `(0, {"continue": false, "stopReason": ...})`
- **`AfterAgent`** (`Stop`):
  - All decisions (including fail-closed) -> `(0, {"decision": "allow"})` (explicitly permits turn completion; never emits `"deny"`, which would trigger a retry loop).
- **`SessionStart`**:
  - All decisions (`allow` / `noop` / `deny` / `stop`) -> `(0, {})` (explicit no-op degradation; Gemini CLI `SessionStart` ignores `continue: false` / `decision` and cannot block startup, so all blocking checks MUST be attached to `BeforeTool`).

---

## 5. Capability-Degradation & Fail-Closed Matrix

### 5.1 Failure Mode Matrix

| Failure / Edge Condition | Canonical `PreToolUse` | Canonical `Stop` | Canonical `PostToolUse` / `SessionStart` |
| --- | --- | --- | --- |
| Oversized payload (`> 256 KiB`) | `deny` (`fail_closed=True`, exit `2`) | `stop` (Antigravity: `{"decision":"stop"}`, Claude/Codex: `{}`, Gemini: `{"decision":"allow"}`, exit `0`) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Malformed / truncated / empty / non-UTF-8 JSON | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Non-object top-level JSON (`[]`, `null`, `"x"`, `1`) or explicit `tool_input: null` | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Duplicate JSON keys (top-level or nested) | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Non-standard JSON constants (`NaN`, `Infinity`) or non-finite floats (`1e999`) | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Unknown event name for host | `deny` (`fail_closed=True`, exit `2`) | Safe halt if `--event Stop` fallback set; else `deny` | Safe `noop` if fallback is `PostToolUse`/`SessionStart`; else `deny` |
| Missing `conversationId` / `session_id` or `tool_name` | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Invisible / bidi / control chars in identifiers or `cwd` | `deny` (`fail_closed=True`, exit `2`) | Safe halt (exit `0`, host stop-safe JSON) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Invalid `HookPolicy`, missing/corrupt/symlink/FIFO `--policy-file`, invalid/ReDoS regex (nested quantifiers, backrefs, huge bounds, unrolled branching `> 128`, `OverflowError`), or overly deep `tool_input` (`> 16` levels / `> 1024` nodes) | `deny` (`fail_closed=True`, exit `2`; explicit `--event PreToolUse` is authoritative and is **never** downgraded by stdin `Stop`) | Safe halt (exit `0`, host stop-safe JSON when `--event Stop` is pinned or when `--event` is omitted and stdin is a valid `Stop` payload) | `noop` (`fail_closed=True`, exit `0`, `{}` + stderr diagnostic) |
| Invalid CLI flags when `--host` is recognized (last-wins `--host`; stops option scan at `--`, skips tokens consumed by value-taking flags, and fails closed to `PreToolUse` on conflicting/invalid `--event`) | `deny` (`fail_closed=True`, exit `2`) | Safe halt (Antigravity emits `{"decision":"stop"}`, exit `0`) | Safe `noop` (`{}`, exit `0`) |
| `stop_hook_active: true` | N/A | Forced `stop` (`rule_id="stop_anti_loop"`) | N/A |
| Unknown `--host` | CLI rejects immediately with exit `2` (no fabricated stdout JSON) | CLI rejects immediately with exit `2` | CLI rejects immediately with exit `2` |
| Host hook timeout (`> 5s` on Antigravity) | Adapter performs zero I/O/network/subprocesses and rejects known ReDoS pattern classes statically (note: stdlib `re` lacks a C-level timeout for arbitrary patterns) | Same | Same |

### 5.2 Capability Degradation Matrix

| Capability | Antigravity | Claude Code | Codex CLI | Gemini CLI |
| --- | --- | --- | --- | --- |
| `PreToolUse` `ask` interactive confirmation | Degrades fail-closed to `deny` (`exit 2`, `{"decision":"deny"}`) | Native `permissionDecision: "ask"` | Degrades fail-closed to `deny` (`exit 2`, `permissionDecision: "deny"`) | Degrades fail-closed to `deny` (`exit 2`, `decision: "deny"`) |
| `PreToolUse` `stop` halt | Degrades fail-closed to `deny` (`exit 2`, `{"decision":"deny"}`) | Native `continue: false` + `permissionDecision: "deny"` | Degrades fail-closed to `deny` (`exit 2`, `permissionDecision: "deny"`) | Degrades fail-closed to `deny` (`exit 2`, `decision: "deny"`) |
| `PostToolUse` advisory feedback (`deny`/`block`) | Degrades to `{}` (strict protojson) | Native `decision: "block"` | Native `decision: "block"` | Native `decision: "deny"` |
| `SessionStart` blocking (`deny`/`stop`) | Degrades to `{}` (strict protojson) | Native `continue: false` | Degrades to `{}` (enforce on `PreToolUse`) | Degrades to `{}` (cannot block startup; enforce on `BeforeTool`) |
| Remediation text on `PreToolUse` `deny` | Written to `stderr` only (never adds non-protojson stdout keys) | `hookSpecificOutput.permissionDecisionReason` (+ `stderr` on exit `2`) | `hookSpecificOutput.permissionDecisionReason` (+ `stderr`) | Top-level `reason` (+ `stderr` on exit `2`) |

---

## 6. Security Invariants & Honest Limitations

### Security Invariants
1. **Safe Default Pass-Through (`noop`)**: Unmatched `PreToolUse` events return `{}` by default so native host approval prompts are never silently bypassed.
2. **Bounded Memory, Depth & Regex Complexity**: Stdin reading stops immediately at `MAX_PAYLOAD_BYTES + 1` (`256 KiB + 1`), policy files open with `O_NOFOLLOW | O_NONBLOCK` and verify `S_ISREG` via `fstat` so named pipes (FIFOs) or symlinks cannot hang or spoof policy loading, parsed JSON nesting depth is capped at `MAX_JSON_DEPTH = 32` deterministically across Python versions, non-finite JSON floats (`1e999`) are rejected, oversized `tool_input` strings or joined leaf summaries (`> 16 KiB`) fail closed rather than truncating, and policy regexes pass a static character-set ReDoS validator (rejecting nested quantifiers, repeated alternations, unrolled alternation/optional branching products `> 128`, adjacent/nullable-separated or overlapping-character-separated repeating quantifiers such as `a*aa*aa*aa*aa*b`, `\w+a\w+`, and `.*x.*`, comment/verbose/conditional directives `(?#...)`/`(?x)`/`(?(...)`, non-start global flags, backreferences, excessive group depth `> 8`, bounds `> 100`, and length `> 512`).
3. **Duplicate-Key & Split-Argument Immunity**: `json.loads(..., object_pairs_hook=_reject_duplicate_keys)` rejects duplicate keys at every nesting depth; `tool_input` inspection checks individual leaves, joined string lists (`" ".join` / `shlex.join`), `cmd`+`args` field pairings, ordered leaf summaries, and invisible-character-stripped copies.
4. **Identifier & Bidi Hygiene**: Rejects Unicode `Cc`, `Cf`, `Cs`, `Co`, `Cn`, `Zl`, `Zp`, variation selectors, and invisible Hangul/Braille fillers before any string normalization.
5. **ASCII-Safe Wire Output & Zero Side Effects**: Stdout uses `ensure_ascii=True` to avoid `UnicodeEncodeError` fail-open on non-UTF-8 pipes; `scripts/hook_adapter.py` performs zero RPC calls, zero filesystem writes, and zero subprocess invocations.

### Honest Limitations & Scope
- **Localhost Mock LLM Backends in Live Hook Verification**: `scripts/verify_live_hooks.py` executes the real `claude`, `codex`, and `gemini` CLI binaries end-to-end with isolated `HOME` / `CODEX_HOME` directories and localhost mock LLM SSE servers so hook firing and tool-call blocking are deterministic without requiring live vendor OAuth or burning API quota.
- **Upstream Schema Evolution & Field Handling**: Host CLIs may introduce new event names, rename fields, or alter exit-code precedence in future versions. Unknown extra top-level payload fields are ignored during normalization (and recorded by key name in `raw_keys` for auditability), whereas unknown event names and missing or invalid validated fields (such as `session_id`, `tool_name`, `tool_input`, `stop_hook_active`, or conflicting aliases) fail closed by design.
- **Existing Plugin Compatibility**: `scripts/auto_archive_hook.py` delegates Antigravity `Stop` / `SessionStart` wire rendering through `scripts/hook_adapter.py` while preserving its O(1) `<5ms` single-stat fast path and strict `{"decision":"stop"}` protojson invariant; `hooks.json` and `scripts/resume_paused.py` remain unchanged for installed plugin compatibility.
