<!-- 檔案用途：記錄 Antigravity Session Radar 的架構設計決策、複雜度分析、安全邊界與排除之替代方案；所在層：根目錄；主要關聯：scripts/resume_paused.py、scripts/auto_archive_hook.py。 -->
# Technical Architecture (`TECHNICAL.md`)

## 1. Problem Statement & Complexity Analysis

In an agentic IDE environment where every tool call re-sends the accumulated conversation context:

\[
\text{Cumulative Input Tokens} = \sum_{t=1}^{T} \left( C_0 + \sum_{k=1}^{t} \Delta C_k \right) = \Theta(T \cdot C_0 + T^2 \cdot \overline{\Delta C})
\]

When an LLM agent manually audits $N$ conversations across projects by listing conversations, reading `.jsonl` transcripts, and inspecting `.relays` / `.bindings` metadata across $T \approx 35$ turns:
- Each turn re-bills the full system prompt, tool schemas, and growing search log ($C_0 + \dots \approx 100\text{K}–200\text{K}$ tokens/turn), totaling **~5.12M cumulative input tokens** and **~13.5 minutes** of sequential round-trip latency.
- Worse, naive transcript inspection often misclassifies superseded ancestor sessions in a handoff chain as "stalled" or blindly resumes a session intentionally parked at a human approval or code-review gate.

**Antigravity Session Radar** collapses discovery into a single deterministic local execution ($T = 1$, $\Delta C < 2\text{ KB}$):
- Queries `ConversationService/ListConversations` once over loopback HTTP (`MAX_RPC_BYTES = 256 KB`).
- Resolves the handoff DAG in $O(N)$ memory to eliminate superseded ancestors.
- Reads local `transcript.jsonl` event streams sequentially in pure Python without loading full `transcript_full.jsonl` payloads into any LLM context window.

## 2. Core Architectural Decisions

### 2.1 Dual-Source DAG Lineage Collapse (Compaction Guard + Native Tags)

Sessions can be superseded via two independent mechanisms:
1. **Compaction Guard Relays** (`~/.antigravity-anchors/.relays/relay-*.json` and `.bindings/binding-*.json`).
2. **Native Conversation Tags** (`resumed-from:<parent-cid>` and `lineage:<id>`).

`audit_sessions()` and `find_superseded_conversations()` unify both graphs while enforcing two safety invariants:
- **Reactivation Protection**: If a user explicitly sent a new message (`USER_EXPLICIT`) in a parent conversation *after* the effective supersession timestamp (`max(relay.created_at, child.last_user_epoch)`), the parent is treated as reactivated and is neither hidden nor auto-archived. Evaluating against `max(relay.created_at, child.last_user_epoch)` ensures idempotent re-handoffs where the user asked a follow-up in the parent before moving into the child session are still safely archived while genuine return-to-parent activity remains protected.
- **Active Fork Protection**: In `collect_tag_lineage()`, if an earlier fork in a shared `lineage:<id>` is actively `RUN_STATE_RUNNING` while a higher-sequence leaf is `RUN_STATE_IDLE`, neither branch is discarded as superseded.

### 2.2 Safety-Gated 6-State Finite Classification

`classify_leaf_session()` evaluates each active leaf conversation in strict precedence order:
1. `RUNNING`: `runState` is `RUN_STATE_RUNNING` or `RUN_STATE_CANCELLING`.
2. `PAUSED_PENDING_RELAY`: Incomplete handoff transaction in `.ops/`.
3. `PAUSED_UNSTARTED` (with Section-5 Gate Inspection): Created or handed off (`--mode idle`) with `planner_count == 0`. Before classifying as `PAUSED_UNSTARTED`, `read_anchor_section5()` checks the handoff anchor's *"Next steps"* section so intentionally parked sessions (`BLOCKED_GATE`, `WAITING_USER`, or already `100% complete`) are never misclassified as unstarted work.
4. `PAUSED_INTERRUPTED`: Last transcript event is not a completed non-empty `PLANNER_RESPONSE` (`DONE`) — e.g., crashed mid-tool execution, cancelled, or empty response.
5. `BLOCKED_GATE`: Tail of the final planner response matches built-in review/release/destructive-command gates or `AGY_SESSION_RADAR_EXTRA_GATE_REGEX`.
6. `WAITING_USER` vs `DONE`: Distinguishes explicit user questions / `Option A / Option B` prompts from completed deliveries.

### 2.3 SSRF-Hardened Loopback RPC

Because `ANTIGRAVITY_CSRF_TOKEN` grants local `ConversationService` control, `validate_loopback_url()` and `_NoRedirectHandler` enforce:
- Only `http` / `https` schemes with no embedded credentials and empty/root base path.
- Host must resolve strictly to an IPv4/IPv6 loopback address (`ip.is_loopback`, mapping `localhost` to `127.0.0.1`).
- Any `3xx` HTTP redirect immediately raises `LoopbackRpcError("REDIRECT_REFUSED")`, preventing token exfiltration via redirect.

### 2.4 `O(1)` Non-Blocking Protojson Lifecycle Hook

Antigravity invokes `Stop` and `SessionStart` hooks synchronously on every turn/session boundary:
- **Fast Path (`< 1 ms`)**: `auto_archive_hook.py` hashes `conversationId` into `cid-<sha256[:24]>` and executes a single `os.path.isfile()` lookup against `.relays/relay-<key>.json` (on `Stop`) or `.bindings/binding-<key>.json` (on `SessionStart`). Unrelated conversations perform zero directory scans and zero RPC calls.
- **Protojson Contract**: `Stop` hooks in Antigravity must emit valid protojson (`{"decision":"stop"}`); emitting non-protojson keys or `"continue"` causes hook parse errors or infinite continuation loops. `SessionStart` emits `{}`.
- **Detached Idle-Wait Worker**: When a handoff edge is detected, `spawn_detached_archiver()` forks `resume_paused.py --archive-after-stop <parent> --verify-child <child>` with `start_new_session=True`. The background worker polls until the parent reaches `RUN_STATE_IDLE`, verifies the successor conversation exists via `GetConversation`, re-checks for post-handoff user reactivation, and only then sets `archived=true`.

### 2.5 SSOT Boundary for `BLOCKED_GATE` Continuation & Backward-Compatible Install Path

- **PR Review SSOT**: `antigravity-session-radar` strictly owns deterministic session discovery, safety-gated parallel resume, and `O(1)` auto-archiving. By default, bulk `--resume` never touches `BLOCKED_GATE` sessions. When the user explicitly targets a specific `BLOCKED_GATE` session with a continue-fixing instruction (or passes `--cross-vendor-review`), `build_effective_continue_prompt()` retains its idempotent runtime policy hook for compatibility, while [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) serves as the Single Source of Truth for PR delivery gates, cross-vendor review loops, receipt trust, and fallback rules.
- **Backward-Compatible Plugin ID & Path**: The repository display name and URLs are `Antigravity Session Radar` (`sunpochin/antigravity-session-radar`), while the local install directory (`~/.gemini/config/plugins/agy-session-radar`), `plugin.json` `"name"`, and `hooks.json` key intentionally remain `agy-session-radar` so existing installed hooks never break.

## 3. Rejected Alternatives

1. **Markdown-Only Prompt Instructions (`SKILL.md` without deterministic Python)**:
   - *Rejected*: Forces the LLM to execute dozens of sequential tool calls (`ListConversations` -> `read_file` on each `transcript.jsonl`), reproducing the exact `O(N²)` token bloat and hitting 8 KB tool-output cutoffs.
2. **Synchronous Parent Archiving Inside the `Stop` Hook**:
   - *Rejected*: During `Stop`, the parent conversation has not yet transitioned to `RUN_STATE_IDLE`. Blocking inside `Stop` either races the state transition or hits the 5-second hook timeout. Spawning a detached worker plus double-checking on child `SessionStart` achieves both `< 5 ms` hook latency and eventual consistency.
3. **Blindly Auto-Resuming All `RUN_STATE_IDLE` Conversations**:
   - *Rejected*: `RUN_STATE_IDLE` includes completed tasks, architectural option prompts waiting for human selection (`WAITING_USER`), and release/review safety gates (`BLOCKED_GATE`). Blind resumption causes unauthorized actions or wasted tokens.
4. **Duplicating Cross-Vendor PR Review & Fallback Playbooks in Session-Radar Docs**:
   - *Rejected*: Maintaining model CLI commands and quota fallback ladders across both this repository and `reviewlatch` creates drift. Session docs defer PR delivery and review-gate specifications to `sunpochin/reviewlatch` as the SSOT.
