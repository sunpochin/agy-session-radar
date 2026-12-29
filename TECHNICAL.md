<!-- 檔案用途：記錄 Antigravity Session Radar 的架構設計決策、複雜度分析、安全邊界與排除之替代方案；所在層：根目錄；主要關聯：scripts/resume_paused.py、scripts/radar_text_hygiene.py、scripts/radar_rpc.py、scripts/radar_transcript.py、scripts/radar_guardrails.py、scripts/radar_circuit_breaker.py、scripts/radar_enrich.py、scripts/auto_archive_hook.py、scripts/hook_adapter.py。 -->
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

`audit_sessions()` and `find_superseded_conversations()` unify both graphs while enforcing three safety invariants:
- **Reactivation Protection**: If a user explicitly sent a new message (`USER_EXPLICIT`) in a parent conversation *after* the effective supersession timestamp (`max(relay.created_at, child.last_user_epoch)`), the parent is treated as reactivated and is neither hidden nor auto-archived. Evaluating against `max(relay.created_at, child.last_user_epoch)` ensures idempotent re-handoffs where the user asked a follow-up in the parent before moving into the child session are still safely archived while genuine return-to-parent activity remains protected. The same reactivation check applies to `older_lineage_siblings`, and `audit_sessions()`, `find_superseded_conversations()`, and `archive_after_stop_worker()` default `now_epoch` to `time.time()` when omitted so future-skew protection (`now_epoch + 300s`) stays active in production; the archival paths also fail closed if given a non-finite or bool `now_epoch`.
- **Active Fork, Archived Tip, and Sink-Cycle Protection**: In `_collect_tag_lineage_details()`, archived conversations, records with malformed non-dict `annotations`, and subagents (`parentConversationId`) are excluded from competing for `lineage:<id>` tip selection, and `audit_sessions()` skips already-archived records even if supplied in-memory. In `_has_active_target()`, if `source_cid` is reachable back from its successor (a cycle), an active reachable node outside the cycle (verified via `O(V + E)` reverse reachability) is required before marking `source_cid` superseded; pure sink cycles fail closed so no participating session vanishes.
- **Malformed Input & Orphan Journal Hardening**: Transcript, anchor, project, and hook JSON loaders reject non-dict objects, catch `(ValueError, RecursionError)` on truncated or deeply nested payloads, ignore self-relays (`source_cid == spawned_cid`), ignore orphaned `.operations/cid-*.json` files whose `(source_cid, operation_id)` already produced a valid completed relay, and pick the latest timestamped pending operation deterministically across sorted file paths. In archival paths (`archive_after_stop_worker()` and `find_superseded_conversations()`), present non-dict `state`/`annotations` and non-string `runState` fail closed before applying omitted-field defaults so malformed RPC payloads can never fall back to `RUN_STATE_IDLE` and trigger archival. `parse_iso_epoch()` also accepts lowercase `z` suffixes and rejects non-string or overflowing values.

### 2.2 Safety-Gated 6-State Finite Classification

`classify_leaf_session()` evaluates each active leaf conversation in strict precedence order:
1. `RUNNING`: `runState` is `RUN_STATE_RUNNING` or `RUN_STATE_CANCELLING`.
2. `PAUSED_PENDING_RELAY`: Incomplete handoff transaction in `.ops/`.
3. `PAUSED_UNSTARTED` (with Section-5 Gate Inspection): Created or handed off (`--mode idle`) with `planner_count == 0`. Before classifying as `PAUSED_UNSTARTED`, `read_anchor_section5()` prefers immutable `snapshot_path` over mutable `anchor_path`, fails closed if the file exceeds `MAX_RPC_BYTES`, and inspects the shallowest Section-5 *"Next steps"* heading (excluding count subheadings in both dotted and undotted forms) so intentionally parked sessions (`BLOCKED_GATE`, `WAITING_USER`, or already `100% complete`) are never misclassified as unstarted work.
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

### 2.6 Worktree Collision Guard & Dual-Layer Atomic Dispatch Locks (`radar_guardrails.py`)

When resuming multiple paused sessions in parallel, two distinct concurrency hazards exist:
1. **Worktree Write Collision**: Two sessions targeting the same checked-out repository directory (or subdirectory of the same `.git` worktree) can overwrite each other's uncommitted edits. `detect_worktree_collisions()` resolves paths via `normalize_worktree_key()` and `_resolve_git_worktree_root()` (resolving on raw filesystem spelling before platform-conditional NFC/case folding on macOS/Windows and walking up to the nearest `.git` marker or filesystem root while keeping nested `.worktrees/*` isolated) and holds back:
   - `CONFLICT_RUNNING_WORKTREE` when any active `RUNNING` leaf, aged `RUNNING` session, or `RUNNING` subagent (inheriting its nearest ancestor's relay `workspace_path` when present) occupies that worktree (`caller_cid` is excluded from blocking itself so `--resume` invoked from inside an active workspace can still resume sibling paused sessions).
   - `CONFLICT_SHARED_WORKTREE` when $\ge 2$ candidate targets share the same worktree (single-target `--cid <prefix>` passes cleanly if no `RUNNING` occupant exists; `--allow-worktree-collision` overrides explicitly).
2. **Cross-Process Stampede (`SourceDispatchLock` + `WorktreeDispatchLock`)**: Parallel terminal invocations acquire non-blocking exclusive OS file locks (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), revalidate live session supersession/state/worktree occupancy inside the lock critical section before live dispatch, preserve successful spawn outcomes with `receipt_error` if receipt persistence fails, and persist bounded JSON cooldown receipts (`--dispatch-cooldown-sec`, default `30.0`s for both source CID and worktree locks when wired from CLI; standalone `WorktreeDispatchLock` defaults to `15.0`s) inside a `0o700` private lock directory (`~/.antigravity-anchors/.radar-locks`, `AGY_SESSION_RADAR_LOCK_DIR`, or per-UID temp fallback for default mode; explicit lock paths fail closed on unsafe symlink/ownership checks).

### 2.7 Opt-In Cross-Layer Probe & Fleet SVG Exporter (`radar_enrich.py`)

To keep default `--scan` latency under 200 ms with zero extra subprocess I/O, cross-layer telemetry is strictly opt-in behind `--enrich` (and `--with-reviewlatch`):
- **Git Worktree Freshness**: Runs read-only `git --no-optional-locks -C <ws>` (1.5 s timeout, cached per normalized worktree) to attach `git_branch`, `git_head`, `git_dirty`, and `branch_merged`.
- **Compaction Guard State & Drift Seam**: Performs `O(1)` read-only lookup (`<= 32 KB`) against `<anchor_root>/.state-v4/**` for `last_ctx_tokens` / `near_context_cliff` (`>= 260000`), and reads immutable `snapshot_path` before mutable `anchor_path` to compare both `Base Commit` and `Branch` / detached `HEAD` state for `anchor_git_drift`.
- **ReviewLatch Thin Adapter**: When `--with-reviewlatch` is passed, a GitHub PR URL is detected in the tail/user request, and a config path resolves (`<ws>/reviewlatch.json`, `<ws>/.reviewlatch.json`, or `AGY_REVIEWLATCH_CONFIG`), invokes `[reviewlatch, "status", num, "--repo", owner/repo, "--config", cfg, "--json"]` (5 s timeout), parses `decision.ready` across exit codes `0` and `1` (ready vs. blocked), and attaches `pr_number` and `pr_ready` without duplicating ReviewLatch policy.
- **Zero-Dep Fleet SVG (`--export-svg`)**: `render_fleet_svg()` emits an XML-escaped (`html.escape`) dark-mode SVG overview card showing collapsed lineage metrics, 6-state distribution bars, collision badges, and enrichment tags.

### 2.8 Mobile Brief Mode (`--mobile`, `<= 15` Lines Hard Cap)

`format_mobile_brief()` condenses the 7 session categories into three mobile-scannable buckets (**進行中**, **待驗收**, **卡住**) and guarantees a strict `<= 15` line output with copyable one-click resume commands pinned at the bottom:
- **Priority Bucket Mapping & Ordering**:
  - **進行中 (`running`)**: `RUNNING` sorted by newest `update_epoch`.
  - **待驗收 (`review`)**: `WAITING_USER` prioritized ahead of `DONE` so pending human decisions are never crowded out by completed chats.
  - **卡住 (`blocked`)**: `BLOCKED_GATE` > `PAUSED_INTERRUPTED` > `PAUSED_PENDING_RELAY` > `PAUSED_UNSTARTED`.
- **Dynamic Line-Budget Allocator**: Reserves fixed lines first (1 summary header + 3 bucket lines + 1–2 bottom resume commands), gives every non-empty bucket at least 1 slot, fills up to target caps (`blocked=4, review=3, running=2`), and redistributes leftover budget when any bucket is empty.
- **Installed-Path Command Derivation & Scope Preservation**: `_resolve_default_mobile_script_cmd()` derives copyable commands from the running script's resolved path (`os.path.realpath(__file__)`) and interpreter (`sys.executable`, using `abspath` to preserve virtualenv `pyvenv.cfg`), keeping unquoted `~/` prefixes for `$HOME`-relative portability while shell-quoting suffixes. Non-default `--limit` and finite `--max-age-hours` values are propagated into every generated `--resume` and `--scan --mobile` command so copied commands never silently expand or shrink scope.
- **Safe Full-CID Targeting & Fail-Closed Disambiguation**: Session-specific commands emit full CIDs via `--cid=<shlex.quote(cid)>` (preventing 8-char prefix collisions, shell metacharacter injection, and leading-dash flag injection), omit commands for CIDs/paths containing whitespace or control/line-separator characters, and raise `AmbiguousCidError` (exit code 2) in `select_targets()` when a `--cid` prefix matches more than one non-running session.
- **Compact `--resume --mobile` Results**: `format_mobile_resume_results()` enforces the same `<= 15` line cap when `--resume --mobile` dispatches targets (including `--dry-run` and `--json` `mobile_brief`), sorting failures ahead of successes so error details are never truncated.
- **Markdown & Newline Sanitization**: `_sanitize_mobile_text()` collapses control/line-separator characters and whitespace, replaces `[` / `]` / `|` with `(` / `)` / `/`, truncates first, and then escapes `\` to `\\` so truncation never splits an escape pair and titles cannot break Markdown links or exceed the 15-line cap. Conversation URIs are percent-encoded after stripping control characters, and inline code spans adapt backtick fence lengths via `_md_inline_code()`.

### 2.9 Resume Retry Budget & `STALLED_LOOP` Circuit Breaker (`radar_circuit_breaker.py`)

When an underlying environment failure (revoked token, missing binary, broken sandbox permission) causes a session to crash repeatedly mid-turn (`PAUSED_INTERRUPTED`), remain unstarted (`PAUSED_UNSTARTED`), or stall mid-handoff (`PAUSED_PENDING_RELAY`), repeated bulk `--resume` runs would otherwise spawn an unbounded relay chain that burns tokens without making progress:
- **Tri-Source Ancestor Lineage Walk & Input/I/O Hardening (`LineageIndex`)**: Unifies Compaction Guard `.relays/*.json`, `.bindings/*.json` (both explicit `spawned_cid` payloads and implicit `binding-cid-<sha256[:24]>.json` filename keys), and native `resumed-from:<cid>` tags across active, archived (`archived=true`), and `ListConversations`-evicted on-disk ancestors. Validates all conversation IDs strictly (`_as_valid_cid` rejects non-string JSON types, leading `-`, control/invisible characters, and path separators/traversals), verifies intermediate path components against directory symlinks, opens on-disk `.relays` / `.bindings` / `.operations` / `transcript.jsonl` files with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `stat.S_ISREG` and bounded byte budgets (`256 KiB` for JSON records, `16 MiB` head/tail streaming window with `1 MiB` per-line cap for transcripts), enforces cycle/self-edge termination (`MAX_LINEAGE_WALK_HOPS = 256`), rejects malformed or future-skewed timestamps, and merges duplicate conversation entries deterministically so results remain invariant under shuffled input order.
- **Zero-New-`USER_EXPLICIT` Streak & Linear-Time Auto-Seed Disambiguation**: For each `PAUSED_*` leaf, `compute_retry_depth()` walks backward and counts consecutive ancestor edges where the child had zero new human `USER_EXPLICIT` messages and the parent also ended in `PAUSED_UNSTARTED` / `PAUSED_INTERRUPTED` / `PAUSED_PENDING_RELAY`. Unmodified system continuation seed prompts—across both Compaction Guard Path A rendered prompts (`Compaction Guard · ...` / `anchor.py read-ref <64hex>` / `继续已授权的步骤：` parsed via fixed 3-line header splitting with zero cross-line wildcard backtracking), `automatic=true` relays (matching either `continue_prompt` or `instruction_sha256`), and Path B `DEFAULT_CONTINUE_PROMPT` / Handoff Summary / cross-vendor review seeds, after invisible Unicode (`Cf`/`Cc`) stripping and two-step linear `O(N)` case-insensitive `<USER_REQUEST>` unwrapping—are distinguished from genuine human `--prompt` overrides or follow-up turns so real stuck loops accumulate `retry_depth` while any human intervention or completed ancestor (`DONE` / `WAITING_USER` / `BLOCKED_GATE`) immediately terminates the count.
- **Pre-Collision Filtering, Mobile Visibility & Strict Single-Target Override**: `--max-retries <int>` (default `3`; `0` disables; `< 0`, `bool`, non-ASCII, overlong, or non-finite values fail closed before RPC with exit code `2` `INVALID_ARGS`) trips `STALLED_LOOP` once `retry_depth >= max_retries`, surfacing `retry_depth`, `stalled_loop`, and `STALLED_LOOP` (`[死迴圈↻N]` in `--scan --mobile`) across `--scan`, `--mobile`, and `--json`. `--scan --mobile` excludes tripped targets from bulk `--resume` one-click buttons (surfacing explicit single-target `--allow-stalled-loop` recovery instead), and `--resume --mobile` reports `｜略過 N` with `[SKIP:RETRY_BUDGET_EXCEEDED]` prioritized ahead of `[OK]` items within the `<= 15`-line cap. During `--resume` (and again inside the dual-lock TOCTOU revalidation section), `filter_stalled_loops()` executes *before* `detect_worktree_collisions()` so targets held back with `skipped_reason="RETRY_BUDGET_EXCEEDED"` never falsely block healthy sibling sessions in the same worktree via `CONFLICT_SHARED_WORKTREE`. Overriding a tripped loop requires pairing a single explicit `--cid <prefix>` target with `--allow-stalled-loop`, keeping bulk and multi-`--cid` `--resume` protected.

### 2.10 Modular Core Subsystems & Full Symbol Compatibility

To keep subsystem boundaries cohesive and reduce merge conflicts across contributors without breaking existing callers (`import resume_paused as rp`) or unit-test mocks, `scripts/` is partitioned into an acyclic stdlib-only module DAG:

- **`scripts/radar_text_hygiene.py`** *(leaf)*: Invisible Unicode normalization (`_strip_invisible_unicode`), CommonMark fenced/indented/inline code and quoted-mention stripping, positive continue-fix intent detection (`_has_positive_continue_fix_intent`), cross-vendor review prompt builders, and safety-gate / choice / completion regex matching (`matches_gate_pattern`).
- **`scripts/radar_rpc.py`** *(leaf)*: SSRF-hardened loopback `ConversationService` client (`LoopbackRpcError`, `_NoRedirectHandler`, `validate_loopback_url`, `call_conversation_rpc`, `MAX_RPC_BYTES`) and fail-closed JSON/timestamp validators (`_as_dict`, `_optional_dict`, `_validated_run_state`, `_as_str_list`, `_parse_nonneg_int`, `parse_iso_epoch`, `_finite_epoch`).
- **`scripts/radar_transcript.py`** *(depends on `radar_rpc`, `radar_text_hygiene`)*: Project workspace mapping (`load_projects_map`), optional Compaction Guard store loader (`AnchorLineageStore`, `load_anchor_store`), lightweight `transcript.jsonl` scanner (`TranscriptSummary`, `inspect_transcript`, `extract_user_request_body`), and fail-closed Section-5 gate extractor (`read_anchor_section5`).
- **`scripts/radar_guardrails.py`**, **`scripts/radar_circuit_breaker.py`**, & **`scripts/radar_enrich.py`**: Worktree collision / OS file-lock guardrails, resume retry budget / `STALLED_LOOP` circuit breaker, and opt-in git / anchor-drift / ReviewLatch / Fleet SVG telemetry.
- **`scripts/resume_paused.py`** *(orchestrator & compatibility facade)*: Re-exports every public and `_underscore` symbol from `radar_text_hygiene`, `radar_rpc`, and `radar_transcript`, owns DAG lineage collapse, 6-state leaf classification, parallel resume/archival, mobile/Markdown formatting, and CLI dispatch (`select_targets()`, `main()`). All RPC callers inside `resume_paused.py` (`archive_conversation`, `list_recent_conversations`, `archive_after_stop_worker`, `resume_single_session`) resolve `call_conversation_rpc` dynamically at call time (and accept optional `rpc_fn=None` injection) so `unittest.mock.patch.object(rp, "call_conversation_rpc", ...)` and `mock.patch("resume_paused.call_conversation_rpc", ...)` continue intercepting every RPC call. Standalone installation (`scripts/install.sh --standalone`) copies `"$REPO_ROOT/scripts/"radar_*.py` alongside `resume_paused.py`, `auto_archive_hook.py`, and `hook_adapter.py`.

## 3. Rejected Alternatives

1. **Markdown-Only Prompt Instructions (`SKILL.md` without deterministic Python)**:
   - *Rejected*: Forces the LLM to execute dozens of sequential tool calls (`ListConversations` -> `read_file` on each `transcript.jsonl`), reproducing the exact `O(N²)` token bloat and hitting 8 KB tool-output cutoffs.
2. **Synchronous Parent Archiving Inside the `Stop` Hook**:
   - *Rejected*: During `Stop`, the parent conversation has not yet transitioned to `RUN_STATE_IDLE`. Blocking inside `Stop` either races the state transition or hits the 5-second hook timeout. Spawning a detached worker plus double-checking on child `SessionStart` achieves both `< 5 ms` hook latency and eventual consistency.
3. **Blindly Auto-Resuming All `RUN_STATE_IDLE` Conversations**:
   - *Rejected*: `RUN_STATE_IDLE` includes completed tasks, architectural option prompts waiting for human selection (`WAITING_USER`), and release/review safety gates (`BLOCKED_GATE`). Blind resumption causes unauthorized actions or wasted tokens.
4. **Duplicating Cross-Vendor PR Review & Fallback Playbooks in Session-Radar Docs**:
   - *Rejected*: Maintaining model CLI commands and quota fallback ladders across both this repository and `reviewlatch` creates drift. Session docs defer PR delivery and review-gate specifications to `sunpochin/reviewlatch` as the SSOT.
5. **Running Git / External CLIs During Default `--scan`**:
   - *Rejected*: Spawning `git` or `reviewlatch` across dozens of repositories on every scan would push latency from ~0.1 s into multi-second territory. Isolating cross-layer probes behind explicit `--enrich` / `--with-reviewlatch` preserves sub-second default discovery.
6. **Normalizing Unicode Before Parsing Markdown Fences**:
   - *Rejected*: Applying NFKC or `Cf` removal prior to fence/heading detection lets fullwidth `｀｀｀` / `＃＃＃` or zero-width-split backticks mimic real Markdown structure. Fences are parsed on raw line-normalized text first, and `NFKD → Mn/Cf/Cc strip → NFKC` runs afterwards for prose classification.
7. **Truncating the Full Markdown Table to 15 Lines for Mobile Mode**:
   - *Rejected*: Naive head truncation cuts off the bottom resume commands and drops entire buckets whenever `RUNNING` or `DONE` rows appear first. A dedicated budget allocator preserves all three buckets and pins the one-click commands at the tail.
8. **Tripping the Retry Circuit Breaker on Raw Lineage Generation (`seq`)**:
   - *Rejected*: Healthy long-running tasks routinely span 6–15 Compaction Guard context-watermark handoffs where each ancestor finishes cleanly (`PLANNER_RESPONSE:DONE`). Counting only consecutive `PAUSED_*` generations with zero new human `USER_EXPLICIT` messages stops broken-environment loops without penalizing productive multi-generation chains.

## 4. Synthetic 3-Piece Harness Benchmark

`scripts/benchmark_3piece_harness.py` (covered by `tests/test_3piece_harness_benchmark.py` and documented in [docs/3-piece-harness-benchmark.md](docs/3-piece-harness-benchmark.md)) provides an offline, CI-safe synthetic integration harness positioned around the 3 self-built harness repositories (`sunpochin/agent-verification-skills` Layer 1 methodology, `sunpochin/antigravity-session-radar` / `agy-session-radar` Layer 2 session continuity, and `sunpochin/reviewlatch` Layer 3 delivery enforcement). Currently the script executes Session Radar's `audit_sessions()`/`select_targets()`/`auto_archive_hook.py` protojson fast path and simplified synthetic ReviewLatch `agy-review-state:v1` stop-loss/stale-head transition scenarios, plus optional `--compaction-guard-dir` (third-party handoff-artifact adapter) and `--reviewlatch-dir` live sibling CLI cross-checks; Layer 1 (`agent-verification-skills`) structural/playbook checks remain separate (`python3 scripts/check.py` in that repo) unless explicitly wired in.

## 5. Portable Lifecycle Hook Adapter (`scripts/hook_adapter.py`)

`scripts/hook_adapter.py` separates wire parsing, pure policy evaluation, and host-specific rendering across Antigravity, Claude Code, Codex CLI, and Gemini CLI (see [docs/PORTABLE_HOOKS_SPEC.md](docs/PORTABLE_HOOKS_SPEC.md)):

- **Capability-Degradation & Fail-Closed Design**:
  - `PreToolUse` defaults to `noop` (`{}`) so unmatched calls defer to native host confirmation rather than silently auto-approving.
  - Unsupported host capabilities (`ask` / `stop` on Codex `PreToolUse` and Gemini `BeforeTool`, `ask` on Antigravity) degrade fail-closed to `deny` (exit `2`) rather than emitting unsupported fields that could fail open (CWE-636); Gemini `SessionStart` degrades explicitly to `(0, {})` because it cannot block startup.
  - Static ReDoS AST validation (`_validate_safe_regex`) tracks character-class bitmasks across 128 exact ASCII buckets and 4 disjoint non-ASCII Unicode buckets plus multiplicative branch-path budgets (`MAX_REGEX_BRANCH_PATHS = 128`), rejecting nested quantifiers, repeated alternations, unrolled exponential alternation/optional chains, adjacent/nullable-separated or overlapping-character-separated repeating quantifiers (e.g., `a*aa*aa*aa*aa*b`, `\w+a\w+`, `.*x.*`, `(?i)a*Aa*b`), comment/conditional groups (`(?#...)`, `(?x)`, `(?(...)`), non-start global flags, backreferences, excessive nesting (`> 8`), and large bounds (`> 100`) before `re.compile(...)` (catching `(re.error, OverflowError, RecursionError)`). Policy file descriptors open with `O_NOFOLLOW | O_NONBLOCK` before `fstat` regular-file verification, explicit CLI `--event` pins cannot be downgraded by stdin on policy errors, and CLI error fallback scanning respects `--` and consumed option arguments. Because Python's stdlib `re` engine has no C-level execution timeout, this mitigates catastrophic and super-linear polynomial backtracking classes statically rather than providing an unconditional runtime bound across arbitrary regexes.
- **Integration with `scripts/auto_archive_hook.py`**:
  - `auto_archive_hook.py` delegates JSON boundary parsing and Antigravity protojson rendering (`Stop` -> `{"decision":"stop"}`, `SessionStart` -> `{}`) to `hook_adapter` while keeping its O(1) single-stat `.relays` / `.bindings` check (`< 0.1 ms` in-process).
- **Rejected Alternative (Live Vendor OAuth in CI/Local Smoke)**:
  - *Rejected*: Invoking `claude`/`codex`/`gemini` against live upstream OAuth endpoints fails in offline environments or hits vendor usage caps. `scripts/verify_live_hooks.py` isolates `HOME` / `CODEX_HOME` and points each real host binary at an ephemeral localhost mock LLM SSE server, verifying real hook dispatch and blocking without touching global user configs (documented in [docs/PORTABLE_HOOKS_LIVE_VERIFICATION.md](docs/PORTABLE_HOOKS_LIVE_VERIFICATION.md)).
