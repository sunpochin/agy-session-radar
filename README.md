<!-- 檔案用途：公開專案入口、效能基準與快速開始；所在層：根目錄；主要關聯：README.zh-TW.md、TECHNICAL.md、plugin.json。 -->
# Antigravity Session Radar

[![CI](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/sunpochin/antigravity-session-radar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Sub-second deterministic discovery, safety-gated parallel resume, and `O(1)` auto-archiving for multi-window Antigravity sessions.**

[繁體中文](README.zh-TW.md) · [Technical Architecture](TECHNICAL.md) · [Skill Specification](skills/resume-paused/SKILL.md)

When running parallel coding agents across multiple repositories and handoff chains in Google Antigravity, asking an LLM agent to *"find and resume all paused conversations"* natively degrades into an `O(N²)` multi-turn hunt across `ListConversations`, raw `.jsonl` transcripts, and handoff anchor directories.

In real multi-project workloads (80+ active/historical sessions across 6+ generations of context handoffs), an LLM-driven audit took **35 tool turns, 13.5 minutes of wall-clock latency, and ~5.12M cumulative input tokens**.

**Antigravity Session Radar** replaces multi-turn LLM transcript hunting with a zero-dependency deterministic Python state machine and an `O(1)` detached lifecycle hook:

| Metric | Naive Multi-Turn LLM Hunt | Antigravity Session Radar | Improvement |
| --- | --- | --- | --- |
| Discovery latency | ~13.5 min (810 s) | **~0.1 s (102–295 ms)** | **~8,000× faster** |
| LLM turns for discovery | ~35 turns | **1 tool call (0 LLM search turns)** | **35× fewer turns** |
| Cumulative discovery tokens | ~5.12M input tokens | **0 discovery tokens** (< 2 KB Markdown summary) | **~100% eliminated** |
| Superseded parent cleanup | Manual sidebar archiving | **Automatic `< 1 ms` `Stop` / `SessionStart` hook** | Zero sidebar clutter |

## Try it in 30 seconds

Requires Python 3.9+ (standard library only — **zero external dependencies**). No live Antigravity instance or credentials are needed for the synthetic benchmark and test suite:

```sh
git clone https://github.com/sunpochin/antigravity-session-radar.git
cd antigravity-session-radar
python3 scripts/demo.py
python3 -m unittest discover -s tests -p "test_*.py" -v
```

`scripts/demo.py` synthesizes a multi-project workspace with 65 conversations across handoff lineages and prints the live Markdown radar classification and safe auto-resume target selection in milliseconds.

## Deterministic 6-State Session Classifier

Every non-superseded leaf conversation within `--max-age-hours` (default `72`) is classified deterministically from loopback `ConversationService` state, JSONL transcript tail events, and optional [Compaction Guard](https://github.com/Riho-He/antigravity-compaction-guard) relay metadata:

| State | Meaning | Auto-Resumed by `--resume`? |
| --- | --- | --- |
| `PAUSED_UNSTARTED` | Created or handed off (`--mode idle`), never executed a planner step | **Yes** |
| `PAUSED_INTERRUPTED` | Stopped mid-turn (tool result, error, or empty reply without final `PLANNER_RESPONSE:DONE`) | **Yes** |
| `PAUSED_PENDING_RELAY` | Interrupted mid-transaction during context handoff | **Yes** |
| `WAITING_USER` | Ended on an explicit user choice (`Option A / B`) or question | **Protected** (opt-in via `--include-waiting` or `--cid <prefix> --prompt "..."`) |
| `BLOCKED_GATE` | Stopped at a human/review/release safety gate (extensible via `AGY_SESSION_RADAR_EXTRA_GATE_REGEX`) | **Protected** (requires explicit human action; `--cid <prefix> --cross-vendor-review --prompt "..."` attaches the opt-in continuation hint — see [ReviewLatch](https://github.com/sunpochin/reviewlatch) as the SSOT for PR delivery & cross-vendor review gates) |
| `RUNNING` / `DONE` | Currently executing or cleanly completed | Skipped |

## Security & Operational Guardrails

- **SSRF-Hardened Loopback RPC**: `validate_loopback_url()` parses and verifies `ipaddress.ip_address(...).is_loopback` (`127.0.0.1` / `::1`) and blocks all HTTP redirects (`_NoRedirectHandler`), ensuring `ANTIGRAVITY_CSRF_TOKEN` can never leak to non-loopback endpoints.
- **Lineage Deduplication**: Collapses superseded ancestor sessions via both `Compaction Guard` (`.relays` / `.bindings`, when installed) and native `resumed-from:<cid>` / `lineage:<id>` tags—while preserving any parent where the user sent a newer message after `max(relay.created_at, child.last_user_epoch)` or any branch still actively `RUNNING`.
- **`O(1)` `< 1 ms` Detached Auto-Archiver**: `auto_archive_hook.py` performs a single-file `stat` check on `Stop` and `SessionStart`, returning strict Antigravity protojson immediately (`{"decision":"stop"}` on `Stop`, `{}` on `SessionStart`) while a detached worker waits for the superseded parent to become `RUN_STATE_IDLE` and verifies child existence before setting `archived=true`.
- **Graceful Degradation**: Works seamlessly with or without `Compaction Guard`; falls back automatically to native `ConversationService/CreateConversation` with `resumed-from:<cid>` lineage tags.

## Installation (Antigravity Plugin or Standalone Skill)

### Option A: Native Antigravity Plugin (Recommended)

```sh
./scripts/install.sh --plugin
```

Installs `plugin.json`, `hooks.json` (`Stop` + `SessionStart` auto-archiver), `skills/resume-paused/SKILL.md`, and `scripts/` under `~/.gemini/config/plugins/agy-session-radar` *(directory name intentionally preserved for backward compatibility with existing installed hooks)*.

### Option B: Standalone Global Skill

```sh
./scripts/install.sh --standalone
```

## CLI Usage Inside Antigravity

```sh
# 1. Read-only sub-second radar scan
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --scan

# 2. Preview parallel resume actions without spawning sessions
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --resume --dry-run

# 3. Resume all safe PAUSED_* leaf sessions in parallel (and auto-archive replaced IDLE sources)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --resume

# 4. Resume a specific WAITING_USER session with an explicit decision
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py \
  --resume --cid 9c15d883 --prompt "Proceed with Option A (SQLite WAL) and run unit tests."

# 5. Resume a specific BLOCKED_GATE session with explicit human authorization (PR review & fallback rules live in sunpochin/reviewlatch)
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py \
  --resume --cid a1b2c3d4 --cross-vendor-review --prompt "繼續修並重審"

# 6. Bulk-archive historical superseded IDLE parent conversations
python3 ~/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py --archive-superseded
```

## Companion Ecosystem (3-Layer Agent Reliability Suite)

`Antigravity Session Radar` handles session continuity and leaves behavioral playbooks and PR merge enforcement to dedicated companion repos (single source of truth per layer):

| Layer | Repository | Focus |
| --- | --- | --- |
| 1. Behavioral Methodology | [`sunpochin/agent-verification-skills`](https://github.com/sunpochin/agent-verification-skills) | Five portable verification playbooks (`awm-*`) for onboarding, debugging, review evidence, frontend checks, and skill safety |
| 2. Session Continuity | [`sunpochin/antigravity-session-radar`](https://github.com/sunpochin/antigravity-session-radar) | Sub-second session discovery, safety-gated parallel resume, and `O(1)` auto-archiving (this repo) |
| 3. Delivery Enforcement | [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) | Fail-closed GitHub PR gate, read-only `audit-history`, merge-head lock, and cross-vendor review loop SSOT |

Read [TECHNICAL.md](TECHNICAL.md) for the complexity analysis, transcript tail parser design, and hook protocol invariants.

MIT © 2026 sunpochin.
