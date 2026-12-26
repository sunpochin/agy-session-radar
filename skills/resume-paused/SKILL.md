---
name: resume-paused
description: >-
  Deterministically scan and resume paused, unstarted, or mid-work interrupted
  Antigravity sessions in under 1 second without multi-turn transcript hunting.
  Use whenever the user asks to check unfinished/paused/idle sessions, resume
  all paused conversations, or continue stalled handoffs across projects.
---

# Resume Paused Sessions (Fast Deterministic Scanner & Dispatcher)

Do **not** manually loop over `ListConversations`, `transcript.jsonl`, or
`~/.antigravity-anchors` across multiple LLM turns. Run the bundled
deterministic scanner script so discovery finishes in **1 tool call (< 0.5 s)**
and stays well under any 8 KB output cutoff.

Resolve the script path (supports both plugin and standalone skill installs):

```bash
# 保留既有本機目錄 agy-session-radar，確保升級後已安裝的 plugin hook 仍能解析同一支腳本。
RADAR_PY="${HOME}/.gemini/config/plugins/agy-session-radar/scripts/resume_paused.py"
[ -f "$RADAR_PY" ] || RADAR_PY="${HOME}/.gemini/config/skills/resume-paused/scripts/resume_paused.py"
```

## Step 1: Sub-second deterministic scan (Read-Only)

Run `resume_paused.py` with `--scan`:

```bash
python3 "$RADAR_PY" --scan
```

If a terminal sandbox blocks loopback HTTP (`SANDBOX_BLOCKED` / `SERVICE_OFFLINE`
/ connection refused on `127.0.0.1`), retry the exact same command outside the
sandbox.

The scanner automatically:
1. Queries `ConversationService/ListConversations` over loopback only (with
   strict IP loopback validation and HTTP redirect blocking).
2. Collapses superseded parent sessions using both `Compaction Guard`
   (`.relays` / `.bindings`, when installed) and native `resumed-from:<cid>` /
   `lineage:<id>` conversation tags, unless a user sent a newer message in the
   parent.
3. Classifies every active leaf session within `--max-age-hours` (default `72`):
   - `PAUSED_UNSTARTED`: Created or handed off (`--mode idle`), never executed.
   - `PAUSED_INTERRUPTED`: Stopped mid-turn (tool result / error / empty reply
     at tail without a final `PLANNER_RESPONSE:DONE`).
   - `PAUSED_PENDING_RELAY`: Interrupted `Compaction Guard` relay transaction.
   - `WAITING_USER` / `BLOCKED_GATE`: Stopped on a user question, choice prompt,
     or safety/review gate (protected from blind auto-resume by default).
   - `RUNNING` / `DONE`: Active or cleanly delivered.

## Step 2: Parallel resume dispatch

- **Resume all safe auto-resumable sessions (`PAUSED_*`) in parallel**:
  ```bash
  python3 "$RADAR_PY" --resume
  ```
- **Resume specific session(s) by 8-char prefix or full ID** (also works for
  `WAITING_USER` sessions once the user gives a decision via `--prompt`):
  ```bash
  python3 "$RADAR_PY" --resume --cid <id-prefix> --prompt "<user decision or continuation instruction>"
  ```
- **Resuming `BLOCKED_GATE` with explicit user authorization**:
  <!-- 保持 BLOCKED_GATE 預設不自動喚醒；PR 審查、跨廠商複審與降級規範以 sunpochin/reviewlatch 為單一真相來源，避免多處維護漂移。 -->
  `BLOCKED_GATE` sessions remain protected from blind bulk `--resume`. Only when
  the user explicitly instructs **"繼續修"** (continue fixing) on a specific
  `BLOCKED_GATE` session, dispatch with
  `--cid <id-prefix> --cross-vendor-review --prompt "<user instruction>"`
  (positive, unnegated continue-fix wording in `--prompt` auto-attaches the
  script's opt-in continuation hint). Follow
  [`sunpochin/reviewlatch`](https://github.com/sunpochin/reviewlatch) as the
  Single Source of Truth for PR delivery gates, cross-vendor re-review, and
  quota-fallback rules.
- **Preview payloads without creating conversations**: add `--dry-run`.
- **Archive all superseded `IDLE` parent conversations in bulk**:
  ```bash
  python3 "$RADAR_PY" --archive-superseded
  ```
  *(Note: `--resume` and the `Stop` / `SessionStart` hook in `hooks.json`
  automatically archive replaced `IDLE` parent sessions once the successor
  conversation exists.)*

Report each newly spawned continuation using clickable
`[<title>](conversation://<spawned-id>)` links, and list any `BLOCKED_GATE` or
`WAITING_USER` sessions separately so the user can decide on them explicitly.
