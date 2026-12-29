<!-- 檔案用途：說明 JSON 驅動之 6 態分類器與接力血緣黃金回歸測試語料庫架構、Schema 規範、8 大邊界家族與新增案例流程。 -->
# Classifier Golden Regression Corpus

Antigravity Session Radar enforces a strict two-sided safety invariant:

1. **Zero unsafe auto-resumes**: Never blindly resume or overwrite conversations parked at human decision points (`BLOCKED_GATE`, `WAITING_USER`), already finished (`DONE`), or actively executing/tearing down (`RUNNING` / `RUN_STATE_CANCELLING`).
2. **Zero missed recoveries or false archivals**: Never drop genuine `PAUSED_UNSTARTED`, `PAUSED_INTERRUPTED`, or `PAUSED_PENDING_RELAY` sessions, and never archive reactivated parent conversations or active forks sharing a `lineage:<id>` chain.

To let maintainers and contributors add regression cases without writing boilerplate temporary-directory setup code, `tests/fixtures/classifier_golden_corpus.json` and `tests/test_golden_corpus.py` provide a **zero-dependency, JSON-driven golden regression harness**.

---

## Corpus Files

| File | Responsibility |
| --- | --- |
| `tests/fixtures/classifier_golden_corpus.json` | Declarative synthetic test cases (`>= 40` cases, currently **51 cases**) organized across 8 edge-case families. |
| `tests/test_golden_corpus.py` | Pure Python 3.9+ stdlib schema validator, synthetic-data hygiene auditor, and `unittest` execution harness exercising `inspect_transcript()`, `classify_leaf_session()`, `audit_sessions()`, `select_targets()`, `find_superseded_conversations()`, and `build_effective_continue_prompt()`. |

---

## The 8 Edge-Case Families

Every case belongs to one of 8 canonical `families`:

| # | Family ID | Edge Cases & Invariants Covered |
| --- | --- | --- |
| 1 | `fenced_and_inline_code` | Closed backtick/tilde code fences, 4-space indented CommonMark code blocks, fail-closed unclosed fences, info-string gate smuggling, and ASCII `### Done` inline-code documentation notes vs. live status blockers. |
| 2 | `bilingual_questions_vs_summaries` | Bilingual Traditional Chinese + English `Option A/B` / `方案 A/B` prompts, trailing bold/bracket-wrapped question marks (`**...?**`, `「...？」`), URLs with `?` query parameters, mid-body rhetorical questions, and `### Done` historical merge quotes vs. partial-merge live gates. |
| 3 | `negated_continue_fix_and_gates` | Negated gate phrases (`無需確認`, `遠低於 3 輪上限`, `backoff for quota exceeded` vs. live `quota exceeded`), negated bilingual `continue-fix` prompts (`不要繼續修`, multi-line `Do NOT:\n- continue fixing`), and positive idioms (`Don't forget to 繼續修`). |
| 4 | `mid_turn_empty_and_cancelling` | Mid-turn `TOOL_RESULT` interruptions, `PLANNER_RESPONSE` with `CANCELLED` status or whitespace-only content, `USER_INPUT`-only unstarted transcripts, incomplete `.operations/cid-*.json` handoffs (`PAUSED_PENDING_RELAY`), and `RUN_STATE_CANCELLING` active teardown protection. |
| 5 | `section5_idle_anchor_overrides` | Idle handoff children (`planner_count == 0`) overridden by Compaction Guard Section-5 notes (`BLOCKED_GATE`, `WAITING_USER`, `100% complete` -> `DONE`), negated completion (`Not 100% complete yet`), immutable `snapshot_path` priority over mutable `anchor_path`, and `### 5. files changed` count-subheading immunity. |
| 6 | `unicode_bidi_zwsp_and_quotes` | Zero-width (`U+200B`, `U+2060`, `U+200D`), Bidi isolates/overrides (`U+2066`, `U+2069`, `U+202E`), CGJ (`U+034F`), Cyrillic/accent homoglyphs (`NFKD -> Mn strip -> NFKC -> homoglyph map`), pre-NFKC fullwidth fences (`｀｀｀`), ASCII backspace (`\x08`), and quoted user mentions (`「繼續修 PR」`). |
| 7 | `reactivation_boundary_epochs` | Supersession and archival boundary around `eff_ts = max(relay.created_at, child.last_user_epoch)` including parent follow-up superseded by newer child activity, exact `+10.0s` grace boundary (`<= eff_ts + 10.0`), `+11.0s` user reactivation protection, future clock-skew fail-closed (`> now + 300s`), and archived-child protection. |
| 8 | `active_fork_lineage_protection` | Shared `lineage:<id>` sibling collapse to highest-sequence tip while protecting `RUN_STATE_RUNNING` forks, `RUN_STATE_CANCELLING` forks, reactivated older sibling forks (`> eff_tip_ts + 10.0`), subagent `parentConversationId` exclusion from tip competition, and `AnchorLineageStore` `seq` + `· 續/续 #N` title fallback. |

---

## JSON Schema Reference (`schema_version: 1`)

### 1. Single-Session Leaf Mode (`"mode": "leaf"`)

Used for Families 1–6. Materializes an isolated `transcript.jsonl` and optional Compaction Guard `.relays/` / `.bindings/` / `.operations/` tree inside `tempfile.TemporaryDirectory()`, then cross-checks `classify_leaf_session()`, `audit_sessions()`, and `select_targets()`.

```json
{
  "id": "f3_negated_zh_continue_fix_prompt",
  "family": "negated_continue_fix_and_gates",
  "mode": "leaf",
  "description": "Negated Chinese prompt ('不要繼續修') on a BLOCKED_GATE session must not inject the cross-vendor continue-fix policy.",
  "transcript": {
    "events": [
      {
        "type": "PLANNER_RESPONSE",
        "status": "DONE",
        "model": "gemini-3.1-pro",
        "content": "目前已達 3 輪審查上限，待擁有者核准下一步。"
      }
    ]
  },
  "expected": {
    "category": "BLOCKED_GATE",
    "auto_resumable": false,
    "continue_prompt_check": {
      "prompt": "不要繼續修，只回報目前 PR 的測試狀態",
      "expected_positive_intent": false,
      "expected_cross_vendor_attached": false
    }
  }
}
```

### 2. Multi-Session Lineage Fleet Mode (`"mode": "fleet"`)

Used for Families 7–8 (and any multi-conversation interaction). Materializes multiple conversations, transcripts, and relays against a deterministic `now_iso` clock and asserts both `audit_sessions()` active leaf classification and `find_superseded_conversations()` archival candidates.

```json
{
  "id": "f7_past_plus_10s_boundary_reactivated_parent_protected",
  "family": "reactivation_boundary_epochs",
  "mode": "fleet",
  "description": "Parent user input at max(relay.created_at, child.last_user_epoch) + 11.0s exceeds the 10s grace window and protects the reactivated parent from archival.",
  "now_iso": "2026-12-28T12:00:00Z",
  "conversations": [
    {
      "id": "parent-704",
      "metadata": { "projectId": "proj-7", "createTime": "2026-12-28T09:00:00Z" },
      "state": { "runState": "RUN_STATE_IDLE", "updateTime": "2026-12-28T10:10:15Z" }
    },
    {
      "id": "child-704",
      "metadata": { "projectId": "proj-7", "createTime": "2026-12-28T10:00:00Z" },
      "state": { "runState": "RUN_STATE_IDLE", "updateTime": "2026-12-28T10:10:05Z" }
    }
  ],
  "transcripts": {
    "parent-704": [
      { "type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-28T10:10:11Z", "content": "Returned to parent after +11s" },
      { "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Running diagnostic tool in reactivated parent." },
      { "type": "TOOL_RESULT", "status": "DONE", "content": "mid-turn tool output in reactivated parent" }
    ],
    "child-704": [
      { "type": "USER_INPUT", "source": "USER_EXPLICIT", "created_at": "2026-12-28T10:10:00Z", "content": "Child active at 10:10:00Z" },
      { "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Child finished." }
    ]
  },
  "anchors": {
    "relays": [
      { "source_cid": "parent-704", "spawned_cid": "child-704", "created_at_iso": "2026-12-28T10:00:00Z" }
    ]
  },
  "expected": {
    "active_categories": {
      "parent-704": "PAUSED_INTERRUPTED",
      "child-704": "DONE"
    },
    "superseded_skipped": 0,
    "superseded_cids": []
  }
}
```

---

## Strict Schema & Synthetic-Data Hygiene Rules

`validate_golden_corpus()` in `tests/test_golden_corpus.py` fails closed on every test run if any fixture violates repository hygiene:

- **Unique, slugified case IDs and safe synthetic CIDs**: Every `id` must match `^[a-z0-9][a-z0-9_-]{3,63}$` with zero duplicates, and every conversation/relay/operation ID must match `^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$` without `..` (blocking `os.path.join` traversal out of `TemporaryDirectory()`).
- **Strict key allowlists and strict JSON loading**: Duplicate JSON keys, non-finite constants (`NaN`/`Infinity`), invalid `run_state`/`runState` or ISO timestamps, and unknown JSON fields (e.g., a misspelled `"expect"` or `"transcripts"` in `"leaf"` mode) raise `ValueError` immediately rather than silently passing.
- **Synthetic paths only (`/tmp` and `/example`)**: Any absolute host path outside `/tmp` or `/example` (including macOS/Linux/Windows user home paths, `//` multi-slash paths, `../` relative traversals, bracketed/CJK-punctuated paths, `~/` shortcuts, `.gemini` / `.antigravity-anchors` references, case-insensitive `file://` / `file://localhost/` URIs, percent-encoded `%2e%2e` segments, and `/tmp/..` traversal bypasses) is rejected. `workspace_path` must be a non-empty string inside `/tmp` or `/example`.
- **No real conversation UUIDs or tokens**: Canonical 36-character hex UUIDs (`8-4-4-4-12`) and credential/token prefixes are rejected so real `.jsonl` transcripts are never accidentally committed.

---

## Adding a Regression Case & Verifying Locally

1. Append a new synthetic `"leaf"` or `"fleet"` case under the matching `family` in `tests/fixtures/classifier_golden_corpus.json`.
2. Run the full zero-dependency verification suite from the repository root:

```sh
python3 -m py_compile scripts/*.py tests/*.py
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/demo.py
```
