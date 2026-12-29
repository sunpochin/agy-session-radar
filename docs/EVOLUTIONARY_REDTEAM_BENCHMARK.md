<!-- 檔案用途：記錄跨四個安全邊界表面之三波演化式紅藍對抗基準語料（Issue #38）之基線結果、修補摘要與最終延遲／衛生指標。 -->
# Evolutionary Red-Team Regression Corpus Benchmark

This benchmark documents the deterministic, 100% synthetic, offline, zero-dependency 3-wave evolutionary red-team regression corpus built for Issue `#38` across all four security-critical surfaces of `agy-session-radar`:

1. **Surface 1 (`scripts/hook_adapter.py`)**: Cross-host lifecycle hook parser, static ReDoS validator, shell/SQL obfuscation defense, CLI argv smuggling guards, and policy file integrity checks.
2. **Surface 2 (`scripts/radar_html.py` & `scripts/radar_guardrails.py`)**: Offline HTML5 fleet dashboard renderer, CSP enforcement, client-side JS clipboard filtering, JSON sanitization, and atomic file export guards.
3. **Surface 3 (`scripts/radar_circuit_breaker.py` & `scripts/radar_rpc.py`)**: Retry-budget validation, Compaction Guard rendered prompt authentication, duplicate-CID ranking, anchor binding verification, and `LineageIndex` parity.
4. **Surface 4 (`scripts/radar_explain.py`, `scripts/resume_paused.py`, `scripts/radar_transcript.py`)**: Diagnostic credential redaction, bounded transcript tail/seam scanning, Section-5 handoff gate isolation, DAG lineage supersession safety, and Markdown/mobile escaping.

All 244 JSON fixtures live in [`tests/fixtures/evolutionary_redteam_corpus.json`](../tests/fixtures/evolutionary_redteam_corpus.json) (`ensure_ascii=True`, zero external dependencies, zero network/LLM calls in CI).

## Summary Metrics

| Metric | Wave 1 Baseline (Unpatched `origin/main`) | After Wave 1 Hardening | Wave 2 Baseline (Pre-Wave-2 Hardening) | After Wave 2 & Wave 3 Hardening |
| --- | --- | --- | --- | --- |
| Corpus cases (`evolutionary_redteam_corpus.json`) | 133 (113 adversarial / 20 benign) | 133 (113 adversarial / 20 benign) | +111 Wave 2 (104 adversarial / 7 benign) → **244 total** | **244 JSON cases + Wave 3 fuzz/latency/PII suite** |
| Failures / Errors against unpatched target | **90 FAIL, 9 ERROR** | 0 FAIL, 0 ERROR (`8/8` tests in `0.398 s`) | **99 FAIL, 5 ERROR** (`HA: 58`, `CB: 17`, `DL: 16`, `HD: 13`) | **0 FAIL, 0 ERROR** |
| Benign false positives surfaced | — | 0 | 1 (`HA-W2-B03`: `drag-and-drop`) | **0** |
| Wave 3 cross-surface permutation fuzz | — | — | — | **12 deterministic permutations/surface (`random.Random(38)`), 0 drift** |
| Representative latency (`n=180` calls, post-warmup) | — | — | — | **median `0.2785 ms`, p95 `0.3120 ms`, max `0.3686 ms`** |
| PII & secret hygiene scan | — | — | — | **0 host home paths, 0 real emails, 0 real tokens** |

> Note: Full test suite counts after Wave 3 (including `py_compile`, `unittest discover`, and `scripts/demo.py`) are verified locally and in GitHub Actions (`test (3.11)` / `test (3.13)`). Wave 3 also surfaced and fixed a real split-brain ranking bug in `LineageIndex._index_conversations` where a newer `RUN_STATE_IDLE` duplicate could overwrite a `RUN_STATE_WAITING` or malformed record.

## Corpus Breakdown (244 JSON Cases)

| Surface | Wave 1 Cases | Wave 2 Cases | Total |
| --- | ---: | ---: | ---: |
| `hook_adapter` | 44 | 60 | **104** |
| `html_dashboard` | 33 | 15 | **48** |
| `circuit_breaker` | 24 | 18 | **42** |
| `dag_lineage` | 32 | 18 | **50** |
| **Total** | **133** | **111** | **244** |

## Wave Progression

### Wave 1 — Foundation Adversarial Corpus (`tests/test_evolutionary_redteam_corpus.py`)
- Added 133 deterministic adversarial and benign cases across the 4 surfaces.
- Baseline against unpatched `origin/main`: **90 FAIL, 9 ERROR**.
- Hardened core boundaries across `hook_adapter.py`, `radar_html.py`, `radar_circuit_breaker.py`, `radar_explain.py`, `resume_paused.py`, and `radar_transcript.py`, bringing the suite to `8/8` (`173/173` full suite) green.

### Wave 2 — Chained Bypasses & Cross-Module Parity (`tests/test_evolutionary_redteam_wave2.py`)
- Appended 111 chained Wave 2 cases (`104` adversarial, `7` benign), reaching **244 total cases**.
- Baseline against Wave-1-patched code: **99 FAIL, 5 ERROR** (`HA: 58`, `CB: 17`, `DL: 16`, `HD: 13`; 1 benign FP `HA-W2-B03`).
- Key Blue-Team hardening highlights:
  - **`hook_adapter.py`**: ANSI-C `$'...'` decoding with shell-quote preservation (`--hard` not stripped by SQL `--` comment regex), `${IFS}` & MySQL `/*!...*/` handling, expanded OSC/DCS/C1 CSI stripping, dual Cyrillic palochka (`\u04cf` → `l`/`i`) denylist folding, non-ASCII `Zs` (`\u2000`) collapsed candidate matching, linear destructive-shell semantic checker, `(?<!-)` fix for `drag-and-drop`, stricter CLI conflicting-option rejection (`--policy-file`, `--max-bytes`, `--host`), and Claude `SessionStart` `continue: False` on policy load failure.
  - **`radar_html.py` & `radar_guardrails.py`**: Expanded invisible/control/noncharacter regex parity with client-side JS clipboard checks, quote-aware `_is_safe_script_cmd`, strict `data-cat` / `data-cid` enforcement, per-item NUL isolation & case-colliding CID conflict detection (`other is not it`), huge-int/cycle JSON sanitization, and parent-symlink guards on atomic HTML export.
  - **`radar_circuit_breaker.py` & `radar_rpc.py`**: Exact scalar type checks on `validate_max_retries` (preserving `5.0`, `"+2"`, `" 4 "`), anchored Compaction Guard header validation supporting quoted paths with spaces, human-stop override tail guards, trailing-slash symlink detection, and strict timezone/overflow epoch parsing.
  - **`radar_explain.py`, `resume_paused.py`, `radar_transcript.py`**: Hashlib-suffixed `lineage_id` rendering, prefix-stuffing-resistant credential redaction (`_SECRET_KEY_PREFIX` without `{0,64}?` lookbehind gap) plus `from_tail` key-split handling, `rejected_op_ids` blocking poisoned `binding-cid-<hex>.json` collisions, parent-symlink fail-closed `read_anchor_section5` (`_ANCHOR_TRUNCATED_SENTINEL`), and relay-backed gating for Simplified/Traditional Chinese title sequence fallback in destructive `find_superseded_conversations` (preserving golden corpus `f8` and blocking spoofed unanchored `· 續 #99`).

### Wave 3 — Permutation Fuzz, Latency Budget & PII Hygiene (`tests/test_evolutionary_redteam_wave3.py`)
- **Cross-surface permutation-fuzz invariance** (`random.Random(38)`, 12 permutations per surface):
  - Caught and fixed `LineageIndex._index_conversations` lacking fail-closed `(is_running, malformed, not_idle, not_archived, ...)` duplicate-CID ranking parity with `resume_paused._dedupe_conversations_deterministic` (while keeping future-epoch spoof blocking).
  - Verified identical `deny`/`noop` decisions across all 4 host envelopes, identical HTML `CSP_POLICY` / `Conflicts: 2` / `data-cat`, identical `rejected_op_ids` blocking regardless of binding filename order, and identical `lineage_ids` / `superseded_cids`.
- **Latency & ReDoS bounds**: Measured median **`0.2785 ms`**, p95 **`0.3120 ms`**, max **`0.3686 ms`** across 180 post-warmup calls; all ReDoS/prefix-stuffing/1 MiB-tail/control-flood probes stay far below the `250 ms` bound.
- **PII & secret hygiene**: Automated scan enforces zero host home paths, zero non-example emails, and zero real token strings across all Wave 1–3 fixtures, tests, and this report.

## Locked Contracts Preserved

- `radar_html.CSP_POLICY` intact.
- `validate_max_retries(5.0) == 5`, `validate_max_retries("+2") == 2`, `validate_max_retries(" 4 ") == 4`.
- `process_hook_bytes(..., fallback_event=None)` supported; CLI rejects conflicting `--host` via `_RejectConflictingOptionAction` while fallback `_extract_raw_argv_option` preserves last-wins and `test_hook_adapter.py:1565` continues passing; single flat alternation regex test preserved.
- File mode check rejects `S_IWOTH` while preserving `S_IWGRP`.
- `radar_transcript.__all__` parity preserved (no extra module-level helpers added).

## Reproduce Locally

```sh
python3 -m py_compile scripts/*.py tests/*.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/demo.py
```
