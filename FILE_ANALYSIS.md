# PATHFINDER — Per-File Analysis (read-only audit, 2026-12-21)

Project: Slither plugin that adds SMT-based path feasibility (Z3) + 5 "PPT" protection suppressors + cross-contract analysis to reentrancy detection, with an 8-config ablation harness over the ScBench Reentrancy subset.

## Whole-project architecture

```
Ablation scripts (run_vuln_reentrancy.py, run_nonvuln_reentrancy.py)
   │  1 task per (file × config) → task_id
   ▼
Celery worker (pathfinder/celery_app.py, redis://localhost:6379)
   │  task: pathfinder/tasks.py::run_slither
   ▼
slither --detect pathfinder  (solc auto-switched per file)
   │  plugin: pathfinder/detector.py (PathFinderDetector)
   ▼
PATHFINDER_JSON lines on stderr (SAT/UNKNOWN findings)
   │
   ▼
Results CSVs (ablation_*_results.csv)
   │
   ▼
Evaluator (evaluate_ablation.py finding-level, evaluate_contract_level.py contract-level)
   │
   ▼
generate_per_contract_csv.py → per_contract_results.csv → bootstrap_mcnemar.py / exact_mcnemar.py / error_analysis.py
   │
   ▼
generate_comparison.py (plots), dashboard/HTML (docs)
```

---

## Core package: `pathfinder/`

### `pathfinder/__init__.py` (5 lines)
Plugin entry point. `make_plugin()` returns `[PathFinderDetector], []` — a list of SLither detectors and a list of printers (empty). The `slither_analyzer.plugin` entry point in `setup.py` wires `pathfinder = pathfinder:make_plugin`, so `slither --detect pathfinder` loads it.

### `pathfinder/celery_app.py` (18 lines)
Defines the Celery app (`pathfinder`) with broker `PATHFINDER_REDIS_BROKER` (default redis://localhost:6379/0), backend `PATHFINDER_REDIS_BACKEND` (default .../1), `worker_concurrency=4`, `task_acks_late=True`, `worker_prefetch_multiplier=1`, soft/hard time limits 240s/300s. The `import pathfinder.tasks` at the bottom is required so the worker registers the task.

### `pathfinder/config.py` (96 lines)
Shared configuration for ablation runs.

- `get_dataset_dir()` → `PATHFINDER_DATASET_DIR` or `./Solidity`.
- `get_labels_path()` → `PATHFINDER_LABELS_PATH` or a **hardcoded default** `/mnt/data/sc-developer-study-1/Empirical Evaluation of Security Analyzers/Tools_Labels/Reentrancy_labels.csv` (missing on this machine — the label set must be passed explicitly).
- `get_solidity_dir()` → `dataset_dir` if it ends in `Solidity`, else `dataset_dir / "Solidity"`.
- `CONFIGS` dict — the 8-config ablation matrix: `z3_only` (Z3 only), `z3_ppt` (+all 5 suppressors, no XCFG), `full` (+XCFG), `full_no_{mutex,auth,init,cei,inherit}` (each suppressed one, everything else on). All read **unprefixed** keys (`Z3`, `PPT_*`, `XCFG`) — matching the detector.
- `extract_addr(fname)` → regex-extracts the 40-hex `0x...` address from a filename, lower-cased.
- `load_vuln_addrs()` / `load_nonvuln_addrs()` → parse labels CSV (`contract_address` column) → set of addresses with label==1 / label==0.
- `get_vuln_files(limit)` → globs `Reentrancy*1*.sol`, filters by vuln set, truncates.
- `get_nonvuln_files(limit)` → same for `Reentrancy*0*.sol`.

### `pathfinder/detector.py` (665 lines) — the heart of the project
`PathFinderDetector(AbstractDetector)`, ARGUMENT="pathfinder", HIGH impact / MEDIUM confidence.

**Config (`_detect`):** reads unprefixed env vars (`Z3`, `PPT_MUTEX`, `PPT_AUTH`, `PPT_INIT`, `PPT_CEI`, `PPT_INHERIT`, `XCFG`, `Z3_TIMEOUT_MS`) — defaults all-1, timeout 5000ms. Prints a DEBUG line to stderr every run. Builds the call graph once, then iterates contracts/functions (skips unimplemented, skips constructors).

**Main loop (`_analyze_function`):** for every implemented function, finds `(call_node, later_node)` pairs where `call_node` contains a `LowLevelCall`/`HighLevelCall` and `later_node` writes state. Applies the 5 suppressors (checked per pair, though they only depend on the call node). If Z3 on: collects dominator-based path constraints, runs Z3, prints a `PATHFINDER_JSON:` line to stderr with file/contract/function/config/z3_result/sat_finding/unknown_finding/detail, and appends a finding only when SAT (plus, if XCFG on, cross-contract analysis). UNKNOWN → abstain. UNSAT → negative. Z3 off → reports everything as "Z3 disabled" finding (conservative).

**Suppressors** (inlined per pair, order: mutex → auth → init → CEI; later pairs after a `continue` are skipped entirely):
- **Mutex** (`_has_mutex_protection`): named modifier (`nonreentrant`/`reentrancyguard`/`lock`/`mutex`), manual lock (bool set true before call AND false after), or guard inside a modifier body (nested flattened to depth 3).
- **Auth** (`_has_auth_protection`): named auth modifier (`onlyowner`, `onlyrole`, ...), auth check inside a modifier body, or inline `msg.sender` comparison/require before the call.
- **Init** (`_has_init_protection`): named init modifier (`initializer`, ...), or bool state var set true before call + tested (bang/comparison/require) before call.
- **CEI** (`_has_cei_protection`): the same state variable is **assigned** before the call as in the state-write node after the call (a mere comparison does not count as CEI).
- **Inherit** (`_has_inherit...`): implemented via `_modifier_body_has_guard` / `_modifier_defines_lock` / `_modifier_has_nested_guard` — a guard inside the modifier the function uses, or a nested modifier guard.

**Path constraints (`_collect_path_conditions`):** uses the CFG dominators of the external-call node; collects `require(...)` arguments and `Binary` comparisons (`COMPARISON_OPS`: >, >=, <, <=, ==) from nodes dominating (and equal to) the call node. These are constraints guaranteed to hold before the call → conservative. Converted via `_expr_to_z3`/`_operand_to_z3` (bool literal → BoolVal, integer → IntVal, address → BitVec(160), default → Int) — note the constraint set can miss constraints from non-dominating nodes (only-if design).

**Cross-contract (`_cross_contract_analysis`):** called only when the single-contract finding is SAT (or Z3 off) and XCFG on. Walks the prebuilt call graph edges for the (contract, function); resolves target contract/function, checks the target callback has a state-write node, combines caller + target constraints, runs Z3 → SAT → findings; UNKNOWN → abstain.

**Z3 (`_check_z3`):** Solver with `timeout = Z3_TIMEOUT_MS`, adds constraints, returns SAT / UNSAT / UNKNOWN.

**Known quirks** (not bugs, but notable):
- `_analyze_function` emits one JSON record per `(call_node, later_node)` pair, so one function can produce many rows — that's intentional for per-finding accounting (contract-level eval collapses to OR).
- Suppressors are checked inside the `later_node` loop — redundant work, but correct.
- `_cross_contract_analysis` reads `contract.source_mapping.filename_absolute` while `_analyze_function` uses `source_mapping.filename.absolute` — inconsistent API access (likely wrong in at least one code path).
- DEBUG stderr line is unconditional.
- `_resolve_external_call` falls back to receive/fallback resolution via LowLevelCall destination-type inspection — best-effort, and often yields `unknown-external`.
- The CEI heuristic only fires if the *same* state var is plain-assigned before the call (e.g. `balances[msg.sender] = 0`) — a "zero before call" pattern is OK, but a read-before-call + write-after-call (true CEI where effects are done) is not detected; README claims "Zeroing before call IS CEI".

### `pathfinder/tasks.py` (193 lines)
`run_slither` Celery task: builds env, sets `Z3_TIMEOUT_MS`, resolves slc path (detect pragma from first 4000 chars → `_resolve_solc_path` → `_solc_binary` in solc-select artifacts; `_ensure_installed` with a file-lock at `/tmp/solc_select.lock` if missing), runs `slither <file> --detect pathfinder [--solc <path>]`, parses output.

- `_parse_findings`: prefers structured `PATHFINDER_JSON:` lines (sat_finding / unknown_finding); falls back to legacy human-readable `Reentrancy (single-contract...)` / `Reentrancy (cross-contract...)` line parsing. SAT → finding, UNKNOWN → separate unknown_finding row.
- `run_slither` returns `{file, config, status, findings, sat_count, unknown_count, raw_stdout}` (status is `ok` / `compile_error` / `timeout`).
- `_resolve_solc_path`: simplistic — uses the highest *installed* version from `solc-select list --installed`, unfiltered by pragma (README/config note this is a known limitation).

---

## Root-level runners (ablation drivers)

All share one pattern: dispatch `run_slither` per (file × config) via Celery, collect results, write a CSV (one row per finding, plus one empty-finding row per job with no findings). Retry logic: two attempts per job (`job.get(timeout=180)`).

### `run_vuln_reentrancy.py` (95 lines) — **the primary driver**
`main(limit)`: loads vuln files from `pathfinder.config` (label=1), dispatches `len(files) × 8 configs` tasks, writes `ablation_vuln_reentrancy_results.csv`.

### `run_nonvuln_reentrancy.py` (94 lines) — **primary driver, non-vuln half**
Identical to the above but for label=0 files, writes `ablation_nonvuln_reentrancy_results.csv`. Nearly a copy-paste duplicate — the two should be unified into one script with a `--split` switch.

### `run_reentrancy_ablation.py` (96 lines) — **older/dev artifact**
Same structure but globs ALL `Reentrancy*.sol` (no labels filtering), default `limit=50`, writes `ablation_reentrancy_results.csv`. Used for early experiments; superseded by the two above.

### `ablation_producer.py` (180 lines) — **older/dev artifact**
Requires `PATHFINDER_DATASET_DIR` (errors out without it); dispatches over all `*.sol` files (no label split); duplicated CONFIGS dict (same 8); writes `ablation_results.csv`. Superseded; kept for provenance.

### `run_slither_baseline.py` (86 lines) — vanilla-Slither baseline
Runs `slither <file> --detect reentrancy` on the same 95 vuln + 30 non-vuln files, parses lines containing "Reentrancy" + ("external call" or "reentrancy"), writes `slither_baseline_results.csv`.

### `run_baseline_slither.py` (58 lines) — vanilla-Slither on the test set
Reads `ablation_test.csv` for contract addrs, runs `slither <file> --detect reentrancy-eth reentrancy-no-eth` (note: this passes **two** detector names — Slither accepts multiple) on the 62 test-set contracts, writes `baseline_slither_test.csv`. Duplicate analysis paths vs the script above (legacy vs current).

---

## Evaluation / analysis scripts

### `evaluate_ablation.py` (115 lines)
Finding-level evaluation. Loads `ablation_combined_fixed.csv` (or `--input`), joins on address → ground truth, pred = `sat_finding` (UNKNOWN → abstain and excluded from rate calc), computes TP/FP/TN/FN + precision/recall/F1/specificity per config. Prints overall + ground-truth distribution. NOTE: NOT contract-level; README cautions the finding-level metrics inflate TP/FP (~10.7x).

### `evaluate_contract_level.py` (120 lines)
Contract-level evaluation (the PRIMARY metrics). Groups by address → config; pred = **any** of its findings has sat_finding=True. Same config loop for metrics; lists FN/FP contract sets; writes `*_contract_level.csv` next to the input.

### `generate_per_contract_csv.py` (126 lines)
Merges vuln + non-vuln CSVs, joins labels (missing → gt_label = -1), parses `suppressor_fired` (substring match on detail text) and `raw_verdict` (TIMEOUT/COMPILE_ERROR/ERROR/FINDING/NO_FINDING), computes final verdict (TP/FP/TN/FN/UNKNOWN/*_NO_GT). Writes `per_contract_results.csv`. 

**Subtle inconsistency:** its `FINDING` verdict is based on presence of a **detail** string (i.e. any finding row, including UNKNOWN abstentions) rather than `sat_finding`. That means unknown-finding rows are counted as "findings" here — unlike `evaluate_ablation.py` which correctly gates on `sat_finding`.

### `generate_comparison.py` (122 lines)
Matplotlib comparison plots (precision-vs-recall scatter with F1 contours; F1 bar chart) comparing PATHFINDER configs vs prior work. **All numbers are hardcoded** (e.g., full 0.899 F1=0.922 retracted values; prior work cited as "ScBench NDSS'25" — the README's correction notice says ScBench is Abdelaziz et al., MSR 2026). Not regenerable from live data; needs updating or removal.

### `bootstrap_mcnemar.py` (157 lines)
Bootstrap 95% CIs for precision/recall/F1 (10,000 resamples, **no RNG seed**), plus McNemar's test with continuity correction (`scipy.stats.chi2_contingency` fallback hack: `if hasattr(chi2_contingency, 'cdf') ... else scipy.stats.chi2.sf`). Baseline = `full_no_cei` (and z3_only vs z3_ppt, full vs full_no_cei). Reads `per_contract_results.csv`.

### `exact_mcnemar.py` (85 lines)
Exact McNemar via `scipy.stats.binomtest`. Several comparisons are **hardcoded** (a_only=6, b_only=0; a_only=5, etc.) — not computed from current data; only the last comparison (full_no_auth vs z3_only, on non-vuln addresses) is derived. **Stale relative to the corrected results.**

### `error_analysis.py` (58 lines)
Reads `per_contract_results.csv`; finds contracts that are FN under `full` but TP under `full_no_cei` (the 19 CEI-FN contracts); prints per-contract detail for `full`, `full_no_cei`, `z3_only`. Read-only.

### `find_unknown_suppression.py` (48 lines)
Diffs `z3_only` FPs vs `full_no_auth` FPs (AUTH suppression) and vs `full` FPs (all suppressors) — identifies the 6th unidentified suppression. Read-only.

### `debug_csv.py` (58 lines) / `debug_full_vs_z3ppt.py` (61 lines)
Ad-hoc debug/inspection scripts (row counts, dtype, status counts, verdict diffs, type counts). Historical/dev — not production code.

---

## Tests

### `test_suppressors.py` (98 lines) — unit tests (suppressor behavior)
Runs `slither test_contracts/suppressor_unit_tests.sol --detect pathfinder` over 7 configs (z3_only, mutex_on, auth_on, init_on, cei_on, inherit_on, all_on), asserts each expected contract.function is/isn't flagged. 

**Bug:** it sets env vars as `PATHFINDER_{k}` (e.g. `PATHFINDER_Z3`) — but the detector reads **unprefixed** `Z3`/`PPT_*`. So all runs happen with the detector's default (all suppressors on) and the configs are silently ignored. Same bug in `test_intra_suppressors.py`. This is the actual root cause behind the "config env var" mismatch noted in the README's correction notice, but the test harness was never updated.

### `test_intra_suppressors.py` (97 lines) — unit tests (intra-function patterns)
Same structure, tests `intra_suppressor_tests.sol` (mutex-manual, CEI-proper, TP_vulnerable). Same PATHFINDER_ prefix bug. Exit code 0 on all-pass, else 1.

### Test contract files (`test_contracts/`)
- `reentrancy_test.sol` (183 lines) — 9 contracts: VulnerableBank (classic reentrancy), SafeBank (CEI — write-before-call), UnsafeButImpossibleBank (CONTRADICTION — require(amount>0) then require(amount==0) → Z3 UNSAT), ProtectedBank (nonReentrant modifier), OwnerProtectedBank (onlyOwner), InlineAuthBank, InitGuardedBank (manual initialized check), CEIGuardedBank (require + write-before-call pattern), InheritedGuardBank (nested modifier), Token + Pool (cross-contract via plain `transfer`).
- `suppressor_unit_tests.sol` (120 lines) — synthetic unit tests: MutexTest (nonReentrant), AuthTest (onlyOwner), InitTest (initializer), CEITest (write-before-call), InheritTest (nested modifier), VulnerableTest (no protection).
- `intra_suppressor_tests.sol` (117 lines) — FP_MutexManual (manual lock), FP_CEIProper (same var written before+after call), FP_AuthInline, FP_InitInline, FP_InheritLock, TP_Vulnerable.
- `fp_suppressor_tests.sol` (107 lines) — FP_MutexLike, FP_AuthLike (weak auth in body), FP_InitLike (weak init check), FP_CEILike (write of **different** var before call — should NOT be suppressed by CEI), TP_Vulnerable.

---

## Data, docs, dashboard

- `Solidity/` — **653 ScBench contracts** (Reentrancy*/IntegerOU*/Suicide*), ~185 Reentrancy contracts (95 vuln `*1*` + 90 non-vuln `*0*`). Data, not code. Sample: `Reentrancy*1*0x01f8c4e3...sol` — PERSONAL_BANK with Collect() calling `msg.sender.call` then writing balances (classic reentrancy).
- `sc-developer-study-1/` — full ScBench replication package (Abdelaziz et al., MSR 2026): `.sol` sources + labels CSV + survey data. `Reentrancy_labels.csv` has columns: contract_address, label, confuzzius, mythril-0.24.7, osiris, oyente, slither-0.10.4, dlvaL, dlva.
- `contract data/` — 138 MB zip of the full dataset (gitignored), not used by the scripts (the used subset is `Solidity/`).
- `README.md` (302 lines) — project overview, correction notice (2025-11-23), config matrix, results, architecture, env vars. The "2025-11-23 correction notice" explicitly retracts old results/citations (ScBench citation corrected to Abdelaziz MSR 2026; dataset size 185 not 995; precision/recall F1 retract).
- `RESULTS_SUMMARY.md` (80 lines) — the corrected, primary numbers (test set: contract-level F1=0.880, 5 configs tied; Slither baseline F1=0.000), plus dev-set finding-level table and caveats.
- `dashboard/PATHFINDER_DASHBOARD.html` — static dark-themed results dashboard (tiles, pipeline diagram, tables).
- `PROGRESS.html` — static project-progress page (milestones + progress bar).
- `.gitignore` — excludes `.venv/`, `__pycache__/`, `*.csv`, `*.log`, `dump.rdb`, `contract data/`, `.env`.
- `setup.py` — installs `slither-pathfinder` with entry point `slither_analyzer.plugin`.
- `dump.rdb` — Redis dump artifact (should be deleted/gitignored).
- `.superpowers/` — session artifacts (brainstorm). `slither_pathfinder.egg-info/` — packaging metadata. `__pycache__/` — compiled bytecode.

---

## Cross-cutting observations & issues

1. **Env var contract inconsistency.** README's correction notice documents the detector reading unprefixed `Z3`/`PPT_*`. However, `test_suppressors.py` and `test_intra_suppressors.py` set `PATHFINDER_{k}` — mismatch, so the unit tests silently run with default settings. `ablation_producer.py` and `run_reentrancy_ablation.py` also duplicate the CONFIGS dict by hand; `run_vuln_reentrancy.py`/`run_nonvuln_reentrancy.py` correctly import from `pathfinder.config`.
2. **Runner duplication.** `run_vuln_reentrancy.py` ≈ `run_nonvuln_reentrancy.py` ≈ `run_reentrancy_ablation.py` ≈ `ablation_producer.py` — four near-copies of the same dispatch/collect/CSV logic. One parameterized script would remove ~150 lines of drift risk.
3. **Stale hardcoded results.** `generate_comparison.py` (F1=0.922, full=0.875) and `exact_mcnemar.py` (hardcoded a_only/b_only) predate the correction notice and retract/supersede the current numbers. Regenerate from live CSVs or remove.
4. **Contract-vs-finding evaluation mismatch.** `evaluate_ablation.py` is finding-level (README flags the 10.7x inflation); `evaluate_contract_level.py` is the primary metric and agrees with RESULTS_SUMMARY. Fine — but both should be run/labeled clearly; the README/RESULTS do this correctly.
5. **`generate_per_contract_csv.py` verdict logic** counts UNKNOWN findings as "FINDING" (presence of detail) rather than gating on `sat_finding`, inconsistent with `evaluate_ablation.py`. Currently harmless (0% abstain on test set), but would misclassify abstained rows in future datasets.
6. **solc auto-switching** picks the highest installed version regardless of pragma — a limitation acknowledged in README. `_ensure_installed` only installs the first pragma version found, not the matching one.
7. **`tasks.py` uses `slither` on PATH** (`shutil.which`) with a fallback to `.venv/bin/slither` — README documents this. Redis must be running at localhost:6379 (hardcoded default).
8. **Unused imports** in detector (`Binary`, `BODY`, unused `sys` duplicate) — minor.
9. **`_cross_contract_analysis`** — path `filename_absolute` vs `filename.absolute` inconsistent; also XCFG was 0 findings in the final results, so this path is untested in practice.
10. **`debug_csv.py` / `find_unknown_suppression.py` / `debug_full_vs_z3ppt.py`** are one-off analysis scripts — keep as-is; do not build on them.

## Execution status (as documented by the README, not verified here)
- Detector works: VulnerableBank.withdraw → SAT with constraint `balances >= amount` (~16ms).
- Dataset path: hardcoded default `/mnt/data/...` is missing; labels must be passed via `PATHFINDER_LABELS_PATH`.
- 3 FNs (SafeBank/solc 0.6.0, ArbitraryCaller/solc 0.5.16, BountyHunt/modifier-after-call) — per RESULTS_SUMMARY, the first two need specific solc versions, the third is now detected.
