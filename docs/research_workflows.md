# Reproducible Research Workflows

## 1. Counterfactual Pipeline Ablation (`sift ablate`)

Quantify how clock calibration, sleep/dark-wake isolation, directed dependency edges, and temporal window parameters change root-cause attribution:

```bash
# Default SASE dark-wake bundle
sift ablate examples/sase_darkwake_bundle

# Palo Alto GlobalProtect client bundle (PanGPS/PanGPA/PanGPHip + Modern Standby)
sift ablate examples/palo_alto_gp_bundle --product globalprotect --format csv -o gp.csv

# Vendor-neutral Linux systemd + NetworkManager + OpenTelemetry bundle
sift ablate examples/linux_systemd_bundle \
    --product linux_systemd \
    --tolerances 0,15,30,60 \
    --burst-windows 10s,30s,60s,120s \
    --format json -o linux_ablation.json
```

## 2. Multi-Domain Ground-Truth Corpus Scoring (`sift evaluate`)

Score rulepacks against labeled incident manifests (including healthy zero-fault controls). Strict mode (default) fails nonzero on missing or unusable bundles, malformed manifests, contradictory labels, or zero evaluated cases; `--allow-missing-bundles` permits skipping absent optional bundles while still requiring at least one evaluated case:

```bash
sift evaluate regression/synthetic_benchmark_corpus.yaml
sift evaluate regression/synthetic_benchmark_corpus.yaml --format json -o metrics.json
```

## 3. Two-Stage Prefilter & Equivalence Benchmark (`experiments/run_prefilter_benchmark.py`)

Measure candidate pruning across basename source bucketing and `re._parser` AST literal anchors, and verify exact per-rule equivalence (fired IDs, hit counts, recovery states, and matched line identities) against an unprefiltered reference run:

```bash
# Fast 5,000-line CI verification
python3 experiments/run_prefilter_benchmark.py --lines 5000 --verify --json-out fast.json

# Full 50,000-line benchmark + empirical figure regeneration
python3 experiments/run_prefilter_benchmark.py --lines 50000 --verify --json-out full.json
python3 experiments/generate_empirical_figure.py --verify-determinism
```

## 4. Importing Community Sigma Rules (`sift import-sigma`)

`sift import-sigma` parses single-event Sigma Boolean `condition` expressions into an explicit AST (`not` > `and` > `or`, parentheses, `1 of <pattern|them>`, `all of <pattern|them>`) and lowers them into schema-validated Sift DSL rules (`any_of`, `all_of`, `not_any_of`, and `burst` for `| count() >= N` or `| count() > N` with `timeframe`). Negation is taken strictly from `not` in the expression—never inferred from `filter*` selection names. Unsupported modifiers (e.g., `cidr`, `base64*`, `windash`, `expand`), null checks, `near`, or `by <field>` grouped aggregations fail atomically with an actionable error and nonzero exit status:

```bash
sift import-sigma my_sigma_rules.yml -o custom_product/detections/sigma_imported.yaml
sift validate --product-dir custom_product
```

## 5. OpenTelemetry (`OTLP`) Log & Span Replay

Sift natively ingests `.otlp.jsonl`, `.otel.jsonl`, `.otlp.json`, and `.otel.json` files—both canonical OTLP `resourceLogs` / `resourceSpans` payloads (converting Unix-nanosecond epochs to UTC timestamps) and flat OpenTelemetry Collector JSONL exports. See `examples/linux_systemd_bundle/rpc_gateway.otlp.jsonl` for a working example.

## 6. Reference-vs-Candidate Replay Comparison (`experiments/run_replay_comparison.py`)

Compare a pinned, clean reference checkout (`d182de939a98f34fe598631908b4c30e258b384c`) against a candidate checkout in isolated subprocesses across all nine archived decision policies (`early`, `literal`, `window`, `repeat`, `g00`, `g10`, `g01`, `g11`, `guard`), emitting portable predictions and paired diffs by incident, rule ID, edge decision, and review status:

```bash
# Built-in suite (6 stock bundles + 15 wake-boundary and clock-probe controls)
python3 -B experiments/run_replay_comparison.py \
    --reference ../sift-reference \
    --candidate . \
    --suite all \
    --out ../replay_suite_01 \
    --require-identical

# Single bundle replay
python3 -B experiments/run_replay_comparison.py \
    --reference ../sift-reference \
    --candidate . \
    --bundle ../sift-reference/examples/sase_darkwake_bundle \
    --episode-id SASE01 \
    --out ../replay_single_01

# Blind directory of episode subdirectories with frozen mapping
python3 -B experiments/run_replay_comparison.py \
    --reference ../sift-reference \
    --candidate . \
    --episodes-dir ../blind_episodes \
    --product default \
    --mapping experiments/mappings/default_map.csv \
    --out ../replay_episodes_01
```

## 7. Product Coverage & Reachability Audit (`experiments/pack_coverage.py`)

Audit runtime rule partition roles (`cause`, `effect_only`, `unexplained`, `other_candidate`), required log sources, unpaired standalone detections, and per-class root reachability across all four packs (`default`, `globalprotect`, `linux`, `iot`) using the reviewed mappings in `experiments/mappings/`:

```bash
# Audit all four packs and emit coverage CSVs + Markdown summary
python3 -B experiments/pack_coverage.py audit-all --out ../pack_coverage_01

# Freeze a validated rule-to-class lock JSON for a specific pack
python3 -B experiments/pack_coverage.py freeze \
    --pack globalprotect \
    --mapping experiments/mappings/globalprotect_map.csv \
    --out ../gp_frozen_lock.json
```

## 8. Opt-In Clock Ambiguity & Fragile Edge Audit (`experiments/audit_clocks.py`)

Inspect per-source timing provenance, deduplicated distinct-transition ledger votes, ambiguity-preserving edge classifications (`definitely_retained`, `definitely_inverted`, `ambiguous`, `untimed`), and offline independent reference markers without altering default Sift outputs:

```bash
# Audit a single bundle with opt-in clock & edge diagnostics
python3 -B experiments/audit_clocks.py bundle \
    --bundle examples/sase_darkwake_bundle \
    --out ../sase_clock_audit.json

# Replay the 11-encoding clock probe showing changed-candidate vs wrong-interval cases
python3 -B experiments/audit_clocks.py clock-probe --out ../clock_probe_audit_01

# Evaluate held-out independent UTC reference markers outside prediction
python3 -B experiments/audit_clocks.py markers \
    --markers ../held_out_markers.csv \
    --out ../marker_evaluation_01
```

## 9. Opt-In Conservative Post-Resume Wake Review (`experiments/evaluate_wake_policy.py`)

Evaluate post-wake candidate suppression with per-run `WakeReviewConfig` thresholds (`wake_review=True` on `sift.analyze_bundle()`), keeping unmodified `stock_g11` and prototype `old_guard` intact while separating confirmed persisting roots (`promote_persisting_root`) from review-only escalations (`escalate_review_only`) and uncorroborated lone early hits (`indeterminate_lone_early`):

```bash
# Inspect candidate hit shares, awake persistence, and recovery evidence on a bundle
python3 -B experiments/evaluate_wake_policy.py bundle \
    --bundle examples/sase_darkwake_bundle \
    --out ../sase_wake_review.json

# Compare stock g11, old guard, and conservative policy on disjoint development and 1,152-case challenge suites
python3 -B experiments/evaluate_wake_policy.py compare-suites --out ../wake_policy_suites_01
```

## 10. Supervised Physical-Device Pilot Workflow (`experiments/pilot_workflow.py`)

Prepare, rehearse, review, and export single-episode blind bundles for a supervised physical-device pilot without automated OS sleep/wake, clock edits, or live network reconfiguration (see [pilot_operator_guide.md](pilot_operator_guide.md) for macOS/Windows read-only instructions, restoration steps, stop conditions, and hardware-only checks):

```bash
# Generate a 1-device, 1-day, seed-210126 8-cell plan outside the repository
python3 -B experiments/pilot_workflow.py plan \
    --devices 1 --days 1 --seed 210126 --pack default \
    --out ../pilot_block01

# Validate external private lab config, log basenames, ordinal order, and output collisions
python3 -B experiments/pilot_workflow.py preflight \
    --config ../lab_config.json \
    --schedule-dir ../pilot_block01 \
    --episode E004 \
    --out ../pilot_block01/private_evidence/E004

# Run labeled local loopback + mocked-OS-collector rehearsal (simulated: true, physical_trials: 0)
python3 -B experiments/pilot_workflow.py rehearse --out ../pilot_rehearsal_01

# Review independent probe receipts, external route/resolver/service confirmations, and landmarks
python3 -B experiments/pilot_workflow.py review \
    --vault ../pilot_block01/private_evidence/E004 \
    --receipts ../direct01.jsonl ../tunnel01.jsonl \
    --actual-os-resume-utc 2026-12-21T15:30:02+00:00 \
    --grace 15 \
    --confirm-route --confirm-resolver --confirm-service --confirm-power resume \
    --out ../pilot_block01/private_evidence/E004_review.json

# Preview allowlisted blind bundle export before copying files
python3 -B experiments/pilot_workflow.py export-blind \
    --vault ../pilot_block01/private_evidence/E004 \
    --blind-root ../pilot_block01/blind \
    --preview
```

## 11. Independent Diagnostic Baseline Comparator (`experiments/independent_baseline.py`)

Run a frozen, stdlib-only plain-text log baseline (`FROZEN_BASELINE_SPEC_V1`, format `iso_client_text_log_v1`) completely outside the Sift import path (`--block-sift-imports`), and compare its operational predictions (`dns`, `tunnel`, `NONE`, `abstained`, `unsupported`) against Sift under both shared log-only evidence and full ledger-inclusive bundles:

```bash
# Inspect frozen baseline parameters, vocabulary rules, and SHA-256 spec digest
python3 -B experiments/independent_baseline.py --block-sift-imports spec

# Predict operational classes for a blind episodes directory with Sift imports actively blocked
python3 -B experiments/independent_baseline.py --block-sift-imports predict-dir \
    --episodes-dir ../pilot_block01/blind \
    --out ../baseline_pred_01

# Run paired regime comparison (shared_logs_only vs full_bundle_with_ledger) on synthetic rehearsal + stock packs
python3 -B experiments/compare_independent_baseline.py synthetic-rehearsal \
    --out ../baseline_comparison_01
```

## 12. Label Validation, Enrollment Accounting & Paired Outcomes (`experiments/score_paired_study.py`)

Record pre-reconciliation reviewer agreement, lock blind candidate + independent-baseline predictions against a frozen rule-to-class lock, retain all exclusions/deviations/unsupported targets in an enrollment table, collapse duplicated variants into single acquisition clusters, and compute device-clustered paired summaries without bootstrapping zero losses into zero-risk claims:

```bash
# 1. Record reviewer agreement before reconciliation
python3 -B experiments/score_paired_study.py agree \
    --plan-dir ../pilot_block01 \
    --out ../pilot_agreement_01

# 2. Lock blind predictions (9 stock methods + conservative_wake_policy + independent_baseline)
python3 -B experiments/score_paired_study.py lock-predictions \
    --episodes-dir ../pilot_block01/blind \
    --lock ../default_frozen_lock.json \
    --out ../pilot_locked_pred_01

# 3. Validate digests/labels and compute paired benefit, harm, LODO sensitivity, and Markdown report
python3 -B experiments/score_paired_study.py score \
    --schedule ../pilot_block01/private_operator/operator.csv \
    --schedule-json ../pilot_block01/private_operator/schedule.json \
    --reviewer1 ../pilot_block01/reviewers/reviewer1.csv \
    --reviewer2 ../pilot_block01/reviewers/reviewer2.csv \
    --labels ../pilot_block01/reviewers/adjudicated.csv \
    --lock ../default_frozen_lock.json \
    --pred ../pilot_locked_pred_01 \
    --out ../pilot_scored_01

# 4. Run the explicitly labeled 96-row 4-device synthetic rehearsal
python3 -B experiments/score_paired_study.py synthetic-rehearsal-96 \
    --out ../synthetic_rehearsal_96_01
```
