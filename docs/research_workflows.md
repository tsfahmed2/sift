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
