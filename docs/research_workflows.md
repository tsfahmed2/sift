# Reproducible Research Workflows

## 1. Counterfactual Pipeline Ablation (`sift ablate`)

Quantify how clock calibration, sleep/dark-wake isolation, causal dependency edges, and temporal window parameters change root-cause attribution:

```bash
# Default SASE dark-wake bundle
sift ablate examples/sase_darkwake_bundle

# Palo Alto GlobalProtect client bundle (PanGPS/PanGPA/PanGPHip + Modern Standby)
sift ablate examples/palo_alto_gp_bundle --product palo_alto_gp

# Vendor-neutral Linux systemd + NetworkManager + OpenTelemetry bundle
sift ablate examples/linux_systemd_bundle \
    --product-dir examples/linux_systemd_product \
    --tolerances 0,15,30,60 \
    --burst-windows 10s,30s,60s,120s

# Machine-readable JSON or CSV export
sift ablate examples/linux_systemd_bundle --product linux_systemd --format csv -o ablation.csv
```

## 2. Multi-Domain Ground-Truth Corpus Scoring (`sift evaluate`)

Score rulepacks against labeled incident manifests (including healthy zero-fault baselines):

```bash
sift evaluate regression/synthetic_benchmark_corpus.yaml
sift evaluate regression/synthetic_benchmark_corpus.yaml --format json -o metrics.json
```

## 3. Importing Community Sigma Rules (`sift import-sigma`)

Translate standard Sigma YAML rules (`selection`, `|contains`, `|startswith`, `|endswith`, `|re`, `|all`, `not filter*`, and `timeframe` + `| count() >= K`) into schema-validated Sift DSL rules:

```bash
sift import-sigma my_sigma_rules.yml -o custom_product/detections/sigma_imported.yaml
sift validate --product-dir custom_product
```

## 4. OpenTelemetry (`OTLP`) Log & Span Replay

Sift natively ingests `.otlp.jsonl`, `.otel.jsonl`, `.otlp.json`, and `.otel.json` files—both canonical OTLP `resourceLogs` / `resourceSpans` payloads (converting Unix-nanosecond epochs to UTC timestamps) and flat OpenTelemetry Collector JSONL exports. See `examples/linux_systemd_bundle/rpc_gateway.otlp.jsonl` for a working example.
