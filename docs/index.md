# Sift Documentation

**Sift** is an open-source Python library and CLI engine for replaying offline telemetry bundles, calibrating mixed UTC/local log clocks against local device-event databases, isolating unattended sleep/dark-wake activity, and partitioning findings across a directed dependency graph.

## Contents

- [Python Library API (`import sift`)](python_api.md) — Programmatic replay, shared JSON schema, counterfactual ablation, corpus scoring, and Sigma rule translation.
- [Reproducible Research Workflows](research_workflows.md) — Running counterfactual pipeline ablations, strict benchmark evaluations, two-stage prefilter benchmarks, Sigma imports, and OpenTelemetry (`OTLP`) traces.
- [Architecture Overview](architecture.md) — Six-stage replay pipeline, pre-detection readiness checks, clock/power-state model, and cycle-safe finding classification.
- [Detection Authoring Guide](authoring_guide.md) — Typed temporal DSL (`match` with `any_of`/`all_of`/`not_any_of`, `burst`, `correlate`, `unresolved`), `enrich` blocks, and static quality gates.

## Quick Example

```python
from sift import analyze_bundle, evaluate_corpus, run_ablation

run = analyze_bundle("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
print("Clock:", run["power_model"]["clock"]["client_log_clock"])          # 'utc'
print("Root causes:", [f["id"] for f in run["findings"] if f["is_root_cause"]])  # ['LNX-NET-002']

ablation = run_ablation("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
print("Alert compression:", ablation["summary"]["alert_compression_ratio"])

metrics = evaluate_corpus(["regression/synthetic_benchmark_corpus.yaml"])
print("F1:", metrics["detection"]["f1"])
```
