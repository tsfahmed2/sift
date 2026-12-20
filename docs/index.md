# Sift Documentation

**Sift** is an open-source Python library and CLI engine for replaying offline telemetry bundles, calibrating mixed UTC/local log clocks against local device-event databases, isolating unattended sleep/dark-wake activity, and partitioning findings across a directed causal dependency graph.

## Contents

- [Python Library API (`import sift`)](python_api.md) — Programmatic replay, counterfactual ablation, corpus scoring, and Sigma rule translation.
- [Reproducible Research Workflows](research_workflows.md) — Running counterfactual pipeline ablations, labeled benchmark evaluations, SigmaHQ imports, and OpenTelemetry (`OTLP`) traces.
- [Architecture Overview](../ARCHITECTURE.md) — Six-stage replay pipeline, parser contracts, and observability hooks.
- [Detection Authoring Guide](../detections/AUTHORING_GUIDE.md) — Typed temporal DSL (`match`, `burst`, `correlate`, `unresolved`), `enrich` blocks, and static quality gates.

## Quick Example

```python
from sift import analyze_bundle, run_ablation

run = analyze_bundle("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
print("Clock:", run["power_model"]["clock"]["client_log_clock"])          # 'utc'
print("Root causes:", [f["id"] for f in run["findings"] if f["is_root_cause"]])  # ['LNX-NET-002']

ablation = run_ablation("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
print("Alert compression:", ablation["summary"]["alert_compression_ratio"])
```
