# Python Library API (`import sift`)

Sift exposes a domain-neutral Python research API under the `sift` package (while preserving `zscaler_analyzer` as a backwards-compatible alias).

## `sift.analyze_bundle`

```python
from sift import analyze_bundle

result = analyze_bundle(
    "examples/sase_darkwake_bundle",
    product_dir=None,       # None = default endpoint catalog; or path to custom product.yaml folder
    hours=24.0,             # Window anchored to the newest timestamp in the bundle
    redact=True,            # Deterministic PII pseudonymization
    ignore_path=None,       # Optional YAML baseline suppression file
)
```

**Returned dictionary keys:**

- `meta`: `version`, `hours_analyzed`, `log_directory`, `log_files`
- `stats`: `total_findings`, `critical`, `high`, `total_log_lines`
- `findings`: List of finding dicts (`id`, `severity`, `hit_count`, `is_root_cause`, `is_secondary`, `unexplained`, `sleep_time`, `power_context`, `caused_findings`, `timeline`, `sample_lines`)
- `active_edges`: Retained `(cause_id, effect_id)` dependency pairs
- `edge_diagnostics`: Per-edge evaluation records (`status`: `retained` | `rejected_inverted` | `rejected_sleep_to_awake`, `confidence`, `lead_time_s`)
- `power_model`:
  - `clock`: `client_log_clock` (`utc` | `local` | `unverified`), `anchors_utc`, `anchors_local`, `support_ratio`, `median_residual_s`, `max_residual_s`, `drift_ppm`
  - `power`: `suspends`, `suspended_seconds`, `wake_windows`, `run_seconds`, `run_fraction`, `intervals`

## `sift.run_ablation`

```python
from sift import format_ablation_markdown, run_ablation

ablation = run_ablation(
    "examples/linux_systemd_bundle",
    product_dir="examples/linux_systemd_product",
    tolerances=(0.0, 15.0, 30.0, 60.0),
    burst_windows=("30s", "60s", "120s"),
)
print(format_ablation_markdown(ablation))
```

Evaluates five controlled pipeline configurations on identical input lines:

1. `full_sift` — Calibrated clock + power-state sleep isolation + directed causal DAG
2. `no_power_isolation` — Treats sleep/dark-wake matches as active daytime events
3. `uncalibrated_clock` — Disables cross-source UTC/local alignment
4. `flat_no_causal_dag` — Disables dependency correlation (sleep-filtered flat alerting)
5. `naive_stateless_alerts` — Disables both power-state isolation and causal correlation

## `sift.evaluate_corpus`

```python
from sift import evaluate_corpus, format_evaluation_markdown

summary = evaluate_corpus(["regression/synthetic_benchmark_corpus.yaml"])
print(format_evaluation_markdown(summary))
```

Computes detection Precision, Recall, and $F_1$, exact and Top-1 root-cause localization accuracy, clock/sleep calibration accuracy, healthy-baseline false-positive rate, and `[source:index]` LLM citation groundedness.

## `sift.convert_sigma_yaml`

```python
from sift import convert_sigma_yaml

sift_rules_yaml = convert_sigma_yaml(open("sigma_rule.yml", encoding="utf-8").read())
```
