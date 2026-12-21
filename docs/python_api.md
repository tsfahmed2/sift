# Python Library API (`import sift`)

Sift exposes a domain-neutral Python research API under the `sift` package (while preserving `zscaler_analyzer` as a backwards-compatible alias). Calling `analyze_bundle`, `run_ablation`, or `evaluate_corpus` with `product_dir=...` uses `scoped_product_context()` so product configuration is restored cleanly even if an exception is raised.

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

`sift.analyze_bundle()` and CLI `--json-output` share a single canonical payload builder (`build_analysis_payload`):

- `meta`: `version`, `hours_analyzed`, `log_directory`, `log_files` (CLI `--json-output` additionally attaches host/report `SystemInfo` fields `generated_at`, `hostname`, `os_version`, `zscaler_version`, and `source_coverage`).
- `signal_quality`: Pre-detection structural readiness (`total_lines`, `text_log_lines`, `snapshot_lines`, `snapshot_only`, `distinct_sources`, `timestamped_text_lines`, `timestamped_snapshot_lines`, `timestamp_parse_ratio` [`None` when `text_log_lines == 0`], `temporal_span_seconds` over `timestamped_text_lines`, `collapsed_record_warnings`, `readiness_reason`, `analyzable`, plus post-calibration `clock_status`).
- `stats`: `total_findings`, `critical`, `high`, `medium`, `low`, `info`, `total_log_lines`, `file_lines`, `syslog_lines`.
- `findings`: List of finding dicts (`id`, `name`, `severity`, `confidence`, `category`, `hit_count`, `first_seen`, `last_seen`, `is_root_cause`, `is_secondary`, `unexplained`, `sleep_time`, `power_context`, `caused_findings`, `timeline`, `sample_lines`, `fixes`, `recovery`).
- `active_edges`: Retained `[cause_id, effect_id]` dependency pairs.
- `edge_diagnostics`: Per-edge evaluation records (`status`: `retained` | `rejected_inverted` | `rejected_sleep_to_awake`, `confidence`: `HIGH` | `MEDIUM` | `LOW` | `UNKNOWN` | `INVERTED` | `SKIPPED`, `lead_time_s`).
- `power_model`:
  - `clock`: `client_log_clock` (`utc` | `local` | `unverified`), `device_utc_offset_minutes`, `anchors_utc`, `anchors_local`, `total_marks`, `support_ratio`, `median_residual_s`, `max_residual_s`, `drift_ppm`
  - `power`: `suspends`, `suspended_seconds`, `wake_windows`, `run_seconds`, `run_fraction`, `intervals`
- `suppressed_findings`, `collection_warnings`, `redacted`.

## `sift.run_ablation`

```python
from sift import format_ablation_markdown, run_ablation

ablation = run_ablation(
    "examples/linux_systemd_bundle",
    product_dir="examples/linux_systemd_product",
    tolerances=(0.0, 15.0, 30.0, 60.0),
    burst_windows=("10s", "30s", "60s", "120s"),
)
print(format_ablation_markdown(ablation))
```

Evaluates five controlled pipeline configurations on identical input lines:

1. `full_sift` — Calibrated clock + power-state sleep isolation + directed dependency graph
2. `no_power_isolation` — Treats sleep/dark-wake matches as active daytime events
3. `uncalibrated_clock` — Retains calibrated sleep annotations while disabling cross-source UTC/local clock-offset normalization
4. `flat_no_causal_dag` — Sleep-filtered flat rule alert count (`counts_are_flat_alerts: true`)
5. `naive_stateless_alerts` — Unfiltered flat rule alert count (`counts_are_flat_alerts: true`)

## `sift.evaluate_corpus`

```python
from sift import evaluate_corpus, format_evaluation_markdown

summary = evaluate_corpus(
    ["regression/synthetic_benchmark_corpus.yaml"],
    allow_missing_bundles=False,   # Strict default: missing or unusable bundles are invalid
)
print(format_evaluation_markdown(summary))
```

- Enforces disjoint case accounting: `cases_requested == cases_passed + cases_failed + cases_invalid + cases_skipped` and `cases_evaluated == cases_passed + cases_failed`, plus `document_errors` for malformed or empty manifests.
- Represents undefined zero-denominator metrics as Python `None` (JSON `null`, Markdown `N/A`), computing $F_1 = 2\,\text{TP} / (2\,\text{TP} + \text{FP} + \text{FN})$ directly in full precision.
- Separates incident localization (`exact_match_accuracy`, `top1_accuracy` via deterministic label-independent severity/breadth/hits/onset/ID ranking, and `any_overlap_accuracy`—migrated from legacy `top1_hit_accuracy`) from `healthy_empty_root_accuracy`.

## `sift.convert_sigma_yaml`

```python
from sift import convert_sigma_yaml

sift_rules_yaml = convert_sigma_yaml(open("sigma_rule.yml", encoding="utf-8").read())
```
