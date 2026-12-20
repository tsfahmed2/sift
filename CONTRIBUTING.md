# Contributing to Sift

Thank you for your interest in contributing to **Sift**. Sift is designed as a product-agnostic cross-layer diagnostics and measurement engine, so contributions are welcome across core engine operators, file-format parsers, declarative detection rulepacks, and alternate product schemas (`--product-dir`).

## Development Setup

Sift requires **Python 3.10 or newer** (tested across Python 3.10–3.14).

```bash
git clone https://github.com/tsfahmed2/sift.git
cd sift
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[all,dev]"
```

Run an end-to-end check using the bundled synthetic fixtures (or regenerate them via `tools/generate_synthetic_bundle.py`):

```bash
python3 tools/generate_synthetic_bundle.py --output-dir examples --verify
sift --analyze-dir examples/sase_darkwake_bundle --output /tmp/demo_report.html
```

## Reporting Bugs and Performance Issues

When opening a GitHub issue:

1. **Sanitize telemetry first:** Never attach raw enterprise bundles containing employee usernames, internal hostnames, private endpoints, or API keys. Replace sensitive identifiers with generic placeholders before sharing snippets.
2. **Include environment details:** State your OS, Python version, Sift version (`3.8.1+`), and CLI flags used.
3. **For slow runs or high memory usage:** Run with `--diagnostic /tmp/sift_diag` and share `summary.txt`, `phase_log*.txt`, and the top entries from `tracemalloc_top*.txt` (after verifying no sensitive paths appear in `source_stats*.csv`).

## Ways to Contribute

### 1. Authoring or Tightening Detections (`detections/*.yaml`)

Read `detections/AUTHORING_GUIDE.md` before writing a new rule. All detections must follow three rules:

- **Use the typed `detect:` DSL:** Every rule uses `match`, `burst`, `correlate`, or `unresolved` (plus optional `enrich:` blocks).
- **Keep rules enterprise-independent:** Do not hardcode organization domains, internal IP ranges, or site-specific hostnames. Public cloud suffixes and standard protocol tokens are fine.
- **Avoid matching healthy state:** Do not match configuration dumps, neutral progress messages, or negative-phrasing debug lines in `detect.match`. Move contextual counters into `enrich.aggregate` or `enrich.counters`, and wire upstream/downstream relationships into `detections/cause_effects.yaml`.

### 2. Retargeting Sift to Another Product (`--product-dir`)

No core Python changes are needed to support a new client ecosystem:

1. Create a folder containing a `product.yaml` (log globs, process names, `skip_substrings`, and optional `power_state` SQLite ledger schema) and a `detections/` directory (`*.yaml` rules + `cause_effects.yaml`).
2. Validate your rulepack with `sift --product-dir /path/to/product --validate-detections`.

### 3. Adding File-Format Parsers

New binary or OS trace parsers belong in `zscaler_analyzer/trace_parsers.py` or `zscaler_analyzer/client_os_parsers.py`:

- **Unified output contract:** Any parser path that populates structured protocol fields (e.g., `dns_queries`, `tls_handshakes`, `duration_sec`) must also populate `result.events` and `result.provider_counts`. End every new parser unit test in `tests/test_trace_parsers.py` with `assert_unified_output_present(result, parser_name="...")`.
- **Empty-input safety & archive hygiene:** Zero-byte or empty inputs must return an empty `TraceAnalysis` without synthesizing placeholder events, and any archive extractor must reject `../` and absolute member paths.

## Mandatory Quality Gates

Run all verification checks locally before opening a pull request:

```bash
# 1. DSL schema compiler & cause-effect reference check
python3 -m zscaler_analyzer --validate-detections

# 2. Static anti-false-positive & ReDoS pattern linter
python3 tools/audit_detection_patterns.py --min 1 --quiet

# 3. Synthetic benchmarks & end-to-end bundle verification
python3 experiments/run_sensor_grid.py --verify
python3 tools/generate_synthetic_bundle.py --output-dir examples --verify

# 4. Automated test suite
python3 -m pytest tests/ -v
```

New detections are expected to introduce zero new `CRITICAL`/`HIGH` warnings in `tools/audit_detection_patterns.py` and include at least one positive and one healthy-state negative test case.

## AI Usage Disclosure for Contributors

In alignment with the Journal of Open Source Software (JOSS) AI usage policy, if you use generative AI tools (such as Claude Code, GitHub Copilot, ChatGPT, or Gemini) to draft code, detection patterns, tests, or documentation, note the tool and scope of assistance in your pull request description and confirm that you manually reviewed and tested all changes against the quality gates above.

## License

By contributing to Sift, you agree that your contributions will be licensed under the repository's `LICENSE`.
