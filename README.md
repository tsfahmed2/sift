# Sift

Sift reads a folder of device logs and writes a self-contained HTML report
of what went wrong: findings with evidence, likely root causes, and fixes.
Detections are YAML files, so the engine can be pointed at another product
without code changes.

The detections shipped here are for Zscaler Client Connector, with some
coverage of Cisco Secure Client and of macOS and Windows system logs.

## Requirements

- Python 3.10 or newer
- Install editable/core package: `pip install -e .` (or `pip install -r requirements.txt`; PyYAML is the only required runtime dependency)

## Run

```bash
# analyze an exported log bundle (positional path or --analyze-dir)
sift /path/to/bundle --output report.html
sift analyze /path/to/bundle --redact --markdown summary.md --json-output run.json

# try the included zero-PII synthetic bundles
python3 tools/generate_synthetic_bundle.py --output-dir examples --verify
sift examples/sase_darkwake_bundle --output report.html

# suppress known-benign findings via a baseline file
sift examples/sase_darkwake_bundle --ignore baselines.yaml --summary

# scaffold and test rules for a new product
sift init-product "Edge Gateway"
sift test-rule edge_gateway_product/detections/rules.yaml edge_gateway_product/sample_bundle/edge_gateway.log

# compare / trend / diff / validate / mcp subcommands
sift compare bundle_a.zip bundle_b.zip
sift trend day1.zip day2.zip day3.zip
sift diff fix before.zip after.zip
sift validate --product iot_gateway
sift mcp --allowed-root /path/to/bundles --redact

python3 -m zscaler_analyzer --help
```

The window ends at the newest log line in the bundle, not at the current
time. The exit code is 1 when a CRITICAL finding is present.

Use `--analyze-dir` for a bundle someone sent you. `--log-dir` is for a
machine's live log folder and skips files not modified in the last 24
hours, which is every file of an older bundle.

`sift_gui.py` is a Tk front end for the same analyzer.

## What the report tells you

- **Clock and power state.** Which clock the client logs use, checked
  against the client's own event database, and when the machine was asleep.
  Findings logged during sleep are listed as sleep-cycle findings, not as
  root causes.
- **Investigations.** CRITICAL and HIGH root causes, with the findings each
  one explains.
- **Findings.** Every detection that fired, with matched lines and fixes.

## Model-assisted review

A language model can read a run in two ways. Nothing is sent to a model
unless you start one of them.

```bash
# Sift asks a model and writes report_llm.md next to the report
export ANTHROPIC_API_KEY=...          # or OPENAI_API_KEY, or SIFT_LLM_API_KEY
python3 -m zscaler_analyzer --analyze-dir /path/to/bundle --output report.html \
        --llm-analyze --llm-provider anthropic --llm-model <model-name>

# a local or gateway endpoint that speaks the OpenAI chat-completions API
python3 -m zscaler_analyzer ... --llm-analyze --llm-provider openai \
        --llm-model <model-name> --llm-base-url http://localhost:11434/v1

# an MCP server, so a model client can run Sift and read the results itself
python3 -m zscaler_analyzer.mcp_server --allowed-root /path/to/bundles
```

`--llm-send findings` (the default) lets the model read finding names,
counts, times and affected host names, but no log lines. `--llm-send logs`
also lets it search the collected log lines. **Pass `--redact` to
deterministically pseudonymize usernames, emails, IPs, MACs, tokens, and
local paths** before writing reports or sending data to a model endpoint
(otherwise raw log lines are sent as-is). Prebuilt investigation templates
are available via `--llm-preset {executive,tac,fix-verify}` and MCP
`prompts/list` / `prompts/get`. The MCP server offers log search unless
started with `--no-logs`.

Without `--allowed-root`, the MCP server will analyse any folder its user
can read when the model asks for it. Pass `--allowed-root DIR` to restrict
access to a specific directory (and `--product-dir DIR` to target a custom
product), and run it only with a model client you trust with those files.

The model's answer is a separate file. It is not merged into the report,
and it should be checked against the report: text inside logs can mislead a
model.

## Another product

```bash
# scaffold a new product pack or use a named pack (--product NAME)
sift init-product "My Gateway"
sift analyze /path/to/logs --product-dir /path/to/product --output report.html
sift analyze /path/to/logs --product iot_gateway --output report.html
sift test-rule /path/to/product/detections/rules.yaml /path/to/logs/app.log
```

`/path/to/product` holds `product.yaml`, a `detections/` folder, and
optionally `timeline.yaml`. Custom log timestamp shapes can be declared
directly in `product.yaml` under `timestamp_formats:` (`regex` + `strptime`).
Set `cef_vendor` and `cef_product` in `product.yaml` if you use `--cef-output`.
See `detections/AUTHORING_GUIDE.md` for the detection format and run
`sift validate --product-dir ...` on every change.

Three limits matter for a new product:

- A log line starts a record only if it begins with a timestamp in one of
  these shapes: `2026-04-27 12:44:24`, `2026-04-27T12:44:24Z`,
  `04/27/2026 12:44:24`, `Apr 27 12:44:24`, `[Apr 27 12:44:24]`,
  `12:44:24.123`. Other lines are joined to the line before them. A file in
  another format collapses into a few very long lines.
- Records in any other shape carry no usable time, so the time window and
  the time-based operators (`burst`, `unresolved`, `within`) give wrong
  answers on them. Sift warns in the console and at the top of the report
  when at least half of a log file's lines carry a time of day but were
  joined this way.
- Findings that come from event databases and crash reports are not limited
  by the time window.

## Logs and detections from other people

- A report contains log lines and the full local path of each source file.
  Treat a report like the logs it came from.
- Detection files are YAML read with a safe loader, but their regular
  expressions run without a time limit. Read a detection file from someone
  else before using it.
- Zip and tar input is unpacked into a temporary folder; entries that point
  outside it (and symlinks) are skipped. Extraction enforces file-count and
  decompressed-size caps (2 GiB / 10,000 files for ZIP bundles; 512 MiB for
  rotated `.log.zip` and `sysdiagnose` `.tar.gz` archives).

## Tests

```bash
python3 -m zscaler_analyzer --validate-detections
PYTHONPATH=. python3 -m pytest tests/ -q
```

## Known limits

- Findings that come from untimed event databases and crash reports are
  badged as `Snapshot / Untimed` when a time window is active.
- The Python package is named `zscaler_analyzer` for import compatibility.
- More in `ARCHITECTURE.md`, `CHANGELOG.md`, and `CONTRIBUTING.md`.
