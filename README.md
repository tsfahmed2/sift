# Sift

Sift reads a folder or archive (`.zip`, `.tar.gz`, `.tgz`, `.tar`) of device
logs and writes a self-contained HTML report of what went wrong: findings with
evidence, likely root causes, and fixes. Detections are YAML files, so the
engine can be pointed at another product without code changes.

The default rulepack covers Zscaler Client Connector, Cisco Secure Client, and
macOS / Windows system logs, and built-in `--product` packs ship for **Palo
Alto GlobalProtect** (`--product palo_alto_gp` / `--product globalprotect`),
**Linux `systemd` + `NetworkManager` + OpenTelemetry** (`--product linux_systemd`),
and **Edge IoT Gateways** (`--product iot_gateway`).

## Install

Requires **Python 3.10 or newer** (tested on Python 3.10–3.14). `PyYAML` is the only required runtime dependency.

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1

# Core CLI, GUI, and MCP entry points (sift, sift-gui, sift-mcp)
pip install -e .

# Or install with all optional extras (Jinja2, python-evtx, psutil, cryptography, certifi) and pytest
pip install -e ".[all,dev]"
```

Optional extras can also be installed individually: `html` (`Jinja2`), `traces` (`python-evtx`), `diagnostics` (`psutil`), `crypto` (`cryptography`), `zia` (`certifi`), `docs` (`mkdocs`), and `dev` (`pytest`).

## Run

```bash
# analyze an exported log folder or archive (.zip / .tar.gz / .tgz)
sift /path/to/bundle.zip --output report.html
sift analyze /path/to/bundle --redact --markdown summary.md --json-output run.json

# launch the Tkinter desktop GUI (analyzer + rule editor/debugger)
sift-gui                           # or: python3 sift_gui.py

# try the included zero-PII synthetic bundles
python3 tools/generate_synthetic_bundle.py --output-dir examples --verify
sift examples/sase_darkwake_bundle --output report.html

# suppress known-benign findings via a baseline file
sift examples/sase_darkwake_bundle --ignore baselines.yaml --summary

# scaffold and test rules for a new product
sift init-product "Edge Gateway"
sift test-rule edge_gateway_product/detections/rules.yaml edge_gateway_product/sample_bundle/edge_gateway.log

# compare / trend / diff / validate / mcp / research subcommands
sift compare bundle_a.zip bundle_b.zip
sift trend day1.zip day2.zip day3.zip
sift diff fix before.zip after.zip
sift analyze GlobalProtectLogs.tgz --product palo_alto_gp --output gp_report.html
sift ablate examples/palo_alto_gp_bundle --product globalprotect
sift ablate examples/linux_systemd_bundle --product linux_systemd
sift evaluate regression/synthetic_benchmark_corpus.yaml
sift import-sigma rule.yml -o custom_product/detections/sigma.yaml
sift validate --product palo_alto_gp
sift validate --product linux_systemd
sift mcp --allowed-root /path/to/bundles --redact

python3 -m sift --help
```

### Python research API (`import sift`)

```python
from sift import analyze_bundle, evaluate_corpus, run_ablation

run = analyze_bundle("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
print(run["power_model"]["clock"]["client_log_clock"])            # 'utc'
print([f["id"] for f in run["findings"] if f["is_root_cause"]])   # ['LNX-NET-002']

ablation = run_ablation("examples/sase_darkwake_bundle")
print(ablation["summary"])
```

The window ends at the newest log line in the bundle, not at the current
time. The exit code is 1 when a CRITICAL finding is present.

Use `--analyze-dir` (or pass a positional path) for a bundle someone sent you.
`--log-dir` is for a machine's live log folder and skips files not modified in
the last 24 hours, which is every file of an older bundle.

## Build standalone binaries

`build.sh` (macOS / Linux) and `build.bat` (Windows) compile standalone CLI or
GUI executables using **Nuitka** (preferred if installed) or **PyInstaller**,
bundling `detections/*.yaml`, `product.yaml`, `timeline.yaml`,
`gap_exclusions.yaml`, and HTML templates automatically.

```bash
# Install a compiler inside your virtual environment first
pip install pyinstaller            # or: pip install nuitka
pip install -e ".[html]"           # build scripts bundle Jinja2 templates
```

**macOS / Linux (`./build.sh` or `bash build.sh`):**
```bash
./build.sh                         # single-file CLI binary (./sift or ./dist/sift)
bash build.sh                      # portable fallback if executable bit is stripped
./build.sh --gui                   # single-file GUI binary (includes --cli mode)
./build.sh --gui --app             # macOS Sift.app bundle (Nuitka)
./build.sh --pyinstaller --onedir  # folder distribution with editable YAMLs
```

**Windows (`build.bat`):**
```bat
build.bat                          REM single-file CLI executable (sift.exe / dist\sift.exe)
build.bat --gui                    REM single-file GUI executable (sift_gui.exe)
build.bat --pyinstaller --onedir   REM folder distribution with editable YAMLs
```

You can also invoke PyInstaller directly with the Checked-in spec files:
`pyinstaller zscaler_analyzer.spec` (CLI) or `pyinstaller sift_gui.spec` (GUI).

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
sift analyze /path/to/GlobalProtectLogs.tgz --product palo_alto_gp --output gp_report.html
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

- A log line starts a record only if it begins with a recognized timestamp
  shape (such as `2026-04-27 12:44:24`, `2026-04-27T12:44:24Z`,
  `2026/04/27 12:44:24`, `04/27/2026 12:44:24`, `Apr 27 12:44:24`,
  `[Apr 27 12:44:24]`, `<134>Apr 27 12:44:24`, `(P123-T456) ... 04/27/26 12:44:24`,
  `12:44:24.123`) or a custom `timestamp_formats:` entry in `product.yaml`.
  Other lines are joined to the line before them. A file in an unrecognized
  format collapses into a few very long lines.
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
  decompressed-size caps (2 GiB / 10,000 files for `.zip` and `.tar*` bundles;
  512 MiB for rotated `.log.zip`, `_log.zip`, `.log.gz`, and `sysdiagnose`
  `.tar.gz` archives).

## Tests

```bash
python3 -m zscaler_analyzer --validate-detections
python3 tools/audit_detection_patterns.py --min 1 --quiet
python3 experiments/run_sensor_grid.py --verify
python3 experiments/run_prefilter_benchmark.py --lines 5000 --verify
python3 -m sift evaluate regression/synthetic_benchmark_corpus.yaml
python3 -m pytest tests/ -q
```

## Known limits

- Findings that come from untimed event databases and crash reports are
  badged as `Snapshot / Untimed` when a time window is active.
- The Python package is named `zscaler_analyzer` for import compatibility.
- More in `ARCHITECTURE.md`, `CHANGELOG.md`, and `CONTRIBUTING.md`.
