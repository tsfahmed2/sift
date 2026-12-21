# Sift — Architecture

*Last refreshed: 2026-12-20 — Sift v3.8.1 (286 DSL detections, 482 cause-effect pairs).*

Sift is a log-bundle diagnostics engine. You hand it a folder of
device logs and trace artifacts; it produces a single self-contained
HTML report that explains what's broken, why, and what state the
device was in. This document explains how it's built — the pipeline,
the layers, the file boundaries, and where to plug in new behavior.

If you're new to Sift, skim §1 (mental model) and §3 (one bundle's
life through the system). If you're extending it, jump to §6
(extension points). If you're debugging, jump to §7
(observability and diagnostics).

---

## 1. Mental model

Sift takes a **diagnostic bundle** (a folder of `.log`, `.log.zip`,
`.evtx`, `.csv`, `.txt`, `.pcap`, `.etl`, `.cab`, `.snapshot`,
`.diag`, `.logarchive` files) and produces a **forensic HTML report**
answering three questions:

1. *What's broken?* — flagged via **findings**.
2. *Why?* — surfaced as **investigations** with cause-effect chains.
3. *What state was the device in?* — captured in **timelines** and
   the **network-state snapshot**.

The pipeline is six phases. Each phase is a pure transformation from
a clearly-typed input to a clearly-typed output:

```
[ bundle folder ]   ─╮                                                  ┌──────────┐
                     │                                                  │   HTML   │
   .log / .log.zip   │ phase 1     phase 2     phase 3     phase 4      │  report  │
   .evtx (binary)    ┼──> Collect ──> Detect ──> Enrich ──> Correlate ──┼─> Render │
   .csv (Get-WinEvt) │   (lines+    (DSL       (counters,    (cause-    │          │
   .txt (DART/PSBlk) │   trace      engine)    stats,        effect     │  +sidecar│
   .pcap / .etl      │   events)               aggregates)   graph)     │   .js    │
                     │                                                  │  files   │
                     ╯                                                  └──────────┘
```

Each phase has a clean input/output contract. The phase boundaries
are where you reach for the diagnostic tooling (§7) when something
goes wrong.

---

## 2. Layers

### 2.1 Parser layer — `trace_parsers.py`, `client_os_parsers.py`, `loaders.py`

The parser layer turns raw bytes into structured events. Sift
recognizes:

| Format | Parser | Output |
|---|---|---|
| `.log` / `.log.zip` / `.snapshot` / `.diag` | `LogCollector` | `(source_path, line)` tuples |
| `.evtx` (binary Windows event log) | `parse_evtx` (python-evtx; chunk-aware string fallback) | `TraceEvent` objects |
| `.csv` exported by `Get-WinEvent` | `parse_winevent_csv` | `TraceEvent` |
| `.txt` Cisco DART export | `parse_evtx_text_export` | `TraceEvent` |
| `.txt` PowerShell `Name : Value` snapshot | `parse_psblock_text` | `TraceEvent` |
| `.txt` (other) | falls through to log-line scanner | line tuples |
| `.pcap` / `.pcapng` / `.cap` | `parse_pcap` (tshark with binary fallback) | `TraceEvent` |
| `.etl` (Windows ETW) | `parse_etl` | `TraceEvent` |
| `.cab` (DART archives) | `parse_cab` (extracts and recurses) | mixed |
| client OS formats | `client_os_parsers` (`parse_plist`, `parse_har`, `parse_ips_or_crash`, `parse_reg`, `parse_wer`, `parse_sysdiagnose`, `parse_dmp`, `parse_nettrace`, `parse_tracev3`) | `TraceEvent` |

**Two universal contracts every parser branch must satisfy:**

1. **Structured + unified output stay in sync.** If a parser branch produces structured fields (`dns_queries`, `tcp_connections`, `tls_handshakes`, non-zero `duration_sec`, populated `trace_start`), it must also populate the unified `result.events` list and `result.provider_counts` dict. The report's "Events" and "Providers" cards read from those unified fields. Parsers that bypass them (the tshark and python-evtx branches did, before 2026-04-29) silently produce reports that show analysis succeeded but events=0.

2. **Empty input must not synthesize fake output.** A 0-byte file or a parse that produced no records must return a clean empty TraceAnalysis. Bridges and summary builders must guard with "if any data, then bridge".

The contract is enforced at runtime via `assert_unified_output_present`
in `tests/test_trace_parsers.py` — every parser test ends with that
assertion.

**Content-sniffing dispatcher** (`_parse_txt_dispatch`): `.txt` files
can be DART exports, PowerShell snapshots, or unrelated text. The
dispatcher reads the first 8 KB and routes accordingly.

### 2.2 Collection layer — `collectors.py`, `decoders.py`

`LogCollector` walks the bundle folder, applies file-type sniffing
plus decompression, and produces `(source_path, line)` tuples in
`self.lines`. Knows about:

- Compressed log archives (`.log.zip`, `_log.zip`) — streamed via `io.TextIOWrapper`, no whole-archive materialization.
- macOS `.logarchive` bundles.
- SQLite databases (decoded with column-to-text formatting).
- Common syslog rotation patterns.
- Time-window filtering (`--hours N`, `--time-start`, `--time-end`).

**Dedupe.** Two layers prevent the same content from being processed
twice:

1. *Realpath dedupe* — catches symlinks pointing at the same file.
2. *Content-key dedupe* — `(basename, size, int(mtime))` catches sibling-directory copies (`X/` and `X copy/`) that realpath can't see, because they're physically distinct files with identical contents.

The content-key dedupe was added 2026-04-29 after a field bundle
showed identical `ZSATunnel*.log.zip` archives being parsed twice —
44 sibling copies were being skipped on a real bundle after the fix.

**Output is a flat list of `(source, line)` tuples regardless of input
format.** The detection layer doesn't know whether a line came from a
compressed `.log.zip` or a flat `.txt`.

### 2.3 Detection layer — `analysis.py` + `detection_dsl/`

All 286 default detections (plus the built-in Palo Alto GlobalProtect [12],
Linux/OpenTelemetry [10], and Edge IoT [3] product packs) use the DSL engine.
The legacy regex-scanner path was removed once migration was complete; the
validator requires every detection to have a `detect:` block.

**The DSL engine** (`detection_dsl/engine.py`) provides four operators
under `detect:`:

| Operator | Purpose |
|---|---|
| `match` | Boolean regex predicate (`pattern`, `any_of`, `all_of` same-event conjunction, `not_any_of` veto) with optional source filter, capture extraction, and `where:` predicate. |
| `burst` | Sliding-window threshold check, with optional `dedupe_within`, `group_by`. |
| `correlate` | Temporal or `presence_gate` join of `left` and `right` matches via `where:` + `within:` (with cardinality guardrail). |
| `unresolved` | Trigger pattern with no matching recovery pattern within window. |

**Plus seven `enrich:` post-processing operators** (`counters`, `extract_first`,
`extract_each`, `aggregate`, `state_machine`, `collect_unique`, `rate`, `stats`)
that turn raw matches into structured panels in the report.

**Where-clause language** (`detection_dsl/expression.py`): a tiny
pure-expression language. Operators: comparison, logical, arithmetic,
`in` / `not in`, `matches /regex/`. Literals: int, float, string,
duration, list. Field references via dotted paths (`left.iface`,
`right.metric`). Recursive-descent parser, no external deps.

**Schema validator + linter** (`detection_dsl/schema.py` +
`__main__.py`): 35+ specific error codes (`DSL001`–`DSL134`). Available as
`python -m zscaler_analyzer.detection_dsl <file>` with `--json`,
`--quiet`, `--strict` flags.

**Structural readiness (`compute_signal_quality`):** Measured right after
collection and time-window filtering (before detection). Computes
`timestamp_parse_ratio` strictly over eligible text rows (tracking snapshots
separately via `snapshot_lines` and `snapshot_only`) so corrupt or untimed
text bundles warn during exploratory analysis and fail fast during formal
`sift evaluate` runs.

**Performance envelope.** The scanner buckets events by source basename and
extracts mandatory literal-substring anchors via `re._parser` AST inspection
(`281/286` default rules armed; conservatively disabled whenever any
disjunctive branch lacks a `>=4`-character mandatory literal).

### 2.4 Finding shape — `findings.py::Finding`

```
Finding
├── id, name, severity, category, description, fixes  (from detection YAML)
├── matched_lines: List[(source_path, line)]
├── _source_lines: Dict[source, List[line]]    # for evidence_window context
├── timeline: IssueTimeline                     # parsed timestamps
├── evidence: Dict                              # YAML evidence block
├── verification: Dict                          # YAML verification commands
├── _dsl_enrich_data: Dict                      # DSL engine output (counters, stats, ...)
└── methods:
    ├── evidence_window()                       # cluster-aware time-windowed lines
    ├── evidence_html()                         # related findings + cross-source snippets
    ├── verification_html()                     # platform-specific cmd panels
    └── *_summary_html()                        # legacy Python extractor outputs
```

`evidence_window(window_seconds=N, max_lines=M)` is the canonical way
to pull surrounding context for a finding's matches; the report uses
it both for inline evidence panels and the lazy-loaded "Browse
evidence" side panel.

### 2.4a Clock and power state — `power_model.py`

Runs between detection and correlation. It answers two questions the
rest of the pipeline cannot:

1. **Which clock are the client logs written in?** The logs label every
   line with the device's UTC offset, but the time in front of the label
   may be UTC. `calibrate` checks sleep/wake notifications in the logs
   against same-kind events in the client's event database (Unix epochs)
   within an inclusive `ANCHOR_TOLERANCE_S = 5` s window and reports
   `utc`, `local`, or `unverified` (requiring strict `> 5x` dominance
   when offset is nonzero, plus reporting residuals and diagnostic OLS
   `drift_ppm` across `>=2` anchors spanning `>=600 s`). Raw log
   timestamps are never rewritten or drift-corrected.
2. **When was the machine asleep?** `PowerTimeline` holds the suspend
   intervals (merging gaps `<= INTERVAL_MERGE_GAP_S = 5` s and importing
   ledger-only intervals only when the clock is verified) and the wake
   windows inside them (excluding activity starting within
   `PRE_WAKE_GUARD_S = 5` s before full wake). `annotate_findings` sets
   `power_context` on each finding and `sleep_time = True` when at least
   `SLEEP_SHARE = 0.9` (90%, retaining untimed hits in the denominator)
   of its hits fall in a suspend or the `WAKE_SETTLE_S = 10` s after it.

All product strings (log names, notification lines, database schema) are
in `power_state:` in `product.yaml`. The report gets a "Clock and power
state" section; the JSON gets `power_model`, and `sleep_time` /
`power_context` per finding.

### 2.4b Model connection — `assistant_tools.py`, `llm.py`, `mcp_server.py`

A language model can read a run in two ways. Both use the same read-only
tools, defined once in `assistant_tools.py` (`Workspace`): `get_summary`,
`list_findings`, `get_finding`, and, when log access is allowed,
`list_sources` and `search_logs`.

- **Sift calls a model** (`llm.py`, `--llm-analyze`). Two wire formats:
  `anthropic` (Messages API) and `openai` (chat completions, which local
  and most other servers also speak). The model calls the tools until it
  answers; the answer is written as `<report>_llm.md`. `--llm-send`
  decides what it may read: `findings` (default, no log lines) or `logs`.
- **A model client drives Sift** (`mcp_server.py`, MCP over stdio). Adds
  `analyze_bundle` and `load_report`. `--no-logs` withholds log lines.

Nothing is sent to a model unless one of these is started. Log text is
untrusted: the tools cannot write or execute, and the system prompt tells
the model to treat log content as data.

Another product is selected with `--product-dir DIR` (or
`SIFT_PRODUCT_DIR`): DIR holds that product's `product.yaml` and
`detections/`.

### 2.5 Correlation layer — `analysis.py::RootCauseCorrelator`

Given a list of `Finding` objects, evaluates directed dependency hypotheses
loaded from `detections/cause_effects.yaml` (`482` default pairs; cycles are
permitted in the directed dependency graph). For each fired pair `(u, v)`:

1. Rejects `sleep -> awake` edges (`rejected_sleep_to_awake`) when `u.sleep_time` is `True` and `v.sleep_time` is `False`.
2. Normalizes cross-source onset timestamps to UTC when `clock_info` establishes a verified client clock (`utc` or `local`) and device UTC offset, rejecting temporally inverted edges where `t0(v) - t0(u) < -30 s` (`INVERTED`). Edges where either endpoint lacks a timestamp yield `UNKNOWN` confidence and are **retained**.
3. Partitions fired findings in strict precedence order:
   - **Downstream secondary (`S`):** every finding with `>= 1` retained incoming edge (including non-inverted directed cycles, without arbitrary promotion; precedes the exclusive sleep bucket while keeping `finding.sleep_time`).
   - **Sleep-cycle artifacts (`W`):** findings in `V \ S` with `sleep_time = True`.
   - **Candidate root causes (`R`):** active hypotheses in `V \ (S u W)` modeled as a cause anywhere in `cause_effects.yaml` (or unmodeled `LOW`/`MEDIUM`/`INFO` findings).
   - **Unexplained symptoms (`U`):** active findings in `V \ (S u W)` modeled only as an effect, or unmodeled `HIGH`/`CRITICAL` findings lacking a fired cause.

### 2.6 Renderer layer — `timeline_report.py`, `network_state_summary.py`, `reporters_trace.py`, `master_timeline.py`

The unified report generator (`generate_unified_report`) assembles:

| Section | Source | What it shows |
|---|---|---|
| Header + meta | `sysinfo` | Hostname, OS, ZCC version, capture window |
| Top stats | `Statistics` | Highest-severity finding count + total |
| Investigations | `RootCauseCorrelator` + custom extractors | Narrative cards: cause → effect chain, evidence, fixes |
| Network state snapshot | `network_state_summary.collect_network_state` | Per-interface cards, routing table preview, WLAN profiles, state-change timeline, WFP block summary |
| Findings list | `Finding` objects, severity-sorted | One card per finding: severity badge, hits, time range, fixes, evidence panels, DSL enrichment |
| State timeline | `ConnectivityTimeline` | SVG horizontal bars per Sift component |
| Master event timeline | `master_timeline.render_master_timeline` | Chronological merge of trace events + finding-matched lines + state changes (capped at 2000 rows with smart sampling) |
| Forensic event timeline | `reporters_trace._build_event_timeline_html` | Searchable / filterable / categorized table of every parsed trace event (capped at 3000 rows per trace file) |
| Trace analyses | `reporters_trace._build_trace_analysis_html` | Per-trace summaries with provider/event-id breakdowns |
| Tier-3 evidence browser | `evidence_window` payloads | Side-pane that opens when a finding's "Browse evidence" button is clicked: time-windowed log lines, cluster-aware |

**Sidecar offload.** Heavy embedded blocks — the per-trace forensic
event tables and the raw-log-samples JSON payload — move to sibling
`.js` files alongside the HTML. The main report holds a placeholder
"Load …" button per heavy block; clicking the button injects the
sidecar via `<script>` tag, which populates the placeholder DOM.

This was added 2026-04-29 after a 100 MB report was traced to three
single tables (40 MB + 13 MB + 13 MB) of trace events. Same bundle now
produces a 5-10 MB main report plus 5-15 sidecar `.js` files.
Threshold is 256 KB — anything below stays inline.

`<script>`-tag injection (not `fetch()`) is used so the loader works
on `file://` URLs in every browser; `fetch()` is blocked from
`file://` in Chrome by default.

### 2.7 Optional analysis modules (sidecar outputs + multi-bundle modes)

Layered on top of the canonical six-phase pipeline are six standalone
modules that don't change the main report — they consume the same
`Finding` / `LogCollector` / `IssueDetector` interfaces and emit their
own outputs. Each is gated by a CLI flag (and, for the first three, a
GUI checkbox in Options → Sidecar outputs).

| Module | CLI flag | Output | What it does |
|---|---|---|---|
| `triage.py` | `--triage [--triage-json PATH] [--triage-top N]` | `<report>_triage.html` + optional JSON | Ranks findings by combined severity + hit-count + recency + root-cause status + downstream cause-effect chain depth. Each entry carries the *reasons* its score was what it was. |
| `anomaly.py` | `--anomaly` | `<report>_anomalies.html` | Per-finding rate-spike (z-score over time-binned counts) + periodic-pattern (recurring intervals) detection. No ML, no scipy. |
| `cef.py` | `--cef-output PATH` | A `.cef` log file | One ArcSight CEF record per finding with severity mapped 0–10 and syslog-style prefix. SIEM-ready. |
| `compare.py` | `--compare BUNDLE BUNDLE [...]` | A standalone fleet-diff HTML | Analyzes 2+ bundles, side-by-side matrix showing common / unique / partial findings per device. Uses `analyze_bundle()` per bundle (which calls `find_log_dir()` → `collect_file_logs()` → `filter_lines_by_timestamp()` → `IssueDetector.detect()`). |
| `trends.py` | `--trend BUNDLE BUNDLE [...]` | A standalone trend HTML | Multi-bundle stacked-bar SVG of finding counts evolving over time across N bundles from one device. Depends on `compare.analyze_bundle`. |
| `watcher.py` | `--watch DIR --notify slack:URL\|email:user@host [--watch-poll N] [--watch-once]` | Slack webhook / email push | Polls a folder for new bundles, analyzes each, diffs vs the last bundle from the same device, emits `WatchDiff` (new / resolved / persistent finding IDs). Persists state in `~/.zscaler_analyzer/watch_state.json`. |

**Why sidecar HTML rather than threaded through the unified renderer?**
Keeps the modules drop-in compatible with build5 without touching
`generate_unified_report`. Each sidecar opens standalone with a dark
theme (claude-code's original styling) and is auto-generated next to
the main report.

**Compare/trend modes short-circuit the single-bundle flow** in
`cli.py::main()` — when either flag is set, the CLI skips collection /
detection / report generation and routes to `write_fleet_report` /
`write_trend_report` instead. The GUI surfaces these as Target radio
modes ("Compare bundles (fleet diff)" and "Trend (same device,
multiple bundles)") with a multi-bundle picker — `Browse…` for `.zip`
files plus a dedicated `+ Folder` button for unpacked dirs (Tk's
`filedialog` can't multi-select files+folders in one call).

### 2.8 GUI helper tools

Two standalone scripts under `tools/` — not part of the main analyzer
pipeline:

- **`tools/audit_timestamps.py`** — scans a bundle, runs every line
  through Sift's regex set, and dumps every parse that lands more than
  1 hour past `now`. Output groups by source file (worst offenders
  first) and includes a "by pattern" breakdown so you immediately see
  which regex is misfiring. Built to find the UINT32_MAX
  (`4294967295`) misparse-as-Unix-epoch that anchored a window in 2106.

- **`tools/extract_zscaler_ips.py`** — extracts every Zscaler IP and
  hostname the client contacted from a folder of logs, deduplicates to
  /24 subnets, and outputs as plain text or AnyConnect profile XML.
  With `--profile <existing>.xml`, diffs against the user's current
  bypass list and shows only the *missing* subnets that need adding.

---

## 3. One bundle's life through the system

```
1. CLI parses --analyze-dir /path/to/bundle           (cli.py)
   └── --target-os macos, --output report.html

2. LogCollector walks the folder                       (collectors.py)
   ├── 28 .log files          → 350,000 (source, line) tuples
   ├── 3 .evtx files          → trace events
   ├── 5 .csv (Get-WinEvent)  → trace events (auto-detected via header)
   └── 12 .txt PowerShell     → trace events (psblock parser)

3. Enterprise auto-detection                           (enterprise_config.py)
   ├── auto_detect_cloud_instance      → "zscalerthree"
   ├── auto_detect_pac_urls            → 4 PAC URLs
   ├── auto_extract_pac_content        → bypass / always-proxy / proxy targets
   ├── auto_extract_forwarding_profiles → 73 profile snapshots
   └── populates EnterpriseConfig singleton

4. ISSUE_DEFINITIONS loaded from detections/*.yaml     (loaders.py)
   ├── 187 detections (all DSL)
   └── log_sources auto-expanded via categories.yaml

5. IssueDetector.detect()                              (analysis.py)
   ├── DSL engine scans 187 detections
   │   - literal-anchor prefilter eliminates 95-99% of regex evaluations
   │   - matches go through enrich: counters, aggregates, state_machine
   ├── trace findings bridged from deep_analysis.py
   └── output: Finding objects with hits + matched_lines + enrich data

5b. power_model.build + annotate_findings              (power_model.py)
   ├── client-log clock checked against the event database
   └── findings tagged sleep_time when their hits fall in a suspend

6. RootCauseCorrelator                                  (analysis.py)
   ├── 280+ cause-effect edges loaded
   ├── findings classified into root_causes + secondary_ids
   └── CRITICAL findings promoted to root-cause regardless of edges

7. generate_unified_report                              (timeline_report.py)
   ├── connectivity-timeline built from Sift state-change events
   ├── trace-analysis HTML built from per-trace TraceAnalysis objects
   ├── network-state snapshot built from PowerShell + EVTX-CSV traces
   ├── master-timeline interleaved (capped at 2000 rows)
   ├── findings rendered with severity / category / cause-effect badges
   ├── evidence-windows pre-computed for CRITICAL/HIGH findings
   └── _offload_to_sidecars() moves heavy blocks to .js sidecars

8. Output                                               (filesystem)
   └── report_<bundle>.html + report_<bundle>_te_*.js + _events.js + _raws.js
```

A typical bundle takes 1–10 minutes depending on size. The diagnostic
tracing (§7) gives you a phase-by-phase breakdown of where the time
went.

---

## 4. Configuration

Sift is product-agnostic. All product-specific knowledge lives in two
files:

### `product.yaml`

The single source of truth for product settings. Loaded once at
startup and cached via `product_config.py`. Defines:

- `analyzer_name`, `product_name`, `app_id` — branding, surfaced in UI strings
- Log file patterns (per-OS lists of glob-style paths)
- Process names (used by RSS-watchdog and storm thresholds)
- Categories used for log_sources auto-expansion
- Storm thresholds (per-detection minimum-count overrides)
- Traffic identification keywords
- `skip_substrings` — substrings that exclude lines from detection scanning (forwarding-profile JSON dumps, "Printing sanitized config:", etc.)
- `limits` — `max_lines_per_source` for the per-source-line-index deque cap
- `power_state` — client log names, sleep/wake notification lines, lines that prove the machine was up, and the event-database schema used by `power_model.py`

### `categories.yaml`

Maps detection categories to their canonical log-source patterns. A
detection with `category: Network` automatically pulls in Zscaler
logs + PowerShell snapshots + EVTX-CSV + Cisco DART without each rule
re-listing them. Categories also drive UI grouping in the report.

### `enterprise_config.py` (runtime auto-detection)

For settings that vary per-deployment (cloud instance, VPN domains,
AD domain, PAC URLs, forwarding profiles), Sift auto-detects from log
content rather than requiring config. The auto-detection helpers are
fully tested in `tests/test_enterprise_config.py`.

---

## 5. Process model

```
┌───────────────────────────────┐         ┌───────────────────────────────┐
│  GUI process (sift_gui.py)    │  ────►  │  Analyzer subprocess          │
│  - Tk main loop               │  spawn  │  (sift_gui --cli or python -m │
│  - bounded log queue          │         │   zscaler_analyzer)           │
│  - drains analyzer stdout     │  stdout │  - log collection             │
│  - renders log to Text widget │  ◄────  │  - detection                  │
│  - shows progress + buttons   │         │  - report rendering           │
└───────────────────────────────┘         └───────────────────────────────┘
           │                                          │
           │                                          │
           ▼ (if "Memory/perf trace" enabled)         ▼ (always when enabled)
┌───────────────────────────────┐         ┌───────────────────────────────┐
│  GUI diagnostic.py tracer     │         │  Analyzer diagnostic.py tracer│
│  - phase_log.txt              │         │  - phase_log.txt              │
│  - rss_timeline.csv           │         │  - rss_timeline.csv           │
│  - tracemalloc_top.txt        │         │  - tracemalloc_top.txt        │
│  - source_stats.csv (n/a)     │         │  - source_stats.csv           │
│  - rss_timeline.html          │         │  - rss_timeline.html          │
└───────────────────────────────┘         └───────────────────────────────┘
   <output>_diagnostic_gui/                    <output>_diagnostic/
```

The GUI and the analyzer are separate processes. The GUI invokes the
analyzer via `subprocess.Popen` and streams its stdout into a bounded
queue (`maxsize=10000`) which the Tk main loop drains every 80 ms onto
the Text widget. The bounded queue caps memory pressure under verbose
stdout flood; the Text widget is also capped at 5000 lines.

When the user toggles the "Memory/perf trace" checkbox, *both*
processes get instrumented — the analyzer via the existing
`--diagnostic` flag, the GUI via the same `diagnostic.py` module
loaded into the GUI process. Output goes to two sibling folders next
to the report.

---

## 6. Extension points

Adding behavior without touching Python:

| What you want to add | Where |
|---|---|
| A new detection rule | `detections/<file>.yaml`. See `detections/AUTHORING_GUIDE.md`. |
| A cause-effect edge | `detections/cause_effects.yaml`. |
| A new product (retarget Sift) | New `product.yaml`. Optionally new detection YAMLs. The engine is product-agnostic. |
| A category-to-log-source mapping | `detections/categories.yaml`. |
| A trace-event enrichment (provider+EventID → human description) | `detections/trace_events.yaml`. |
| A trace-derived finding (pcap/ETL/WFP) | `detections/trace_detections.yaml`. |
| A bypass sequence | `detections/bypass_sequences.yaml`. |
| Custom platform-specific fix recommendation ordering | `--target-os` flag picks an OS; fixes are filtered/ordered. No code change needed. |

Adding behavior that *does* require Python:

| What you want to add | Where |
|---|---|
| A new file format parser | `trace_parsers.py` or `client_os_parsers.py`. Add a `parse_<ext>` function returning a TraceAnalysis. Wire into `_EXT_PARSERS`. End each branch with the unified-output bridge. |
| A new DSL operator | `detection_dsl/engine.py`. Schema-validate in `detection_dsl/schema.py`. |
| A new `enrich:` operator | Same module. |
| A new finding extractor (custom Python) | Register in `extractor_registry.py`. Output goes into the finding card via `*_summary_html` methods. |
| A new report section | `timeline_report.py::generate_unified_report` orchestrates section ordering. |

Whatever you add should pass the three quality gates: DSL validator,
pattern lint, and behavioral tests. See
`detections/AUTHORING_GUIDE.md` § "Quality gates".

---

## 7. Observability and diagnostics

When something goes wrong (slow run, memory event, "Not Responding"
freeze), Sift's `--diagnostic <prefix>` flag turns on the tracing
infrastructure. It writes four artifacts plus a self-contained HTML
chart:

| Artifact | What it tells you |
|---|---|
| `phase_log.txt` | Phase boundaries with RSS at each one. The last entry tells you where the analyzer is stuck if it freezes. |
| `tracemalloc_top.txt` | Top-10 Python allocators per phase + periodic snapshots every 15 s + extra snapshots whenever RSS climbs ≥100 MB since the last one. Look for low-block-count + high-MB allocations (e.g. "5 blocks / 96 MB" — that's one giant string, almost always a regex compile, JSON load, or `"\n".join(huge_list)`). |
| `rss_timeline.csv` | RSS sampled every second. Plot to see linear growth (per-line accumulation) vs step jumps (single big alloc). |
| `source_stats.csv` | Per-source line / byte counts. Sort by line_count to see which files dominate. Spot two sibling directories with the same files (e.g. `X/` and `X copy/`) — that's a content-dedupe miss. |
| `rss_timeline.html` | Self-contained chart of the RSS timeline with phase boundaries marked. |
| `summary.txt` | Peak RSS, peak phase, runtime, verdict guidance. |

The GUI exposes the same flag via the "Memory/perf trace" checkbox
(see §5 — instruments both processes).

The periodic and RSS-jump tracemalloc snapshots were added 2026-04-29
after an investigation showed the GUI's tracer was only
capturing snapshots at named phase boundaries. Between phases the RSS
climbed from 236 MB to 7.9 GB — invisible to tracemalloc. The
periodic snapshots fill the gap.

---

## 8. What changed (recent)

- **2026-05-01 (manifest v2.6 / v2.7)**: Bundle-end-anchored hours filter (offline mode now actually filters by time). All five timestamp parsers (`_extract_timestamp` / `_extract_ts`) reject parses > `now+1h` (caught a UINT32_MAX `4294967295` misparse-as-Unix-epoch that anchored a window in 2106). GUI Text-widget churn fix (filter `[DEBUG]` / `[dsl]` / `[detector]` / `[GUI]` lines + queue backpressure + tighter line cap — addresses macOS Tcl/Tk btree C-side leak). Auto-skip Sift's own output (`analysis_output/`, `*_diagnostic*/`, `report_*_*_<ts>.html|.txt|_debug.log|_trace.txt`, `phase_log*.txt`, `tracemalloc_top*.txt`, `rss_timeline*.csv|.html`, `source_stats*.csv`). `dsl_events` list released after `_bucket_events_by_basename`. `--hours` accepts fractional values (GUI exposes sec/min/hour/day unit selector). Grafana-style state-timeline render (always renders, uses analysis window as x-axis, sticky last-state extension). Legacy `ZSCALER_*` aliases renamed (`PROCESS_NAMES`, `LOG_FILE_PATTERNS`, `get_log_dirs_for_platform`). Windows event-log channel list, System log providers, generic Application providers, and macOS unified-log generic predicates moved into `product.yaml` under `system_log_queries.{macos_unified, windows_event_log}` (Intune-specific MDM channel removed from defaults). ZPA-003 broadened with three new patterns (sustained read-side timeouts, UPM event signature, all-brokers-cycling). CSC-014 (AnyConnect Socket-Filter Code-Sign Failure) added in v2.6 then reverted in v2.7. `tools/audit_timestamps.py` + `tools/extract_zscaler_ips.py` added. **Six optional analysis modules:** `triage.py` + `--triage` (Fix Order ranking with explanations), `anomaly.py` + `--anomaly` (rate-spike + periodic-pattern detection), `cef.py` + `--cef-output` (ArcSight CEF SIEM export), `compare.py` + `--compare` (fleet diff matrix HTML), `trends.py` + `--trend` (multi-bundle stacked-bar SVG over time), `watcher.py` + `--watch --notify` (folder watch with Slack/email push). GUI surfaces all six: new Sidecar outputs row in Options (Triage / Anomaly checkboxes + CEF path), two new Target radio modes (Compare / Trend) with multi-bundle picker (Browse… for `.zip` + dedicated `+ Folder` button for unpacked dirs). Detection Editor exposes `log_sources`, `detect.match.sources`, `platforms` checkboxes, plus a read-only "Advanced" line listing every preserved-but-hidden block.

- **2026-04-29**: Sidecar offload for HTML reports (handles 100 MB → 5 MB main reports). GUI memory tracing wired through the existing diagnostic checkbox. Periodic + RSS-jump tracemalloc snapshots added to `diagnostic.py`. ZIA-009 + ZIA-010 detections shipped (echo-timeout-storm + aggressive forwarding-profile-config). VPN-004 patched (six over-broad patterns removed). Parser bridges for tshark and python-evtx code paths fixed the "0 events" bug class. `tools/audit_detection_patterns.py` lint added. `tests/test_trace_parsers.py` added with universal `assert_unified_output_present` contract. Detection Editor rewritten DSL-native (was reading the obsolete legacy `patterns:` field).

- **2026-04-28**: PAC scanner runaway guard (`_MAX_PAC_BODY_LINES=50000` + multi-line end heuristic). Content-key dedupe in collectors. Streaming zip decompression. CSC-011/012/013 detections added (DPD failure, tunnel-termination storm, generalized reconnect storm). 6 macOS-specific detections added (MAC-040..045). Multiple false-positive sweeps across the detection catalog.

- **Pre-2026-04-28**: Migration to DSL engine completed (legacy `patterns:` field retired). Detection Editor introduced. Network-state snapshot (NET-030..039). `categories.yaml` introduced.

---

## See also

- `CHANGELOG.md` — release history and v3.8.1 updates.
- `CONTRIBUTING.md` — development setup and quality gates.
- `detections/AUTHORING_GUIDE.md` — how to write a new detection.
- `detections/README.md` — per-file detection map and DSL schema reference.
