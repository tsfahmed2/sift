# Sift — Architecture

A diagnostics tool for network connectivity issues. Originally tuned for Zscaler Client Connector log bundles; now product-agnostic via YAML detection rules and a typed-event execution engine.

This document describes how Sift is built, what each layer does, how they fit together, and the extension points where a network engineer can add detections, parsers, renderers, or correlation logic without touching Python.

> If you're new to Sift, skim §1 (mental model) and §3 (one bundle's life through the system). If you're extending it, jump to §6 (extension points).

---

## 1. Mental model

Sift takes a **diagnostic bundle** (a folder of log files, EVTX events, network-state snapshots, etc.) and produces a **forensic HTML report** answering three questions:

1. *What's broken?* — flagged via **findings**
2. *Why?* — surfaced as **investigations** with cause-effect chains
3. *What state was the device in?* — captured in **timelines** + the **network-state snapshot**

The pipeline is six phases, each a pure transformation:

```
                                                                        ┌─────────────┐
[ bundle folder ]   ──╮                                                 │             │
                      │                                                 │   HTML      │
   .log / .log.zip    │ phase 1     phase 2      phase 3      phase 4   │   report    │
   .evtx (binary)    ─┼──> Collect ──> Detect  ──> Enrich  ──> Correlate┼──> Render   │
   .csv (Get-WinEvt)  │   (lines+    (engine +    (counters,    (cause-  │             │
   .txt (DART/PSBlock)│   trace        legacy     stats,         effect  │   .db       │
   .pcap / .etl       │    events)    scanner)    aggregates)   graph)  │   sidecars  │
                      │                                                 │             │
[ scheduled run? ]    │                                                 │             │
[ live-tail mode ]   ─╯                                                 └─────────────┘
```

Each phase has a clean input/output contract. The detection layer was originally Python regex scanning; today it has two paths (legacy regex + DSL engine) producing the same `Finding` shape. The rendering layer doesn't know which path produced a finding; it just renders.

---

## 2. Layers

### 2.1 Parser layer — `trace_parsers.py`, `loaders.py`

The parser layer turns raw bytes into structured events. Sift recognizes these formats:

| Format | Parser | Output |
|---|---|---|
| `.log` / `.log.zip` / `.snapshot` | `LogCollector` | `(source_path, line)` tuples |
| `.evtx` (binary Windows event log) | `parse_evtx` (chunk-aware fallback if python-evtx absent) | `TraceEvent` objects |
| `.csv` exported by `Get-WinEvent` | `parse_winevent_csv` | `TraceEvent` |
| `.txt` Cisco DART text export (`AnyConnectVPN.txt` etc.) | `parse_evtx_text_export` | `TraceEvent` |
| `.txt` PowerShell `Name : Value` snapshot | `parse_psblock_text` | `TraceEvent` (one summary, fields preserved in `event.fields`) |
| `.pcap` / `.pcapng` / `.cap` | `parse_pcap` (custom binary reader) | `TraceEvent` |
| `.etl` (Windows ETW) | `parse_etl` | `TraceEvent` |
| `.cab` (DART archives) | `parse_cab` (extracts and recurses) | mixed |

**Content-sniffing dispatcher** (`_parse_txt_dispatch`): `.txt` files can be DART exports, PowerShell snapshots, or unrelated text. The dispatcher reads the first 8 KB and routes accordingly.

**Detection YAMLs** are loaded by `loaders.py::_load_detections_from_yaml`, which:
- Walks `detections/*.yaml`
- Skips known non-detection files (`cause_effects.yaml`, `categories.yaml`, `detections_manifest.yaml`, `trace_events.yaml`, `bypass_sequences.yaml`, `trace_detections.yaml`)
- Validates required fields (`id, name, severity, category, description, fixes`)
- Auto-expands each detection's `log_sources` with the implicit pool from `categories.yaml` (so a `Network`-category detection pulls in Zscaler logs + PowerShell snapshots + EVTX-CSV + Cisco DART without each rule re-listing them)

### 2.2 Collection layer — `collectors.py`

`LogCollector` walks the bundle folder, applies file-type sniffing + decompression, and produces `(source_path, line)` tuples in `self.lines`. Knows about:

- Compressed log archives (`.log.zip`, `_log.zip`)
- macOS `.logarchive` bundles
- SQLite databases (decoded with column → text formatting)
- Common syslog rotation patterns
- Time-window filtering (`--hours N`, `--time-start`, `--time-end`)
- Duplicate-file deduplication via realpath

> **Known limitation (2026-04-28).** Realpath dedupe only catches symlinks. If a bundle contains a sibling directory copy (e.g. `Zscaler-2026-04-28-14-32-40/` next to `Zscaler-2026-04-28-14-32-40 copy/`), every file is parsed twice — different absolute paths, same content. Tracked in `HANDOFF.md` performance items; planned fix is `(basename, size, mtime)` or content-hash dedupe.

> **Known limitation (2026-04-28).** `_decompress_log_zip` (`decoders.py:1033`) reads each zip member with `member.read()` then `.splitlines()`, materializing the whole archive in memory. On large rotated `ZSATunnel*.log.zip` bundles this is the second-largest live allocation in tracemalloc (~68 MB / 442k blocks). Streaming via `io.TextIOWrapper(member, ...)` would let the line list grow incrementally.

Output is a flat list of `(source, line)` regardless of input format. The detection layer doesn't know whether a line came from a compressed `.log.zip` or a flat `.txt`.

### 2.3 Detection layer — `analysis.py` + `detection_dsl/`

**Two-track detection:**

```
┌─────────────────────────────────────────────────────────┐
│  ISSUE_DEFINITIONS  (loaded from detections/*.yaml)     │
└─────────────────────────────────────────────────────────┘
              │
              │ _compile_patterns split:
              │
   ┌──────────┴──────────────┐
   │                         │
   ▼                         ▼
[ has detect: ?]        [ has patterns: only ]
   │                         │
   ▼                         ▼
DSL engine               Legacy multiprocess
(in-process,             scanner (chunk +
typed events)            parallelize regex × line)
   │                         │
   └──────────┬──────────────┘
              ▼
       Finding objects
       (unified shape)
```

**Legacy scanner** (still the path for ~95% of detections today): `analysis.py::detect()` runs each detection's compiled `patterns:` regex list against every line in chunks via `concurrent.futures.ProcessPoolExecutor` (CPU-bound) or `ThreadPoolExecutor` (regex releases GIL). Each match becomes part of the finding's `matched_lines`.

**DSL engine** (`detection_dsl/engine.py`): for any detection with a `detect:` block, runs the typed-event pipeline. Six operators:

| Operator | Purpose | Real detections that use it |
|---|---|---|
| `match` | Regex over events with optional source filter, capture extraction, where-predicate | every DSL detection |
| `burst` | Sliding-window threshold check, with optional `dedupe_within`, `group_by` | CSC-009 (reconnect loop), STORM-001 (connection storm) |
| `correlate` | Cartesian join of `left` and `right` matches via `where:` + `within:` (with cardinality guardrail) | NET-031 (multi-homed routing), WIN-005-RAPID (ifindex flap) |
| `enrich.counters` | Per-event regex tally | NCSI-001, VPN-004, MDM-001 |
| `enrich.extract_first` | Capture first matching event's groups into named fields | VPN-004 (anyconnect_iface), WIN-005 (default_ip) |
| `enrich.aggregate` | `group_by` + `count`/`top`/`normalize`/`where` | PAC-001 (urls/vars/gateways), MDM-001 (error_codes), WIN-005 |
| `enrich.state_machine` | Per-state durations + bad-state outage tracking | ZIA-003 |
| `enrich.collect_unique` | Dedup-and-collect distinct messages with optional timestamp strip | PAC-001 (unique_errors) |
| `enrich.rate` | Time-bucketed peak/avg counts | STORM-001 |
| `enrich.stats` | 11 built-in aggregations (count, gaps, rates, stable periods) | CSC-009, STORM-001 |

**Where-clause language** (`detection_dsl/expression.py`): a tiny pure-expression language. Operators: comparison, logical, arithmetic, `in`/`not in`, `matches /regex/`. Literals: int, float, string, duration, list. Field references via dotted paths (`left.iface`, `right.metric`). Recursive-descent parser (605 LOC, no external deps).

**Schema validator + linter** (`detection_dsl/schema.py` + `__main__.py`): 30+ specific error codes (DSL000-DSL104) with column-precise locations and hint suggestions. Available as `python -m zscaler_analyzer.detection_dsl <file>` with `--json`, `--quiet`, `--strict` flags.

**Both paths produce `Finding` objects** with the same shape. Renderers, evidence-window code, the root-cause correlator, the timeline builder, and every other downstream consumer work identically regardless of which path produced a given finding.

### 2.4 Finding shape — `findings.py::Finding`

```
Finding
├── id, name, severity, category, description, fixes  (from detection YAML)
├── matched_lines: List[(source_path, line)]
├── _source_lines: Dict[source, List[line]]    # for evidence_window context
├── timeline: IssueTimeline                     # parsed timestamps
├── evidence: Dict                              # YAML evidence block (Tier 1)
├── verification: Dict                          # YAML verification commands
├── _dsl_enrich_data: Dict                      # DSL engine output (counters, stats, …)
└── methods:
    ├── evidence_window()                       # cluster-aware time-windowed lines
    ├── evidence_html()                         # related findings + cross-source snippets
    ├── verification_html()                     # platform-specific cmd panels
    └── *_summary_html()                        # legacy Python extractor outputs
```

The `_dsl_enrich_data` field is populated by the DSL engine. The `*_summary_html` methods are populated by Python extractors registered in `extractor_registry.py`. Both render side-by-side in the finding card.

### 2.5 Correlation layer — `analysis.py::RootCauseCorrelator`

Given a list of `Finding` objects, builds a directed graph where edges are loaded from `detections/cause_effects.yaml` (e.g. `[NET-031, NET-001]` means `NET-031` plausibly causes `NET-001`). The correlator:

1. Marks findings whose **all** incoming edges have firing causes as `secondary` (effect of something else)
2. Marks findings with no firing causes as `root_cause` candidates
3. CRITICAL-severity findings are always promoted to root-cause status regardless of edges (otherwise the cause-effect math sometimes demoted them)

Output is two sets: `root_causes` and `secondary_ids`, both passed to the renderer for the **Tier-2 Investigations** section (see §2.6).

### 2.6 Renderer layer — `timeline_report.py`, `network_state_summary.py`, `reporters_trace.py`, `findings.py`

The unified report generator (`generate_unified_report`) assembles:

| Section | Source | What it shows |
|---|---|---|
| Header + meta | sysinfo | Hostname, OS, ZCC version, capture window |
| Top stats | Statistics | Highest-severity finding count + total |
| Investigations (Tier 2) | RootCauseCorrelator + custom extractors | Narrative cards: cause → effect chain, evidence, fixes, verification commands |
| **Network state snapshot** | `network_state_summary.collect_network_state` | Per-interface cards (IP/gateway/DNS/category), routing table preview, WLAN profiles, state-change timeline, WFP block summary |
| Findings list | `Finding` objects, severity-sorted | One card per finding: severity badge, hits, time range, fixes, evidence/verification/Browse-evidence buttons, custom Python extractor output, **DSL `_dsl_enrich_data` block** |
| State timeline | `ConnectivityTimeline` | SVG horizontal bars per Sift component |
| Forensic event timeline | `reporters_trace._build_event_timeline_html` | Searchable / filterable / categorized table of every parsed trace event (smart-sampling preserves all CRITICAL/ERROR/WARNING) |
| Trace analyses | `reporters_trace._build_trace_analysis_html` | Per-trace summaries with provider/event-id breakdowns |
| Tier-3 evidence browser | `evidence_window` payloads embedded as JSON | Side-pane that opens when a finding's "Browse evidence" button is clicked: time-windowed log lines from this finding's sources only, cluster-aware |

**Self-contained HTML**: the report is one `.html` file. All raw-line samples and evidence-window payloads are embedded as `<script type="application/json">` blocks; the report works opened via `file://` with no sidecar files, no network access, no Python runtime.

---

## 3. One bundle's life through the system

```
1. CLI parses --analyze-dir /path/to/bundle           (cli.py)
   └── --target-os windows, --output report.html

2. LogCollector walks the folder                       (collectors.py)
   ├── 28 .log files          → 350,000 (source, line) tuples
   ├── 3 .evtx files          → trace events (chunk-aware parser)
   ├── 5 .csv (Get-WinEvent)  → trace events (auto-detected via header)
   └── 12 .txt PowerShell     → trace events (psblock parser, 9 cmdlet types auto-classified)

3. ISSUE_DEFINITIONS loaded from detections/*.yaml     (loaders.py)
   ├── 165 detections with patterns: → legacy scanner
   ├── 11 detections with detect:    → DSL engine
   └── log_sources auto-expanded via categories.yaml

4. IssueDetector.detect()                               (analysis.py)
   ├── PHASE A: legacy scanner runs 165 patterns × 350k lines in parallel
   │            → 48 findings via Finding(issue, matched, source_lines=…)
   └── PHASE B: DSL engine runs 11 detections
                ├── lines_to_events(self.lines)              → 350k Events
                ├── trace_events_to_events(trace_analyses)   → 5k more Events
                ├── for each detection:
                │     evaluate_detection(issue, all_events)
                │       → DetectionResult with .matches + .enrich_data
                └── 2 fired → Finding(…, _dsl_enrich_data=result.enrich_data)

5. RootCauseCorrelator runs cause-effect math           (analysis.py)
   ├── Loads 200+ edges from cause_effects.yaml
   ├── Marks 12 findings as secondary, 8 as root causes

6. Trace parsers' analyses passed to renderer          (cli.py → timeline_report.py)
   ├── 5,054 trace events feed Forensic event timeline
   ├── 9 PowerShell snapshot kinds drive Network State Snapshot

7. generate_unified_report                              (timeline_report.py)
   ├── Builds investigations + network-state + findings + timelines
   ├── Calls _render_dsl_enrich_html on each finding
   ├── For Findings with _dsl_enrich_data:
   │     renders Counters, Stats, aggregate top-N, state-machine, etc.
   ├── Embeds evidence_window payloads + raw-line samples as JSON
   └── Writes single self-contained report.html
```

---

## 4. Configuration files

### 4.1 `product.yaml` (top-level)

Branding (`product_name`, `analyzer_name`), log-file glob patterns, process names. This is what makes Sift "tuned for Zscaler" — change this and the file extensions, plus the detection rules, retargets it.

`skip_substrings:` is the global noise filter. Lines containing any listed substring are skipped before any detection regex evaluates against them. Used for two things:

- **Routine high-volume status records** that aren't failures (`Profile Actions:`, `Updating forwarding profile to:`, `ZWB::Service Discovery:`, `SME request: CONNECT`).
- **Multi-line policy / config dumps** that the wrapped-line joiner (in `collectors.py`) merges into one logical line. A merged dump can contain hundreds of unrelated keywords (`DTLSTimeout`, `blockUnreachableDomainsTraffic`, `dropIpv6Traffic`, `crashLogServiceURL`, `enableLWFDriver`, ...) and triggers many unrelated detections through coincidence. Excluded prefixes include `Printing sanitized config:`, `Updating company info to:`, `companyConfigVersion =`, `ZSCodableBaseClass: Unknown keys`, `Unknown keys detected in`.

The skip filter applies uniformly to both the legacy multiprocess scanner *and* the DSL engine — `lines_to_events()` in `detection_dsl/engine.py` accepts a `skip_subs` argument that the analysis pipeline passes through.

`limits:` caps memory consumption on multi-GB log corpora:

```yaml
limits:
  max_lines_per_source: 500000   # sliding-window deque per source file
  max_lines_total: 0             # 0 = uncapped (CLI --max-lines overrides)
```

`max_lines_per_source` controls the in-memory `source_lines_index` used by the evidence-window builder. The collector reads everything; the index keeps only the most recent N lines per source file via `collections.deque(maxlen=N)`. 500K × ~120 bytes ≈ 60 MB per source, so 50 sources fits in 3 GB. Without the cap, a multi-week ZSATunnel directory would duplicate the entire log corpus into the per-source dict held by every Finding (which is how a single run can exhaust 64+ GB of RAM). Lower the cap if memory pressure persists; the CLI flag `--max-lines` caps the collector before the index is even built.

The `Event` dataclass in the DSL engine uses `slots=True` to cut per-instance overhead from ~80 to ~50 bytes — saves several hundred MB when materializing 10M+ events on big bundles.

Sift logs RSS at three phase boundaries (`[RSS] before scan: ... MB`, `after source index`, `after detection passes`) so the next memory event has a paper trail naming the responsible phase.

### 4.2 `detections/*.yaml`

One file per logical category. Each file is a YAML list of detection definitions. A detection is the shape:

```yaml
- id: <stable_id>           # required
  name: <human name>         # required
  severity: CRITICAL|HIGH|MEDIUM|LOW|INFO
  category: <category_name>  # used by categories.yaml for log_source expansion
  description: <prose>
  platforms: [macos|windows|linux]   # documentation-only intent tag
  log_sources: [<regex>, ...]  # optional; auto-expanded from categories.yaml
  patterns: [<regex>, ...]      # legacy form (one of patterns: OR detect: required)
  detect:                       # DSL form (preferred)
    match | burst | correlate | unresolved: { ... }
  enrich:                       # DSL enrichment
    counters | extract_first | extract_each | aggregate | state_machine
      | collect_unique | rate | stats: { ... }
  recovery:                     # NEW — temporal classification
    resolved_by: { match: { ... } }
    resolved_within: <duration>     # optional
    label_active: <text>            # optional override
    label_recovered: <text>
    label_intermittent: <text>
  references:                   # NEW — vendor doc cross-links
    - title: <text>
      url: <url>
  fixes: [<step>, ...]
  evidence: { related_findings, log_sources }    # Tier-1 evidence
  verification: { commands_per_platform }        # Tier-3 verification
```

A detection with both `patterns:` and `detect:` runs through the DSL engine (the legacy `patterns:` is kept as documentation / regression safety net during migration). A detection with neither is a validation error.

**Recovery state.** When a detection declares a `recovery:` block, the engine classifies the finding as `active`, `recovered`, or `intermittent` based on whether resolver events appear after each match (the resolver is a second `match:` block that signals "the issue is no longer happening"). Without `recovery:`, the finding stays `unknown` — the report still shows it, just without a state pill. Recovery applies uniformly to legacy and DSL detections; the legacy pass in `analysis.py` adapts `Finding.matched_lines` into `MatchResult` shapes and runs `compute_recovery_state` on them, populating timestamps lazily on the way in.

**References.** When `references:` is set, the renderer emits a "See also" section under the finding with vendor doc links. Used to point the reader at the upstream doc (e.g. Zscaler help articles) so they can verify the fix recommendation independently.

**Platforms.** Documentation-only field. The engine still gates by `log_sources:` regex on the file path. `platforms:` makes the intent explicit and is reserved for future fix-recommendation routing / report grouping.

**PAC template variables — server- vs. client-substituted.** Zscaler PAC files contain template tokens of two distinct classes, and Sift detections must distinguish them:

- **Server-substituted** (e.g. `${secondary_gateway}`, `${primary_gateway}`, `${default_gateway}`) — Zscaler's PAC distribution server replaces these *before* the PAC reaches the client. If a literal `${...}` of this class is present in client-side PAC content, that's a tenant misconfiguration. PAC-001 detects this.
- **Client-substituted** (e.g. `${ZAPP_TUNNEL2_BYPASS}`, `${Z_INTUNE_USER}`) — the Zscaler App / Client Connector substitutes these at PAC parse time on the endpoint. Their literal presence in raw PAC content (including dumped to log) is *expected* and normal. Detections that match `${...}` template variables must use a negative lookahead to exclude `ZAPP_*` and `Z_*` prefixes:

```yaml
# CORRECT — only flags server-substituted variables
- '\$\{(?!ZAPP_|Z_)[^}]+\}'

# WRONG — also flags ${ZAPP_TUNNEL2_BYPASS} which is a normal runtime token
- '\$\{[^}]+\}'
```

Authoring rule: when adding a PAC-template-variable check, always use the negative-lookahead form. PAC-001 / PAC-001-DSL exemplify this. Aggregates can split into `server_side_template_vars` (actionable) and `client_side_template_vars` (informational) so reports surface both without conflating them.

**PAC content extraction is brittle (2026-04-28).** `enterprise_config.py::auto_extract_pac_content` runs as part of the enrichment phase to pull the raw PAC JavaScript out of tunnel logs (so reports can show the live bypass list). It defaults to scanning the entire log corpus (`max_scan=0`) and uses brace-depth as the only end-of-PAC signal. On bundles where the PAC body interleaves with timestamped log injections — or where any subsequent log line carries an unbalanced `{` — `in_pac` latches on for the rest of the corpus, `current_pac` accumulates millions of lines, and the final `"\n".join(current_pac)` produces a 50-100 MB string (96 MB observed on Steve Nahra's bundle, scan_start tracemalloc snapshot). Planned fix: cap `current_pac` length and require multiple consecutive timestamped lines to break out of PAC mode. Tracked in `HANDOFF.md` performance items.

### 4.3 `detections/categories.yaml`

Maps each detection `category` to a pool of log-source regex patterns. When a detection declares `category: Network`, it automatically picks up the union of all patterns in `Network`'s pool — Zscaler logs + PowerShell snapshots + EVTX-CSV + Cisco DART text — without re-listing them per detection.

This is what makes "the tool's purview" expandable in one place. New evidence formats added to a category pool become scannable for every detection in that category.

### 4.4 `detections/cause_effects.yaml`

A flat list of `[cause_id, effect_id]` pairs. Used by the root-cause correlator to build the investigation graph.

### 4.5 `detections/detections_manifest.yaml`

Top-level version + per-file version map + changelog. The GUI editor reads this to display per-file version metadata in the YAML editor.

### 4.6 `detections/trace_events.yaml`

The catalog used by `trace_enrichment.py` to map `(provider, event_id)` to human-readable headlines + categories + decoders. Used by the trace-event timeline renderer to turn raw EVTX records into readable descriptions.

### 4.7 `detections/timeline.yaml`

Drives the connectivity-state timeline classifier. Maps log patterns to component state transitions (`ZIA up`, `ZPA reauth needed`, etc.).

---

## 5. The DSL — quick reference

```yaml
detect:
  match | burst | correlate | unresolved:
    # match: per-event regex matching
    pattern: <regex>             # OR any_of: [regex, ...]
    sources: [<regex>, ...]
    extract:        { name: <capture_group_int> }
    extract_record: { name: <regex_with_capture> }    # uses parser-supplied record_text
    where: <expression>
    threshold: <int>

    # burst: sliding-window threshold over time-sorted matches
    match: <MatchOp>
    threshold: <int>
    window: <duration>           # 5m, 30s, 2h, 1d
    dedupe_within: <duration>
    group_by: [<field>, ...]

    # correlate: cartesian join of left × right matches
    left: { match: <MatchOp> }
    right: { match: <MatchOp> }
    where: <expression over left.field, right.field>
    within: <duration>
    threshold: <int>

    # unresolved: a condition is "real" only if no resolver event
    # appears after it. Two modes:
    #   • end-of-stream  — last condition match has no resolver after it
    #   • resolved_within — condition fires unless a resolver appears
    #                       within N seconds of it
    condition: { match: <MatchOp> }
    resolved_by: { match: <MatchOp> }
    resolved_within: <duration>   # optional; omits to use end-of-stream
    threshold: <int>

# Recovery — applies to ANY detection (legacy patterns: or DSL detect:)
recovery:
  resolved_by: { match: <MatchOp> }
  resolved_within: <duration>     # optional
  label_active: <text>            # optional overrides
  label_recovered: <text>
  label_intermittent: <text>

enrich:
  counters: { name: <regex> }
  extract_first: { name: { from: <regex>, as: { field: <int>, ... } } }
  extract_each:  [{ pattern, key, value }, ...]
  aggregate:
    name:
      match: <MatchOp>           # optional; defaults to using parent matches
      group_by: [<field>, ...]
      as: count                  # only count is implemented
      top: <int>
      normalize: { field: <kind> }   # uppercase|lowercase|strip|trim_quotes|uppercase_with_0x_prefix|lowercase_with_0x_prefix
      where: <expression>
  state_machine:
    state_field: <name>
    bad_states: [<state>, ...]
    compute: [state_durations|total_time_in_bad_states|longest_period_in_bad_states|transition_count]
  collect_unique:
    name:
      match: <MatchOp>
      strip: timestamp|leading_whitespace|trailing_whitespace|ansi_codes
      max: <int>
      max_length: <int>
  rate:
    name: <expression>           # count_total | first_seen | last_seen | last_ts - first_ts
                                 # | max_count_per(<duration>) | avg_count_per(<duration>)
  stats: [<built_in_name>, ...]  # count_total, first_seen, last_seen, median_gap, min_gap, max_gap,
                                 # rate_per_minute, rate_per_second, longest_gap_above_45s,
                                 # stable_period_count, unique_sources
```

**Where-clause language:**
- Operators: `==`, `!=`, `<`, `>`, `<=`, `>=`, `+`, `-`, `*`, `/`, `and`, `or`, `not`, `in`, `not in`, `matches /regex/`
- Literals: integers, floats, strings (single or double-quoted), durations (`30s`, `5m`, `2h`, `1d`), booleans, lists `[1, 2, 3]`
- Field references: dotted paths (`left.iface`, `right.metric.value`)

**Authoring:**

```
$ python -m zscaler_analyzer.detection_dsl detections/my_new_rule.yaml
detections/my_new_rule.yaml: MY-001: error[DSL022]: `match:` must specify either `pattern:` or `any_of:`
  at: detect.match
checked 1 file(s), 1 error(s)
```

---

## 6. Extension points

### 6.1 Add a new detection (no Python required)

1. Pick the YAML file matching your category (`detections/connectivity.yaml`, `dns.yaml`, etc.).
2. Add a YAML block per the shape in §4.2. Use `detect:` (DSL) for new detections.
3. Lint: `python -m zscaler_analyzer.detection_dsl detections/<file>.yaml`.
4. Run Sift on a representative bundle, verify your finding fires correctly.
5. (Optional) Add cause-effect edges in `cause_effects.yaml` so it appears in investigations.
6. Bump versions in `detections_manifest.yaml`.

### 6.2 Add a new category / log-source pool

Edit `detections/categories.yaml`. Add a new top-level key with a `log_sources:` list. Detections declaring `category: <YourName>` will pick up the pool automatically.

### 6.3 Add a new file format parser

1. Implement `parse_<format>(filepath: str) -> TraceAnalysis` in `trace_parsers.py`. Output `TraceEvent` objects with `timestamp`, `provider`, `event_id`, `message`, `level` populated.
2. Register in `_EXT_PARSERS = { ".myext": parse_myext }`.
3. Update `cli.py::_TXT_TRACE_RE` if your format uses `.txt` (otherwise the auto-discovery filter will skip it).
4. Add provider/event-id entries to `detections/trace_events.yaml` so events render with human-readable headlines.

### 6.4 Add a new DSL operator

Operators are pure functions in `detection_dsl/engine.py`. To add one:
1. Implement `evaluate_my_op(spec, matches) -> Dict[str, Any]`.
2. Wire into `evaluate_enrich` or `evaluate_detect` dispatcher.
3. Register the operator name + sub-fields in `detection_dsl/schema.py::DetectionValidator`.
4. Add it to the `KNOWN_*_FIELDS` constants for typo guarding.
5. Add a test case in the existing test corpus.

Policy: a new operator only ships if it covers ≥3 distinct existing detections. Otherwise it's an extractor.

### 6.5 Add a new renderer section

The unified report is built bottom-up in `timeline_report.py::render_html`. Add a section by:
1. Implement `_build_my_section(...) -> str` that returns HTML.
2. Insert into the top-level template string between existing `{section}` placeholders.
3. (Optional) Add CSS scoped to your section (avoid global style leakage).

### 6.6 Cut over a Python extractor to DSL

For each existing extractor in `extractors/`:

1. Find the corresponding detection in `detections/*.yaml`.
2. Translate the extractor's logic to a `detect:` + `enrich:` block (see DSL_DESIGN.md for examples).
3. Lint the YAML.
4. Run Sift on a representative bundle. Confirm the finding fires and the report renders the same data via the new DSL enrich block (rendered by `_render_dsl_enrich_html`).
5. Delete the Python extractor file.
6. Bump versions in `detections_manifest.yaml`.

The legacy `patterns:` field can stay during migration — the engine takes precedence when both are present, and removing `patterns:` is a separate cleanup step.

---

## 7. Files of interest

```
zscaler_analyzer/
├── cli.py                       # CLI entry point, argument parsing, phase orchestration
├── analysis.py                  # IssueDetector + RootCauseCorrelator
├── collectors.py                # LogCollector
├── trace_parsers.py             # parse_evtx, parse_etl, parse_pcap, parse_winevent_csv,
│                                # parse_evtx_text_export, parse_psblock_text, …
├── trace_enrichment.py          # Catalog-driven event enrichment (provider/event_id → headline)
├── findings.py                  # Finding dataclass + evidence_window + evidence_html
├── timeline_report.py           # Unified HTML report assembly
├── reporters_trace.py           # Forensic event timeline renderer
├── network_state_summary.py     # Holistic Network State Snapshot section
├── loaders.py                   # YAML loaders for detections + categories + manifest
├── extractor_registry.py        # Registers Python extractors → finding methods
├── extractors/                  # Per-detection Python helpers (cisco_reconnect_loop, vpn,
│                                # zia, pac, mdm, storm, win, network)  ← being retired in favor of DSL
├── client_os_parsers.py         # macOS/Windows extra formats: plist, har, ips/crash,
│                                # reg, wer, sysdiagnose .tar.gz, dmp, tracev3, nettrace
├── master_timeline.py           # Unified trace+finding+state event timeline renderer
└── detection_dsl/
    ├── __init__.py              # Public exports (incl. compute_recovery_state)
    ├── __main__.py              # CLI: `python -m … detection_dsl <file>`
    ├── schema.py                # DetectionValidator + 30+ error codes
    │                            # (DSL110-115 unresolved, DSL120-123 recovery,
    │                            #  DSL130-134 references)
    ├── expression.py            # Where-clause lexer + parser + evaluator
    └── engine.py                # match / burst / correlate / unresolved / enrich
                                  # operators + compute_recovery_state

detections/
├── *.yaml                       # 18 detection files (199 detections)
├── categories.yaml              # category → log_sources pool mapping
├── cause_effects.yaml           # cause-effect edges for root-cause correlator
├── trace_events.yaml            # provider/event_id catalog for trace enrichment
├── timeline.yaml                # connectivity-timeline state classifier rules
├── detections_manifest.yaml     # versions + changelog (manifest is at v2.4)
├── dsl_examples.yaml            # 11 DSL fixture detections (tests + reference)
├── network_state.yaml           # Windows network-state snapshot detections (NET-030..039)
├── cisco_secure_client.yaml     # CSC-001..013 — includes CSC-011 DPD failure,
│                                # CSC-012 tunnel termination storm, CSC-013 reconnect storm
└── macos.yaml                   # MAC-001..045 — includes MAC-040..045 added 2026-04-28

product.yaml                     # branding, log file patterns, process names, limits
sift_gui.py                      # Tkinter editor for product.yaml + detections + raw YAML
                                 # (renamed from zscaler_analyzer_gui.py — strips Zscaler
                                 # branding from the build artifact, internal package
                                 # `zscaler_analyzer/` retained for import compatibility)
sift_gui.spec                    # PyInstaller spec; emits `sift_gui` binary
build.sh / build.bat             # Nuitka / PyInstaller build scripts (use sift_gui.py)
```

---

## 8. Testing & validation

- **Unit tests**: pytest-style, but mostly inline in module `__test__` blocks.
- **DSL linter**: `python -m zscaler_analyzer.detection_dsl detections/` validates all YAMLs against the grammar. CI should run this on every PR.
- **CLI validator**: `python -m zscaler_analyzer.cli --validate-detections` runs a higher-level structural check (required fields, severity enum, regex compilation). It accepts DSL-only detections (i.e. detections that supply `detect:` but not `patterns:`) — at least one of the two must be present.
- **End-to-end smoke test**: `python -m zscaler_analyzer --analyze-dir /path/to/known-bundle --output /tmp/x.html`. Verify finding count, severity distribution, key findings present.
- **Regression on extractor cutover**: when porting a Python extractor to DSL, run the full pipeline before and after on the same bundle and diff the rendered HTML's finding-card content.
- **False-positive test**: when tightening detection patterns, build a focused fixture (e.g. one log line containing a multi-keyword config dump merged by the wrapped-line joiner) and run only the affected detection over it. The skip_substrings list in `product.yaml` should keep dump signatures from reaching the regex layer; tightened patterns are a defense-in-depth.

---

## 9. What's intentionally simple vs. complex

**Simple by design:**
- The detection grammar has 6 operators. Anything more specific is a custom Python extractor.
- The where-clause language has no function calls, no loops, no variables.
- The renderer is pure HTML/CSS/JS — no React, no Tailwind compiler, no build step.
- Data flow is one direction: bundle → events → findings → HTML. No mutation across phases.
- Each phase is a pure function of its input. Phases can be invoked individually for testing.

**Complex by necessity:**
- The EVTX fallback parser is chunk-aware (each 64 KB chunk has its own template cache); a simpler implementation would mis-attribute providers on multi-provider channels.
- The evidence-window logic uses per-cluster windows because findings whose matches span days produced 50+-pill side-panes with the naive single-window approach.
- The legacy scanner runs in parallel chunks because some bundles have millions of lines and single-threaded regex × N detections × M lines was the bottleneck.
- The DSL engine carries a typed `Event` dataclass instead of plain tuples because `burst` / `correlate` / `state_machine` need timestamp + record_text + raw object access.

---

## 10. Where the design is heading

The current architecture is converging on three things:

1. **DSL > Python**. New detections are authored in YAML by network engineers. Python extractors retire one at a time.
2. **Typed events > raw lines**. The `Event` dataclass in `detection_dsl/engine.py` is the bridge. Today it wraps both `(source, line)` and `TraceEvent`. Tomorrow it's the canonical representation everywhere — the legacy scanner becomes "the path that produces typed events with `text` set and `timestamp` lazy-extracted."
3. **Persistent event store > in-memory dict**. Future work, not yet implemented. A SQLite backing store would let evidence_window, the forensic event timeline, the connectivity timeline, and the network-state state-change timeline all collapse into one query helper. Discussed in detail in `DSL_DESIGN.md` §10.

These three trends are independent but reinforce each other. Each step makes the next one cheaper.

---

## 11. Quick reference — file naming + glob patterns

The `log_file_patterns` list in `product.yaml` decides what file extensions reach the line scanner. Currently includes:
- `*.log`, `*.log.zip`, `_log.zip` — production Zscaler logs
- `*.snapshot`, `*.diag` — macOS DART artifacts
- `*.txt`, `*.csv`, `*.xml` — PowerShell snapshots, EVTX-CSV exports, network state

Adding a new file extension requires a one-line YAML edit. Skip-listed via `skip_exts = {".ztc", ".zip", ".tar", ".plist", ".bin", ".dat"}` in `collectors.py` (extension `.zip` is special-cased — `.log.zip` does pass through).

---

## 12. Versioning

- **Sift product version**: `constants.py::VERSION` + `product.yaml::analyzer_name`
- **Detection catalog version**: `detections/detections_manifest.yaml` top-level `version:`
- **Per-YAML version**: `detections_manifest.yaml::files:` map (one entry per detection YAML)
- **DSL grammar version**: implicit, tracked via the `__main__.py` linter version

The GUI editor displays per-file versions in the Raw YAML tab. CI should fail if a YAML changes without a corresponding manifest version bump.
