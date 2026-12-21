# Architecture Overview

Sift executes a deterministic six-stage offline replay pipeline over an exported telemetry folder or archive (`.zip`, `.tar.gz`, `.tgz`, `.tar`):

1. **Collect, Parse & Pre-Detection Readiness (`collectors.py`, `trace_parsers.py`, `compute_signal_quality`):**
   - Streams text logs, rotated `*_log.zip` / `.log.gz` files, OpenTelemetry `resourceLogs`/`resourceSpans` (`.otlp.jsonl`), `.evtx`, `.pcap`/`.pcapng`, `.etl`, `.har`, `.ips`, `.plist`, `.reg`, and SQLite databases under strict path-traversal, symlink, file-count ($10{,}000$), and decompressed-byte ($2\text{ GiB}$ archive; $512\text{ MiB}$ member) caps.
   - Joins wrapped multi-line records and flags unrecognized timestamp prefixes (`_merged_warning`).
   - Evaluates structural `signal_quality` **before** detection: `timestamp_parse_ratio` is computed strictly over eligible text rows (`timestamped_text_lines / text_log_lines`, `None` for snapshot-only bundles), `temporal_span_seconds` is computed over `timestamped_text_lines`, and snapshots are tracked separately (`snapshot_lines`, `snapshot_only`). Exploratory `sift analyze` warns and continues when `analyzable` is `False`; formal `sift evaluate` fails fast on unusable evidence.

2. **Two-Stage Prefiltered DSL Detection (`analysis.py`, `detection_dsl/`):**
   - Evaluates declarative YAML rules (`286` default detections; `12` Palo Alto GlobalProtect, `10` Linux/OTLP, `3` Edge IoT) supporting `match` (`pattern`, `any_of`, `all_of`, `not_any_of`, `where`), sliding-window `burst`, temporal `correlate` joins (including $O(|L|+|R|)$ `presence_gate`), and `unresolved` trigger-without-recovery checks.
   - Prunes candidate event–rule evaluations in two sound stages: basename source bucketing (`_scoped_events`) and `re._parser` AST mandatory-literal prefiltering (`_build_anchor_filter`, armed on `281/286` default rules; conservatively disabled whenever any disjunctive branch lacks a $\ge 4$-character mandatory literal).

3. **Enrichment, Recovery & Staleness (`detection_dsl/engine.py`, `timeline.py`):**
   - Computes `counters`, `extract_first`, `aggregate`, `state_machine`, `collect_unique`, `rate`, and built-in `stats`, classifies `recovery` state (`active` / `recovered` / `intermittent`), and tags untimed snapshot findings (`snapshot_only`).

4. **Shared-Event Clock Calibration & Power-State Modeling (`power_model.py`):**
   - Tests UTC versus device-local timestamp hypotheses by matching text sleep/wake marks against same-kind Unix-epoch transitions in a local SQLite ledger within an inclusive **`ANCHOR_TOLERANCE_S = 5` s** window.
   - Selects `utc` or `local` when anchor support meets `min_anchors` (`1` for a single mark, `2` for multiple marks) and strictly exceeds $5\times$ the competing hypothesis (or $\Delta_{\text{tz}} = 0$); otherwise reports `unverified`. Reports anchor support ratio, median/max absolute residuals, and diagnostic OLS drift slope (`drift_ppm`, when $\ge 2$ anchors span $\ge 600\text{ s}$; timestamps are never rewritten or drift-corrected).
   - Reconstructs suspend intervals (merging adjacent intervals within `INTERVAL_MERGE_GAP_S = 5` s and importing ledger-only intervals within the observed log span only when the clock is verified) and wake windows (excluding activity starting within `PRE_WAKE_GUARD_S = 5` s before full wake). Tags a finding `sleep_time = True` iff at least `SLEEP_SHARE = 0.9` ($90\%$) of all hits (retaining untimed hits in the denominator) fall inside a suspend interval or its `WAKE_SETTLE_S = 10` s post-wake settle tail.

5. **Directed Dependency Graph Partitioning (`RootCauseCorrelator` in `analysis.py`):**
   - Evaluates catalog dependency hypotheses (`detections/cause_effects.yaml`, `482` default pairs; cycles are permitted).
   - Normalizes cross-source onset timestamps to UTC when `clock_info` establishes a verified client clock (`utc` or `local`) and device UTC offset (handling client logs, local OS logs, and explicit RFC-3339 / OTLP `Z` or `±HH:MM` offsets).
   - Rejects `sleep -> awake` edges (`rejected_sleep_to_awake`) and temporally inverted edges where $t_0(\text{effect}) - t_0(\text{cause}) < -30\text{ s}$ (`INVERTED` / `rejected_inverted`). Untimed endpoints yield `UNKNOWN` confidence and **retain** the catalog edge.
   - Partitions fired findings $V$ with strict precedence:
     1. **Downstream Secondary ($S$):** $\deg^{-}_{E'}(v) \ge 1$ (including mutual or directed cycles; takes precedence over the exclusive sleep bucket while retaining `finding.sleep_time`).
     2. **Sleep-Cycle Artifacts ($W$):** $v \in V \setminus S$ with `sleep_time = True`.
     3. **Candidate Root Causes ($R$):** active hypotheses in $V \setminus (S \cup W)$ modeled as a cause in $E$ (or unmodeled `LOW`/`MEDIUM`/`INFO` diagnostics).
     4. **Unexplained Symptoms ($U$):** active findings in $V \setminus (S \cup W)$ modeled only as an effect in $E$, or unmodeled `HIGH`/`CRITICAL` findings with no fired cause.

6. **Shared Serialization, Reporting & Verification (`reporters.py`, `evaluation.py`, `ablation.py`, `mcp_server.py`):**
   - Shares `build_analysis_payload()` across `sift.analyze_bundle()` and CLI `--json-output`, renders offline HTML/Markdown/text/CEF reports, supports deterministic PII pseudonymization (`--redact`) and baseline suppressions (`--ignore`), and exposes a read-only stdio MCP server (`sift mcp`).

For full implementation details on individual modules and extension hooks, see `ARCHITECTURE.md` in the repository root.
