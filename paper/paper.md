---
title: 'Sift: Replaying endpoint failures with declarative rules and power-state context'
tags:
  - Python
  - log analysis
  - network diagnostics
  - root-cause analysis
  - endpoint observability
  - domain-specific language
authors:
  - name: Tausif Ahmed Khan
    # orcid: '0000-0000-0000-0000'  # Replace with real ORCID iD before JOSS submission
    affiliation: 1
affiliations:
  - name: Independent Researcher, USA
    index: 1
date: 20 December 2026
bibliography: paper.bib
---

# Summary

A laptop can report that a network service failed while its owner was away. The same message during an interactive session might explain why an application stopped responding. A researcher investigating those cases needs to know when the machine was active, which messages describe the same event, and why a diagnostic tool chose one explanation over another.

`Sift` is an open-source Python program for replaying exported collections of endpoint logs. It reads an offline directory or archive, applies a configurable set of declarative diagnostic rules, and preserves the matched line evidence for each finding. When suitable records are available, `Sift` compares timestamps printed by the client against a local device-event database and identifies activity inside apparent sleep intervals. It evaluates directed dependencies between findings and produces a self-contained report that partitions results into candidate root causes, downstream secondary effects, unexplained symptoms, and findings associated with sleep. These labels are explicit hypotheses that an investigator can check against an incident record.

# Statement of need

Endpoint failures frequently disappear before an investigator gains access to a device, leaving an exported support bundle as the only surviving record. Such bundles combine heterogeneous timestamp conventions, overlapping log rotations, binary operating-system traces, packet captures, crash dumps, and configuration snapshots. A single connection failure can emit multiple error lines across subsystems, while a logged configuration dump can superficially resemble an active fault.

Researchers studying operational diagnostics need to replay the same observations under competing rule definitions—for example, testing whether requiring five delivery failures within a two-minute window changes a diagnosis when a radio disconnection is logged later. Separating the effect of the rule from the input requires holding the bundle and analysis window fixed, recording the exact loaded definitions, and preserving individual line matches. `Sift` makes these choices explicit across its command-line interface, declarative product configuration (`product.yaml`), static verification gates, and portable reports, enabling local, reproducible experiments without deploying a monitoring service.

# State of the field

Existing open-source log and telemetry tools cover important parts of this workflow. `Drain` groups changing log messages into templates using a fixed-depth parse tree [@he2017drain]. `Plaso` extracts timestamped events from disk artifacts for forensic super-timeline analysis [@plaso]. `Hayabusa` pairs offline Windows event-log processing with fast rule evaluation [@hayabusa]. `Sigma` defines portable detection and correlation rules—including counts and temporally ordered events—while `pySigma` translates those rules into queries for external backends [@sigma; @pysigma].

The methodological question addressed by `Sift` is how decisions across multiple stages—ingestion, clock calibration, power-state modeling, temporal rule matching, and causal classification—jointly shape a final diagnosis. A parser alone leaves the relationship between sleep intervals and alert classification unspecified, and a SIEM query translator still requires a local bundle collector, a clock-alignment model, and an explicit causal partitioning policy. Keeping these stages in one replayable engine lets an investigator vary product rules (`--product-dir`) while holding interval, power-state, and reporting logic constant. The trade-off is a dedicated rule format: translating a rule to another ecosystem requires checking how each system handles missing timestamps, grouped bursts, and recovery windows.

# Software design

`Sift` v3.8.1 requires Python 3.10 or newer with `PyYAML` as its sole mandatory runtime dependency; optional libraries enable binary Windows Event Log parsing (`python-evtx`), certificate inspection, and live policy enrichment. A product folder supplies `product.yaml` (file globs, optional custom `timestamp_formats`, `skip_substrings` noise filters, and ledger schema), declarative detection rules (`detections/*.yaml`), and directed dependency pairs (`cause_effects.yaml`). As shown in \autoref{fig:pipeline}, `Sift` executes a six-stage replay pipeline.

![Sift's six-stage replay pipeline and four-way finding classification.\label{fig:pipeline}](figure_pipeline.png){width="100%"}

1. **Collection and unified event representation:** The collector streams rotated archives (`.log.zip`, `.tar.gz`, `.zip`) with path-traversal, symlink, file-count, and decompressed-size guards, applies two-tier path and content deduplication, merges wrapped continuation lines, and emits explicit collection warnings when unrecognized timestamp formats collapse records—critical evidence when interpreting an empty result. Log lines and parsed trace events (`.evtx`, `.pcap`/`.pcapng`, `.etl`, `.har`, `.ips`, SQLite) are normalized into a common event stream.
2. **Typed temporal DSL and static quality gates:** Rules declare `match`, sliding-window `burst` (with grouping and deduplication), `correlate` joins (including linear $O(|L|+|R|)$ `presence_gate` mode), or `unresolved` trigger-without-recovery checks, paired with `enrich` operators (`counters`, `aggregate`, `extract_first`, `state_machine`, `stats`). Source bucketing and literal-anchor prefiltering reduce regex evaluations while remaining auditable via `sift test-rule`, which traces a single rule step-by-step against sample logs. Before execution, a schema compiler (`DSL000`–`DSL115`) verifies field bindings, `skip_substrings` collisions, and syntax, while `tools/audit_detection_patterns.py` flags over-broad config-snapshot regexes and catastrophic-backtracking (ReDoS) shapes.
3. **Shared-event clock calibration and power-state modeling:** Shared events provide an empirical way to align observations across distinct clocks [@scheuermann2009time]. `Sift` tests UTC and device-local interpretations of client timestamps against same-kind sleep/wake epoch rows in a local SQLite database, leaving the clock `unverified` if neither hypothesis is supported. Text notifications still bound suspend intervals and unattended dark-wake windows. For findings with usable time context, `Sift` counts matches inside suspend intervals plus a 10-second wake tail; untimed matches stay in the denominator of the 90% `sleep_time` threshold. Log activity alone cannot establish human presence at the keyboard.
4. **Temporal dependency correlation and portable reporting:** `RootCauseCorrelator` checks each declared dependency pair against first-seen timestamps, rejecting a link as inverted when the effect precedes its proposed cause by more than 30 seconds while leaving missing timestamps eligible. Every finding with a retained incoming link receives `secondary` status; directed cycles are permitted in the dependency graph and, when no cycle edge is temporally inverted, all participating nodes remain `secondary` rather than being arbitrarily promoted to root causes. Among remaining findings, `sleep_time` takes precedence over the catalog's split between candidate root causes and unexplained symptoms. As in alarm management, any candidate cause remains a hypothesis requiring supporting evidence [@rfc8632]. Outputs include `file://`-compatible HTML reports with an interactive causal graph, JSON, ticket-ready Markdown, ArcSight CEF, multi-bundle comparisons/trends, optional deterministic PII pseudonymization (`--redact`), baseline suppressions (`--ignore`), and a read-only Model Context Protocol (MCP) server.

# Research impact statement

`Sift` ships with 286 declarative DSL detections (plus 13 binary trace detections) and 482 distinct directed dependency pairs spanning SASE, enterprise VPN, DNS, HTTP Archive, Windows, and macOS subsystems, verified by 206 automated tests across Python 3.10–3.13.

To provide a small, redistributable benchmark without requiring proprietary enterprise logs, the accompanying experiment (`experiments/run_sensor_grid.py --verify`) retargets the unmodified `Sift` CLI via `--product-dir` to a synthetic field sensor with two rules (`SENS-001` radio disconnection; `SENS-002` burst of five delivery failures within two minutes) and one dependency (`SENS-001` $\rightarrow$ `SENS-002`). The grid varies failed deliveries ($4$, $5$, or $6$), total span ($119\text{ s}$ or $121\text{ s}$), and radio event timing (absent, $60\text{ s}$ before the first failure, or $60\text{ s}$ after it). All 18 runs match expectations: 9 produce a delivery burst—including 6 failures across $121\text{ s}$, because five consecutive evenly spaced events fit within $120\text{ s}$, whereas 5 failures across $121\text{ s}$ do not. In 3 burst runs an earlier radio event explains the burst (`SENS-001` as candidate root cause, `SENS-002` as secondary); in the other 6 burst runs—including when the radio disconnect lags by $60\text{ s}$ and is rejected by the 30-second tolerance—`SENS-002` remains unexplained. A second synthetic suite (`tools/generate_synthetic_bundle.py --verify`) exercises UTC-vs-local clock calibration, overnight dark-wake isolation, and product-agnostic retargeting end-to-end in CI. These fixtures establish deterministic replay behavior and give researchers a baseline for comparing alternative rule and dependency policies; synthetic labels cannot by themselves establish diagnostic accuracy on operational incidents [@landauer2024critical].

# AI usage disclosure

Generative AI tools—specifically Anthropic Claude (including Claude Code) and Google Gemini / Antigravity—assisted during software refactoring, scaffolding optional modules (`triage.py`, `anomaly.py`, `cef.py`, `compare.py`, `trends.py`, `watcher.py`, `redaction.py`, `authoring.py`), writing unit and regression tests, and editing manuscript prose. All architectural decisions, DSL semantics, clock and power-state algorithms, domain detection rules, and security controls were directed, reviewed, edited, and verified by the human author through the schema compiler, static pattern auditor, synthetic experiment harnesses, and the 206-test automated suite.

# Acknowledgements

This work received no external financial support.

# References
