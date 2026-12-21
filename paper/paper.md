---
title: 'Sift: A Python library and engine for counterfactual replay, power-state calibration, and causal root-cause analysis of multi-layer telemetry'
tags:
  - Python
  - log analysis
  - root-cause analysis
  - network diagnostics
  - observability
  - OpenTelemetry
authors:
  - name: Tausif Ahmed Khan
    orcid: 0009-0007-9554-8739
    affiliation: 1
affiliations:
  - name: Independent Researcher, USA
    index: 1
date: 20 December 2026
bibliography: paper.bib
---

# Summary

Diagnosing transient failures in networked endpoints and distributed services often relies on offline telemetry bundles exported after an incident has cleared. Within such bundles, one underlying fault—such as a lost DHCP lease or an aggressive tunnel keepalive budget—can trigger dozens of downstream alerts across DNS, TLS, and application logs. Two confounding factors routinely distort automated diagnosis: *unsynchronized or mislabeled timestamps* across subsystems and *unattended background wakeups* (such as macOS Dark-Wake or ACPI S3 RTC pulses) recorded while no user or workload was active.

`Sift` is an open-source Python library (`import sift`) and command-line engine for deterministic replay and hypothesis-driven root-cause analysis of heterogeneous offline telemetry. Given a folder or archive of text logs, OpenTelemetry (`OTLP`) records, binary OS traces, packet captures, and SQLite event ledgers, `Sift` checks structural timestamp readiness, evaluates declarative temporal rules, empirically tests UTC versus local clock hypotheses against shared sleep/wake anchors, isolates activity inside host suspend intervals, and partitions findings across a directed dependency graph into downstream secondary effects, sleep-cycle artifacts, candidate root-cause hypotheses, and unexplained symptoms. Built-in counterfactual ablation (`sift ablate`) and strict corpus evaluation (`sift evaluate`) quantify how clock alignment, sleep isolation, and temporal parameters alter diagnostic attribution.

# Statement of need

Operational logs were rarely designed for causal inference. Timestamp conventions differ across user-space daemons and kernel traces, configuration dumps embed strings identical to error messages, and retry storms inflate alert counts by an order of magnitude [@oliner2012advances; @yuan2010sherlog]. Researchers evaluating fault-localization rules, anomaly detectors, or language-model troubleshooting agents face a recurring methodological bottleneck: measuring the effect of a diagnostic policy requires holding an input bundle fixed while varying burst windows, clock assumptions, and dependency graphs against preserved line-level evidence [@landauer2024critical].

`Sift` provides both an importable Python research API and an air-gapped CLI/GUI toolkit requiring only `PyYAML` at runtime:

```python
from sift import analyze_bundle, evaluate_corpus, run_ablation

run = analyze_bundle("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
ablation = run_ablation("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
metrics = evaluate_corpus(["regression/synthetic_benchmark_corpus.yaml"])
```

Investigators can retarget `Sift` to any software stack via a declarative product folder (`product.yaml`, `detections/*.yaml`, `cause_effects.yaml`), translate supported `Sigma` Boolean rules (`sift import-sigma`), and emit consistent JSON, Markdown, CSV, HTML, or ArcSight CEF artifacts without deploying an indexing server.

# State of the field

Open-source telemetry tools address distinct layers of this workflow (\autoref{tab:comparison}). `Drain` and `Loghub` standardize unsupervised template mining [@he2017drain; @zhu2019tools], while sequence models such as `DeepLog` learn statistical anomalies over parsed log events [@du2017deeplog]. For forensic and signature workflows, `Plaso` builds disk super-timelines [@plaso], `Zeek` extracts network-protocol records [@paxson1999bro], `Hayabusa` matches rules over Windows Event Logs [@hayabusa], and `Sigma`/`pySigma` transpile portable signatures into SIEM queries [@sigma; @pysigma]. Classical fault-localization graphs model symptom propagation [@katzela1995schemes; @steinder2004survey; @bahl2007sherlock; @soldani2022anomaly], yet typically assume synchronized clocks and continuously active hosts.

| Capability focus | Drain | Plaso | Hayabusa | Sigma / pySigma | **Sift** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Offline archive, binary trace & OTLP replay | -- | Yes | EVTX | Backend-dep. | **Yes** |
| Pre-detection text-timestamp readiness check | -- | -- | -- | -- | **Yes** |
| Shared-event UTC/local clock calibration | -- | -- | -- | -- | **Yes** |
| Host suspend / dark-wake isolation | -- | -- | -- | -- | **Yes** |
| Typed temporal burst, join & recovery DSL | -- | -- | Partial | Correlation | **Yes** |
| Directed dependency partitioning & ablation | -- | -- | -- | -- | **Yes** |
| Sigma Boolean import & PII pseudonymization | -- | -- | -- | Native / -- | **Yes** |

: Representative capability focus of open-source log and diagnostic tools.\label{tab:comparison}

Rather than replacing general-purpose log indexers or statistical anomaly detectors, `Sift` complements them with deterministic offline replay, shared-event clock calibration, suspend-interval isolation, and counterfactual evaluation over explicit dependency hypotheses using a `PyYAML`-only core.

# Software design

`Sift` v3.8.1 runs on Python 3.10–3.14 through a six-stage pipeline (\autoref{fig:pipeline}).

![Sift's six-stage replay pipeline and precedence-ordered four-way finding partition.\label{fig:pipeline}](figure_pipeline.png){width="100%"}

1. **Collection, parsing, and structural readiness:** `LogCollector` streams `.zip`, `.tar.gz`, `.tgz`, and `.tar` bundles, rotated `*_log.zip` and `.log.gz` files, and UTF-8/UTF-16 exports under path-traversal, symlink, file-count ($10{,}000$), and decompressed-byte ($2\text{ GiB}$ bundle; $512\text{ MiB}$ member) caps. It joins wrapped continuation lines, flags unrecognized timestamp prefixes that collapse multi-line files, and normalizes text logs, OpenTelemetry `resourceLogs`/`resourceSpans` (`.otlp.jsonl`), `.evtx`, `.pcap`/`.pcapng`, `.etl`, `.har`, `.ips`, and SQLite rows into `Event` records. Before rule evaluation, `compute_signal_quality` measures `timestamp_parse_ratio` strictly over eligible text rows (tracking structured database, registry, plist, and crash snapshots separately via `snapshot_only`); exploratory `sift analyze` warns and proceeds when `analyzable` is false, whereas formal `sift evaluate` fails fast on unusable evidence.
2. **Typed temporal DSL, Boolean matching, and two-stage prefiltering:** Rules combine single-event `match` (supporting `pattern`, `any_of` disjunction, `all_of` same-event conjunction, `not_any_of` negation, and nested Boolean clauses), sliding-window `burst`, temporal `correlate` joins (including $O(|L|+|R|)$ `presence_gate`), and `unresolved` trigger-without-recovery checks. A static validator (`DSL001`–`DSL134`) verifies field bindings, `skip_substrings` collisions, and `re._parser` AST ReDoS safety [@davis2018redos]. Candidate evaluations are pruned by basename source bucketing followed by mandatory-literal AST anchors (armed on $281/286$ default rules and conservatively disabled whenever any disjunctive branch lacks a $\ge 4$-character literal).
3. **Enrichment, recovery, and staleness:** Matched events feed `counters`, `extract_first`, `extract_each`, `aggregate`, `state_machine`, `collect_unique`, `rate`, and `stats` operators, `recovery` classification (`active`, `recovered`, `intermittent`), and `snapshot_only` badges for untimed artifacts.
4. **Shared-event clock calibration and power-state modeling:** Cross-source ordering requires verifying how each log stamps time [@lamport1978time; @paxson1998calibrating; @scheuermann2009time]. Given client sleep/wake log marks $M = \{(t_i, k_i)\}_{i=1}^{m}$ carrying printed offset $\Delta_{\text{tz}}$ and same-kind UTC epoch events $L_k$ in a local SQLite ledger, `Sift` counts nearest-neighbor anchor matches under UTC ($A_{\text{utc}}$) and local ($A_{\text{loc}}$) hypotheses within an inclusive anchor tolerance $\tau_a = 5\text{ s}$:
   $$A_{\text{utc}} = \sum_{i=1}^{m} \mathbf{1}\!\left[\min_{u \in L_{k_i}} |t_i - u| \le \tau_a\right], \qquad A_{\text{loc}} = \sum_{i=1}^{m} \mathbf{1}\!\left[\min_{u \in L_{k_i}} |(t_i - \Delta_{\text{tz}}) - u| \le \tau_a\right].$$
   With $m_{\min} = 1$ if $m = 1$ else $2$, `Sift` selects `utc` when $A_{\text{utc}} \ge m_{\min}$ and ($A_{\text{utc}} > 5 A_{\text{loc}}$ or $\Delta_{\text{tz}} = 0$), selects `local` when $\Delta_{\text{tz}} \ne 0$, $A_{\text{loc}} \ge m_{\min}$, and $A_{\text{loc}} > 5 A_{\text{utc}}$, and otherwise reports `unverified` (preventing import of ledger-only suspend intervals while preserving text-logged intervals). Diagnostic OLS drift slope (`drift_ppm`, reported when $\ge 2$ matched anchors span $\ge 600\text{ s}$) [@moon1999estimation] is distinct from drift correction: raw timestamps are never rewritten. Adjacent suspend intervals within $5\text{ s}$ are merged, activity starting within $5\text{ s}$ before full wake is excluded from dark-wake windows, and a finding is tagged `sleep_time` iff at least $90\%$ of all matched lines (retaining untimed hits in the denominator) fall inside a suspend interval or its $10\text{ s}$ post-wake settle tail.
5. **Directed dependency graph partitioning:** Over fired rules $V$ and catalog dependency pairs $E$ (where directed cycles are permitted), `RootCauseCorrelator` normalizes cross-source onset times to UTC when a verified client clock (`utc` or `local`) and device offset exist, rejects `sleep -> awake` edges ($\text{sleep}(u) \land \neg\text{sleep}(v)$), rejects temporally inverted edges ($t_0(v) - t_0(u) < -\tau_c$, $\tau_c = 30\text{ s}$), and retains untimed edges with `UNKNOWN` confidence. Fired findings partition in strict precedence order: (1) *downstream secondary* $S = \{v \in V : \deg^{-}_{E'}(v) \ge 1\}$ (keeping non-inverted cycles in $S$ without arbitrary promotion, and taking precedence over the sleep bucket while preserving `sleep_time` tags); (2) *sleep-cycle artifacts* $W = \{v \in V \setminus S : \text{sleep}(v)\}$; (3) *candidate root-cause hypotheses* $R \subseteq V \setminus (S \cup W)$ (modeled as a cause in $E$, or unmodeled `LOW`/`MEDIUM`/`INFO`); and (4) *unexplained symptoms* $U = V \setminus (S \cup W \cup R)$ (effect-only or unmodeled `HIGH`/`CRITICAL` rules lacking a fired cause) [@rfc8632].
6. **Shared serialization, exports, and integrations:** The Python API and CLI `--json-output` share a single payload serializer, accompanied by self-contained `file://` HTML reports, Markdown, CEF, deterministic PII pseudonymization (`--redact`), baseline suppressions (`--ignore`), AST-parsed Sigma Boolean import (`sift import-sigma`), and a read-only Model Context Protocol (MCP) server.

# Research impact statement

`Sift` ships $286$ default DSL detections ($281$ literal-anchored) and $482$ directed dependency pairs ($16$ standalone rules; zero multi-flag `HIGH`/`CRITICAL` pattern-lint issues) for SASE, VPN, DNS, Windows, and macOS diagnostics, alongside built-in **Palo Alto GlobalProtect** ($12$ rules, $13$ edges), **Linux `systemd` + `NetworkManager` + OpenTelemetry** ($10$ rules, $9$ edges), and **Edge IoT** ($3$ rules, $2$ edges) packs, verified across Linux, macOS, and Windows.

![Empirical power-state disambiguation, replacement 50,000-line prefilter benchmark, four-product counterfactual ablation, and 18-run temporal sensitivity grid.\label{fig:empirical}](figure_empirical.png){width="100%"}

\autoref{fig:empirical} summarizes reproducible synthetic benchmarks shipped in the repository:

- **Prefilter pruning and SASE dark-wake disambiguation (`experiments/run_prefilter_benchmark.py` & `examples/sase_darkwake_bundle`):** On a deterministic $50{,}000$-line multi-source synthetic replacement workload (`seed=20260609`; $49{,}999$ post-`skip_substrings` events yielding $14{,}299{,}715$ eligible event–rule pairs across $286$ rules, $14.30\text{M}$ naive raw pairs), source bucketing retains $3{,}975{,}777$ pairs ($27.80\%$) and AST literal anchors retain $119{,}420$ pairs ($0.84\%$), pruning $99.16\%$ of eligible candidate evaluations ($119.7\times$ reduction) with exact $286/286$ per-rule agreement (fired IDs, hit counts, recovery states, and matched record identities) against an unprefiltered reference run on this workload (\autoref{fig:empirical}b, top). On `sase_darkwake_bundle` (\autoref{fig:empirical}a), `Sift` verifies UTC timestamps ($6/6$ UTC vs. $0/6$ local anchors, $0.0\text{ s}$ residual), isolates $12$ overnight $4\text{ s}$ dark-wake bursts ($48\text{ s}$ raw burst span and $48$ hits across $3$ sleep-tagged rules within the $29{,}567\text{ s}$ / $8.21\text{ h}$ overnight suspend; `PowerTimeline` estimates $15$ activity windows totaling $51\text{ s}$ or $0.16\%$ across all $31{,}967\text{ s}$ / $8.88\text{ h}$ of suspended time, including $3 \times 1\text{ s}$ minimum-duration suspend-entry marks), rejects `sleep -> awake` edges, and compresses $57$ hits across $6$ rules into $1$ candidate root hypothesis (`ZIA-010`, $6.0\times$ finding compression).
- **Four-domain counterfactual ablation (`sift ablate`):** Holding input bundles fixed across five conditions—(1) full `Sift`, (2) no sleep isolation, (3) uncalibrated cross-source clock (retaining calibrated sleep tags while disabling UTC offset alignment), (4) sleep-filtered flat awake rule alerts, and (5) all flat rule alerts—yields candidate-root / flat-alert counts of $1/2/1/3/6$ on SASE (`ZIA-010`), $1/2/2/5/7$ on Linux+OpenTelemetry (`LNX-NET-002`, $7.0\times$), $1/2/2/6/8$ on GlobalProtect (`PAN-GP-010`, $8.0\times$), and $1/1/1/3/3$ on Edge IoT (`EDGE-001`, $3.0\times$) (\autoref{fig:empirical}b, middle).
- **Strict corpus evaluation and factorial sensitivity grid (`sift evaluate` & `experiments/run_sensor_grid.py --verify`):** Across the six-case public corpus ($4$ incidents and $2$ healthy zero-fault controls), `Sift` passes $6/6$ cases ($\text{TP}=24, \text{TN}=22, \text{FP}=0, \text{FN}=0$; $\text{Precision}=1.00$, $\text{Recall}=1.00$, $F_1=1.00$), achieving $4/4$ exact-set, ranked Top-1, and overlap incident localization ($6.0\times$ mean findings/root across $n=4$ root-bearing cases), $2/2$ healthy empty-root agreement ($0$ false positives), and $3/3$ clock and sleep-tag accuracy. Across the $18$-run sensor grid (\autoref{fig:empirical}b, bottom), all $18/18$ runs match expected boundaries ($9$ bursts: $3$ explained at $-60\text{ s}$, $6$ unexplained when absent or delayed $+60\text{ s} > 30\text{ s}$ tolerance). These synthetic controls verify deterministic algorithmic behavior rather than operational field accuracy or external clinical/industrial adoption, which remain bounded by domain rule coverage [@landauer2024critical].

# AI usage disclosure

Generative AI tools assisted in developing and auditing `Sift`: Anthropic Claude (including Claude Code) and Google Gemini (via Antigravity) assisted with refactoring, scaffolding optional analysis and research modules (`triage.py`, `anomaly.py`, `cef.py`, `compare.py`, `trends.py`, `watcher.py`, `redaction.py`, `authoring.py`, `ablation.py`, `evaluation.py`, `sigma_import.py`, and `experiments/`), authoring regression tests, and revising manuscript prose and figures; a ChatGPT-assisted technical audit prompt specified post-submission verification and manuscript-reconciliation checks. Exact historical model sub-versions from prior sessions are unrecorded where not logged in commits. Automated verification covered DSL schema validation, static pattern linting, unit/integration tests, two-stage prefilter reference equivalence, counterfactual ablations, and strict corpus evaluation; final maintainer sign-off applies upon human review of local post-submission revisions.

# Acknowledgements

This work received no external financial support.

# References
