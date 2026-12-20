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

`Sift` is an open-source Python library (`import sift`) and command-line engine for deterministic replay and causal root-cause analysis of heterogeneous offline telemetry. Given a folder or archive of text logs, OpenTelemetry (`OTLP`) records, binary OS traces, packet captures, and SQLite event ledgers, `Sift` evaluates declarative temporal rules, empirically tests UTC versus local clock hypotheses against shared sleep/wake anchors, isolates activity inside host suspend intervals, and partitions findings across a directed dependency graph into candidate root causes, downstream secondary effects, unexplained symptoms, and sleep-cycle artifacts. Built-in counterfactual ablation (`sift ablate`) and corpus evaluation (`sift evaluate`) quantify how clock alignment, sleep isolation, and temporal windows affect diagnostic accuracy.

# Statement of need

Operational logs were rarely designed for causal inference. Timestamp conventions differ across user-space daemons and kernel traces, configuration dumps embed strings identical to error messages, and retry storms inflate alert counts by an order of magnitude [@oliner2012advances; @yuan2010sherlog]. Researchers evaluating fault-localization rules, anomaly detectors, or language-model troubleshooting agents face a recurring methodological bottleneck: measuring the effect of a diagnostic policy requires holding an input bundle fixed while varying burst windows, clock assumptions, and dependency graphs against preserved line-level evidence [@landauer2024critical].

`Sift` provides both an importable Python research API and an air-gapped CLI/GUI toolkit requiring only `PyYAML` at runtime:

```python
from sift import analyze_bundle, evaluate_corpus, run_ablation

run = analyze_bundle("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
ablation = run_ablation("examples/linux_systemd_bundle", product_dir="examples/linux_systemd_product")
metrics = evaluate_corpus(["regression/synthetic_benchmark_corpus.yaml"])
```

Investigators can retarget `Sift` to any software stack via a declarative product folder (`product.yaml`, `detections/*.yaml`, `cause_effects.yaml`), translate community `Sigma` rules (`sift import-sigma`), and emit reproducible Markdown, CSV, JSON, HTML, or ArcSight CEF artifacts without deploying an indexing server.

# State of the field

Open-source telemetry tools address distinct layers of this workflow (\autoref{tab:comparison}). `Drain` and `Loghub` standardize unsupervised template mining [@he2017drain; @zhu2019tools], while sequence models such as `DeepLog` learn statistical anomalies over parsed log events [@du2017deeplog]. `Sentinel` introduces fail-fast statistical signal validation (variance, IQR, and feature predictability checks over `pandas` DataFrames) prior to fitting unsupervised or deep outlier detectors (`scikit-learn`, `PyTorch`) on enterprise and ZTNA logs [@alvarez2026sentinel]. For forensic and signature workflows, `Plaso` builds disk super-timelines [@plaso], `Zeek` extracts network-protocol records [@paxson1999bro], `Hayabusa` matches rules over Windows Event Logs [@hayabusa], and `Sigma`/`pySigma` transpile portable signatures into SIEM queries [@sigma; @pysigma]. Classical fault-localization graphs model symptom propagation [@katzela1995schemes; @steinder2004survey; @bahl2007sherlock; @soldani2022anomaly], yet generally assume synchronized clocks and continuously active hosts.

| Capability | Drain | Plaso | Hayabusa | Sigma / pySigma | Sentinel | **Sift** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Offline archive, binary trace & OTLP replay | -- | Yes | EVTX | Backend-dep. | Tabular logs | **Yes** |
| Pre-analysis telemetry signal validation | -- | -- | -- | -- | Statistical | **Temporal** |
| Shared-event UTC/local clock calibration | -- | -- | -- | -- | -- | **Yes** |
| Host suspend / dark-wake isolation | -- | -- | -- | -- | -- | **Yes** |
| Typed temporal burst, join & recovery DSL | -- | -- | Partial | Correlation | ML outliers | **Yes** |
| Directed causal partitioning & ablation | -- | -- | -- | -- | -- | **Yes** |
| Sigma import & deterministic PII redaction | -- | -- | -- | Native / -- | -- | **Yes** |

: Comparison of representative open-source log and diagnostic tools.\label{tab:comparison}

`Sift` complements statistical anomaly pipelines like `Sentinel` by targeting deterministic, cross-layer root-cause attribution: it validates temporal parseability and record-collapse integrity up front, calibrates mixed UTC/local clocks, isolates host sleep intervals, and partitions explicit failure hypotheses across a causal DAG with zero ML runtime dependencies (`PyYAML` only).

# Software design

`Sift` v3.8.1 runs on Python 3.10–3.14 through a six-stage pipeline (\autoref{fig:pipeline}).

![Sift's six-stage replay pipeline and four-way finding classification.\label{fig:pipeline}](figure_pipeline.png){width="100%"}

1. **Multi-format collection and fail-fast signal validation:** `LogCollector` streams `.zip` and `.tar.gz` bundles, rotated `*_log.zip` and `.log.gz` archives, and UTF-8/UTF-16 OS exports under path-traversal, symlink, file-count ($10{,}000$), and decompressed-byte ($2\text{ GiB}$ bundle; $512\text{ MiB}$ member) caps. It merges wrapped continuation lines, computes bundle `signal_quality` readiness (timestamp parse ratio, temporal span, and record-collapse warnings), and normalizes text logs, OpenTelemetry `resourceLogs`/`resourceSpans` (`.otlp.jsonl`), `.evtx`, `.pcap`/`.pcapng`, `.etl`, `.har`, `.ips`, and SQLite rows into `Event` objects.
2. **Typed temporal DSL, AST prefiltering, and ReDoS verification:** Rules combine `match` (with `not_any_of` exclusions), sliding-window `burst`, temporal `correlate` joins (including linear $O(|L|+|R|)$ `presence_gate` mode), and `unresolved` trigger-without-recovery checks with `enrich` aggregations. A static compiler (`DSL000`–`DSL115`) verifies field bindings and `skip_substrings` collisions. To prevent catastrophic backtracking [@davis2018redos], `Sift` inspects `re._parser` ASTs to reject nested quantifiers and ambiguous repeated alternations while extracting mandatory literal substrings that arm a fast prefilter on $281/286$ ($98.3\%$) default rules.
3. **Shared-event clock calibration and power-state modeling:** Cross-source causal ordering requires verifying how each log stamps time [@lamport1978time; @paxson1998calibrating; @scheuermann2009time]. Given client sleep/wake log marks $M = \{(t_i, k_i)\}_{i=1}^{m}$ bearing printed offset $\Delta_{\text{tz}}$ and UTC epoch events $L_k$ in a local SQLite ledger, `Sift` counts anchor agreements under UTC ($A_{\text{utc}}$) and local ($A_{\text{loc}}$) hypotheses within $\tau_a = 15\text{ s}$:
   $$A_{\text{utc}} = \sum_{i=1}^{m} \mathbf{1}\!\left[\min_{u \in L_{k_i}} |t_i - u| \le \tau_a\right], \qquad A_{\text{loc}} = \sum_{i=1}^{m} \mathbf{1}\!\left[\min_{u \in L_{k_i}} |(t_i - \Delta_{\text{tz}}) - u| \le \tau_a\right].$$
   With $m_{\min} = \min(2, m)$, `Sift` selects `utc` when $A_{\text{utc}} \ge m_{\min}$ and ($A_{\text{utc}} > 5 A_{\text{loc}}$ or $\Delta_{\text{tz}} = 0$), selects `local` symmetrically, and otherwise reports `unverified` alongside anchor residuals and linear clock-drift slope (ppm) [@moon1999estimation]. Suspend intervals and dark-wake windows are reconstructed from power notifications and calibrated ledger rows; a finding is tagged `sleep_time` iff at least $90\%$ of its matches (retaining untimed hits in the denominator) fall inside a suspend interval or its $10\text{ s}$ wake tail.
4. **Cycle-safe causal partitioning and outputs:** Over fired rules $V$ and catalog dependencies $E$, `RootCauseCorrelator` retains edge $(u, v) \in E \cap (V \times V)$ iff UTC-normalized lead time satisfies $t_0(v) - t_0(u) \ge -\tau_c$ ($\tau_c = 30\text{ s}$) and $\neg(\text{sleep}(u) \land \neg\text{sleep}(v))$. Vertices with $\deg^{-}_{E'}(v) \ge 1$ become *downstream secondary* ($S$); non-inverted directed cycles remain in $S$ rather than promoting an arbitrary member. Remaining vertices $V \setminus S$ partition with sleep precedence into *sleep-cycle artifacts* ($W$), *candidate root causes* ($R$), and *unexplained symptoms* ($U$, effect-only or unmodeled `HIGH`/`CRITICAL` rules lacking a fired cause) [@rfc8632]. Outputs include `file://` HTML reports with interactive SVG causal graphs, JSON, Markdown, CEF, deterministic PII pseudonymization (`--redact`), and a read-only Model Context Protocol (MCP) server.

# Research impact statement

`Sift` includes $286$ declarative DSL detections ($13$ binary trace rules) and $482$ directed dependency pairs for enterprise SASE, VPN, DNS, Windows, and macOS diagnostics, plus vendor-neutral **Linux `systemd` + `NetworkManager` + OpenTelemetry** ($10$ rules, $9$ edges) and **Edge IoT** packs, verified by $214$ automated tests across Linux, macOS, and Windows.

![Empirical replay, prefilter pruning, counterfactual ablation, and 18-run temporal sensitivity results.\label{fig:empirical}](figure_empirical.png){width="100%"}

\autoref{fig:empirical} summarizes three reproducible benchmarks shipped in the repository:

- **Prefilter pruning and dark-wake disambiguation (`examples/sase_darkwake_bundle`):** On a $50{,}000$-line multi-source bundle ($14.30\text{M}$ naive event–rule pairs), source bucketing and AST literal prefiltering prune $96.1\%$ of evaluations ($25.5\times$ reduction) without false negatives. On the SASE dark-wake fixture (\autoref{fig:empirical}a), `Sift` verifies UTC timestamps ($6/6$ UTC vs. $0/6$ local anchors, $0.0\text{ s}$ residual), isolates $48$ overnight failures across $15$ dark-wake pulses ($0.16\%$ active duty cycle over $8.88\text{ h}$), rejects `sleep -> awake` edges, and compresses $57$ hits across $6$ rules into $1$ active root cause (`ZIA-010`, $6.0\times$ alert compression).
- **Counterfactual pipeline ablation (`sift ablate` on `examples/linux_systemd_bundle`):** On a mixed-clock Linux + OpenTelemetry cascade (\autoref{fig:empirical}b, middle)—where local `(+0200)` DHCP lease loss (`LNX-NET-002`) triggers UTC `systemd-resolved` `SERVFAIL`, an OTLP gRPC `DEADLINE_EXCEEDED` burst, circuit-breaker trip, and `systemd` watchdog throttling—Full `Sift` isolates the exact root cause ($7.0\times$ compression). Disabling power isolation leaks an overnight S3 dark-wake NTP fault (`2` roots), disabling clock calibration inverts `LNX-NET-002 -> LNX-DNS-001` by $2\text{ h}$ (`2` roots), and disabling causal correlation inflates output to $5$–$7$ alerts.
- **Multi-domain evaluation and factorial sensitivity grid (`sift evaluate` & `experiments/run_sensor_grid.py --verify`):** Across the four-case labeled corpus (including a zero-fault healthy baseline), `Sift` achieves $\text{Precision} = 1.00$, $\text{Recall} = 1.00$, $F_1 = 1.00$, and $100\%$ exact root-cause localization. Across the $3 \times 2 \times 3$ field-sensor grid (\autoref{fig:empirical}b, bottom), all $18/18$ runs match expectations around the $120\text{ s}$ window boundary and $30\text{ s}$ inversion tolerance. Synthetic benchmarks verify deterministic algorithmic behavior, whereas operational diagnostic accuracy remains bounded by domain rule quality [@landauer2024critical].

# AI usage disclosure

Generative AI tools—specifically Anthropic Claude (including Claude Code) and Google Gemini / Antigravity—assisted with software refactoring, scaffolding optional analysis and evaluation modules (`triage.py`, `anomaly.py`, `cef.py`, `compare.py`, `trends.py`, `watcher.py`, `redaction.py`, `authoring.py`, `ablation.py`, `evaluation.py`, `sigma_import.py`), writing unit tests, and editing manuscript prose. All architectural decisions, DSL semantics, clock and power-state algorithms, domain detection rules, security controls, and benchmark claims were directed, reviewed, and verified by the human author against the static quality gates and $214$-test automated suite.

# Acknowledgements

This work received no external financial support.

# References
