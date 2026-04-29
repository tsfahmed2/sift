# Sift — Project Handoff

**User:** Tausif Ahmed Khan
**Build target:** macOS (primary), Windows, Linux
**Compiled artifact:** `Sift.app` (`./build.sh --gui --app`)
**Internal Python package:** `zscaler_analyzer/` (kept as-is for import compatibility; not exposed to users)
**Manifest version:** **2.4** — 199 detections, 280 cause-effect pairs

---

## What Sift is

A YAML-driven log diagnostics engine for Zscaler Client Connector (and product-agnostic by design — point it at a different `product.yaml` to retarget). Reads a bundle of logs, runs detections against them, generates a unified HTML report with findings + interactive evidence browser + master timeline.

The detection engine has two parallel paths:

1. **Legacy multiprocess scanner** — runs `patterns:` regex lists across all log lines.
2. **DSL engine** (`detection_dsl/`) — runs `detect: { match | burst | correlate | unresolved }` with `enrich:` blocks against a unified Event stream that includes both log lines AND parsed trace events (EVTX, ETL, PCAP, DART, sysdiagnose, etc.).

A detection with both `patterns:` and `detect:` runs through the DSL engine; legacy `patterns:` is kept as documentation / regression safety net during migration.

See `ARCHITECTURE.md` for the full design.

---

## Current state

### Build artifacts
- **`sift_gui.py`** — GUI entry point (renamed from `zscaler_analyzer_gui.py` to strip Zscaler branding from the build artifact). The internal Python package name `zscaler_analyzer/` is unchanged because renaming would touch ~140 imports.
- **`sift_gui.spec`** — PyInstaller spec, emits `sift_gui` binary.
- **`build.sh` / `build.bat`** — both updated to reference `sift_gui.py`. `build.sh --gui --app` produces `Sift.app/Contents/MacOS/sift_gui`.
- **`product.yaml`** — at `analyzer_name: "Sift"`, `product_name: "endpoint client"`. All visible UI strings are config-driven.

### Detection set (199 total, manifest v2.4)
- **`cisco_secure_client.yaml`** — CSC-001..013 covering certificate errors, HTTP transport errors, file/socket errors, browser proxy config, route-15 reconnect loops, dynamic split-tunnel churn, **DPD failures (CSC-011)**, **tunnel termination storms (CSC-012)**, **reconnect storms / any reason code (CSC-013)**.
- **`macos.yaml`** — MAC-001..045 including the 6 macOS-specific signals added 2026-04-28 (ZDP not installed, DDIL empty config, keychain miss, TMS retry storm, ZNotificationManager suppression, ZDX log-fetch failures).
- **`network_state.yaml`** — NET-030..039 for Windows network-state snapshot evidence (multi-homed routing, ghost adapters, WFP blocks on Zscaler IPs, etc.).
- **`zia.yaml`** — PAC-001 + PAC-001-DSL distinguish server-substituted (`${secondary_gateway}`) from client-substituted (`${ZAPP_TUNNEL2_BYPASS}`) template variables. Only server-side variables flag bugs.
- **NET-003 firewall blocking** — tightened to require Zscaler-endpoint context; recovery block resolves on `ZPHM:.*Healthy SME IP`.
- **LNX-* (Linux detections)** — `log_sources:` no longer matches Windows `C:\ProgramData\Zscaler\` paths via the unanchored `zscaler.*\.log` regex. Patterns require literal `/dev/net/tun` or `TUNSETIFF`. Added `platforms: [linux]` tag.
- **WIN-002 ZDP** — re-scoped Windows-only.
- **9 detections gained `recovery:` blocks** (PAC-001, MAC-001, MAC-005, MAC-010, VPN-001, BYP-001, AUTH-001, SYS-007, SYS-015).
- **15 new cause-effect edges** chain CSC-011 → CSC-013/CSC-012 → NET-001/AUTH-005/ZIA-003/BYP-002.

### Memory safeguards (added after 89 GB RSS event)
- **`limits.max_lines_per_source: 500000`** in `product.yaml` — `source_lines_index` is built via `collections.deque(maxlen=N)` so the per-source line dict can't grow unboundedly on multi-week log corpora.
- **`Event` dataclass uses `slots=True`** — saves ~30 bytes/instance × 10M+ events on big bundles.
- **RSS watchdog** — Sift logs `[RSS] before scan / after source index / after detection passes` so the next memory event has a paper trail naming the responsible phase.
- **`--max-lines` CLI flag** caps the collector before indexing.
- **Phase log + tracemalloc + RSS timeline + source stats** — `--diagnostic <prefix>` writes four artifacts every run: `phase_log.txt`, `tracemalloc_top.txt`, `rss_timeline.csv`, `source_stats.csv`. These are the canonical inputs for the next "why is it slow / why is it fat" investigation. See *Live freeze investigation* below for an example.

### Key recent fixes
- **PAC-001 hit-count inflation** (4861 → 1 on real bug). Broad `(?:PROXY|DIRECT|SOCKS)\s+\S+` patterns moved out of `detect.match` into `enrich.aggregate` only.
- **Master-timeline datetime crash** (`can't compare offset-naive and offset-aware datetimes`) when EVTX events with TZ-aware timestamps mixed with TZ-naive log lines. Strips tzinfo before sort.
- **CLI validator** allows DSL-only detections (`detect:` present, `patterns:` absent). At least one of the two must be present.
- **Schema** recognizes `platforms:` as a top-level documentation field.

---

## Live freeze investigation (2026-04-28 PM)

Steve Nahra's bundle reproduces a "Sift is Not Responding" freeze on the GUI. The analyzer subprocess is alive — it just runs for ~5 min while pinning 1.3 GB RSS, and the GUI's `Text` widget gets pressured enough that macOS marks the window unresponsive. Four root causes, ranked by leverage:

1. **`auto_extract_pac_content` runaway state** — `enterprise_config.py:418`. Default `max_scan=0` means scan the entire 768k-line corpus. Worse, the PAC-end heuristic at line 460 keys off `brace_depth <= 0`; if any subsequent log line has imbalanced braces (PAC body interleaved with timestamped log injections, JSON config dumps, etc.), `in_pac` stays True forever and `current_pac` accumulates millions of lines. The final `"\n".join(current_pac)` is the **96 MB / 5-block** allocation the tracemalloc snapshot blames at scan_start. Fix: cap `current_pac` length (e.g. 50k lines), tighten the end-detection (require multiple consecutive timestamped log lines before exiting, or require an explicit `}` closing the FindProxyForURL function).

2. **Realpath dedupe misses content duplicates** — `collectors.py:517`. `if real in seen_paths` only catches symlinks. Steve's bundle has both `Zscaler-2026-04-28-14-32-40/` and `Zscaler-2026-04-28-14-32-40 copy/` as real directories with the same files inside; every large `ZSATunnel_*.log.zip` is parsed twice. `source_stats.csv` confirms it. Fix: dedupe on `(basename, size, mtime)` or content hash before scheduling parallel work.

3. **Full in-memory line list** — `collectors.py:316` holds 127.9 MB / 22,890 blocks for the entire run. `decoders.py:1033` (`_decompress_log_zip`) loads the full zip member into memory and accumulates every line into `lines: List[str]`. Combined with the PAC scanner's `_text_lines = [t[1] for t in all_lines]` copy in `cli.py:665`, peak holds two full copies of the corpus. Fix: stream lines through `detect()` rather than building a flat list; or at minimum avoid the `_text_lines` second copy by passing an iterator.

4. **GUI Text widget pressure under verbose flood** — `sift_gui.py:2125`. The bounded `queue.Queue(maxsize=10000)` + 200-lines-per-tick drain prevents the 21 GB Tk after-queue leak from before, but `Text.delete("1.0", "1001.0")` on a 5000-line widget still blocks the main thread for tens of ms each trim, and trims happen many times per second under verbose mode. The OS marks the window "Not Responding" after the loop misses a few event ticks. Fix: send only INFO+ to the GUI in verbose mode (keep DEBUG in the file log only), or render to a `tk.Text` with `state=disabled` + chunked-paragraph inserts instead of per-line.

The phase log shows the analyzer makes it past `after_source_index` and runs detectors steadily through to MAC-002 — the work isn't deadlocked, it's just slow + memory-pressured + UI-flooded. Killing the freeze means making the analyzer faster *and* lighter on the GUI's event loop.

---

## Open items

### Pending design improvements (not blockers)
- **17 orphan detections** in `cause_effects.yaml` (per validator warning): MAC-040..045, CSC-009-DSL, MDM-001-DSL, NCSI-001-DSL, NET-011-DSL, STORM-001-DSL, others. Add edges as natural relationships surface in the field.
- **Internal package rename** — `zscaler_analyzer/` is the import-time module name. Renaming to `sift/` would touch ~140 imports across the codebase + every Nuitka `--include-package` flag + every PyInstaller hidden-import. Out of scope for branding-strip; revisit if/when Sift retargets a non-Zscaler product as primary.
- **Internal attribute names** like `sysinfo.zscaler_ver` and helper `_get_zscaler_version()` — only visible in `--verbose` debug output. Same renaming-cost concern as above.

### Audit nitpicks (see `AUDIT_DETECTIONS.md` for full list)
- timeline.yaml ZPHM HTTP 401/403 pattern unanchored.
- VPN-001 unanchored "iface ip:" patterns.
- timeline.yaml ZPA_APP nested-brace regex fragile to JSON format drift.

### Performance / UI freeze items (from 2026-04-28 PM investigation)
- **`enterprise_config.py:418` — PAC scanner runaway.** `auto_extract_pac_content` defaults `max_scan=0` and uses brace-depth as the only end-of-PAC signal. On bundles where the PAC body interleaves with timestamped log lines, `in_pac` latches on for the rest of the corpus and produces a multi-MB string (96 MB observed in tracemalloc).
- **`collectors.py:517` — dedupe misses content duplicates.** Realpath-only check lets `X/` + `X copy/` sibling directories both flow through, doubling parse work on bundles that include a backup copy alongside the original.
- **`decoders.py:1033` + `collectors.py:316` — full corpus held in memory.** `_decompress_log_zip` reads each zip member with `member.read()` then `.splitlines()`; combined with `cli.py:665`'s `_text_lines = [...]` copy, peak holds two full copies of the line list (127.9 + 67.6 MB observed).
- **`sift_gui.py:2125` — Text-widget trims block the Tk main loop.** Bounded queue prevents the old after-queue leak, but per-tick `Text.delete` over thousands of lines still drops enough event ticks that macOS marks the window unresponsive under verbose flood. Consider routing DEBUG to file-only.

---

## Live case file (in progress as of 2026-04-28)

**User: Steve Nahra (`U88BWW`) at GEICO.**
- Symptom: Amazon Connect "Initialization Failed" disconnects every 15-30 min.
- Mechanism: AnyConnect's tunnel to corporate VPN concentrator (`sslvpn.private.geico.com` → `162.217.36.67`) repeatedly fails Dead Peer Detection. Each failure tears down the tunnel; all 142 of his TCP sessions (bound to AnyConnect's adapter IP) RST simultaneously. Amazon Connect's WebSocket dies.
- Evidence: 24+ DPD failures across the 7-11 EDT and 14-18 EDT capture windows on 2026-04-28. ZSA-side flapping (1,623 AUTH-005, 97 ZIA-003, 1,232 WIN-005) is downstream of the AnyConnect tunnel instability.
- Detected by: CSC-011 (DPD), CSC-012 (tunnel termination), CSC-013 (reconnect storm), all confirming the chain. Original Sift on the bundle missed this because (a) AnyConnect logs weren't in the bundle, (b) no detection existed for `TUNNELPROTOCOLDPDMGR_ERROR_NO_DPD_RESPONSE`. Both gaps now closed.
- Per-user workaround: `vpncli.exe disconnect` when not actively using internal-only apps (Amazon Connect, M365, public internet don't need AnyConnect since ZSA is up).
- Long-term fix: AnyConnect admin team to (a) move user to split-tunnel group policy, OR (b) add Zscaler IP ranges (104.129.192.0/20, 136.226.0.0/16, 147.161.128.0/17, 165.225.0.0/17, 165.225.192.0/18, 185.46.212.0/22, 199.168.148.0/22) as split-exclude routes on the ASA/FTD. Additionally, investigate whether DPD failures are path-specific (Cox CGNAT NAT timeout, Wi-Fi 6E DBS driver instability, or concentrator overload).

---

## Where things live

```
work/
├── ARCHITECTURE.md          # System design, layers, configs, DSL grammar
├── AUDIT_DETECTIONS.md      # Detection quality audit (living doc)
├── HANDOFF.md               # This file
├── DSL_DESIGN.md            # DSL grammar reference
├── QUICK_START_TESTS.md     # Quick smoke tests
├── CLAUDE.md                # LLM behavioral guidelines
├── product.yaml             # Branding, log file patterns, skip_substrings, limits
├── timeline.yaml            # Connectivity-timeline state classifier
├── sift_gui.py              # GUI entry point
├── sift_gui.spec            # PyInstaller spec
├── build.sh / build.bat     # Build scripts (Nuitka primary, PyInstaller alt)
├── batch_analyze.py         # Multi-bundle batch driver
├── gap_exclusions.yaml      # PAC bypass list config
├── zscaler_analyzer/        # Internal Python package (52 modules)
│   ├── analysis.py          # IssueDetector, RootCauseCorrelator
│   ├── collectors.py        # LogCollector + wrapped-line joiner
│   ├── trace_parsers.py     # 9+ trace formats
│   ├── client_os_parsers.py # plist, har, ips, reg, wer, sysdiagnose, dmp, tracev3
│   ├── findings.py          # Finding dataclass + evidence_window
│   ├── timeline_report.py   # Unified HTML report
│   ├── master_timeline.py   # Trace+finding+state interleaved timeline
│   └── detection_dsl/       # DSL engine (match/burst/correlate/unresolved + enrich)
└── detections/              # 18 YAML files, 199 detections, 280 cause-effect pairs
```

The shippable bundle lives at `/sessions/happy-sleepy-pasteur/mnt/.zscaler_analyzer/sift_refactor_complete.zip`.
