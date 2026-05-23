# Detection definitions

*Last refreshed: 2026-05-01 — manifest v2.7, 200 detections.*

This directory holds Sift's detection rules, the cause-effect
correlation graph, and the supporting metadata files. Each detection
YAML defines a category-grouped set of `detect:`-block rules that the
DSL engine runs against the unified event stream.

For *how to write a detection*, see `AUTHORING_GUIDE.md`. For *what
the engine does with them*, see `../ARCHITECTURE.md`. This file is
the per-file map and the at-a-glance schema reference.

## File layout

| File | Prefix(es) | Count | Purpose |
|---|---|---|---|
| `authentication.yaml` | AUTH-*, EAP-*, ENROLL-* | 8 | Authentication, enrollment, 802.1X |
| `cisco_secure_client.yaml` | CSC-* | 13 | AnyConnect / Cisco Secure Client coexistence + DPD/storm |
| `connectivity.yaml` | DISC-*, NET-*, SLEEP-*, TUNNEL-*, CONN-*, STORM-* | 22 | Disconnects, network, sleep/wake, tunnels |
| `dns.yaml` | DNS-* | 5 | DNS resolution and PAC DNS failures |
| `macos.yaml` | MAC-* | 45 | macOS-specific (NE filters, UPM, keychain) |
| `network_state.yaml` | NET-030..039 | 10 | Windows network-state snapshot evidence |
| `system.yaml` | SYS-*, LNX-* | 13 | Cross-platform system + Linux-specific |
| `vpn.yaml` | VPN-* | 5 | AnyConnect conflict and coexistence |
| `windows.yaml` | WIN-*, MDM-*, WLAN-*, NLA-*, NCSI-* | 22 | Windows, Intune MDM, WLAN, NLA/NCSI |
| `zia.yaml` | ZIA-*, PAC-*, ZDX-*, ZCC-*, TLS-*, M365-*, PERF-*, CONN-* | 21 | ZIA proxy, PAC, ZDX, performance — includes ZIA-009/010 echo-timeout-storm pair (2026-04-29) |
| `zpa.yaml` | ZPA-* | 11 | ZPA app segments, DNS, broker |
| `cause_effects.yaml` | — | 286 pairs | Cause-effect correlation graph |

Counts include detections through manifest v2.7. Run
`python3 -m zscaler_analyzer --validate-detections` to print the
authoritative current totals.

### Supporting files (not detection definitions themselves)

| File | Purpose |
|---|---|
| `detections_manifest.yaml` | Top-level manifest version + per-file version + changelog |
| `categories.yaml` | Category → log_sources auto-expansion mapping (so a `Network`-category detection automatically pulls Zscaler logs + PowerShell snapshots + EVTX-CSV + Cisco DART without each rule re-listing them) |
| `trace_events.yaml` | Trace-event enrichment patterns (provider+EventID → human description) |
| `trace_detections.yaml` | Trace-derived findings (pcap, ETL, WFP) — loaded separately by `deep_analysis.py` |
| `bypass_sequences.yaml` | Bypass-detection sequences |
| `dsl_examples.yaml` | DSL grammar reference / starter examples |

## Schema (DSL-only)

All 200 current detections use the DSL `detect:` block. The legacy
top-level `patterns:` field is no longer accepted — the validator
rejects detections without `detect:`.

Minimum viable detection:

```yaml
- id: SOME-NNN                         # Unique ID
  name: Short human-readable title
  severity: HIGH                       # CRITICAL | HIGH | MEDIUM | LOW | INFO
  category: Disconnect                 # Free-form grouping label
  description: |
    One paragraph in present tense saying what the underlying problem
    is and why it matters to the user.
  log_sources:
    - ZSATunnel.*\.log
  detect:
    match:
      any_of:
        - 'literal_anchor.*specific_thing'
      sources:
        - ZSATunnel.*\.log
  fixes:
    - 'IMMEDIATE: short, action-oriented step the user can take now.'
    - 'LONGER-TERM: structural fix that requires admin action.'
    - 'VERIFY: how to confirm the fix worked.'
```

Full field reference and the worked example for ZIA-009 are in
`AUTHORING_GUIDE.md`. The four DSL operators (`match`, `burst`,
`correlate`, `unresolved`) are documented in `../DSL_DESIGN.md`.

## Severity guidelines

| Severity | When to use |
|---|---|
| **CRITICAL** | Service is down right now and traffic is failing. Tunnel down, auth failed, security control bypassed. |
| **HIGH** | Significant degradation or imminent failure. Reconnect loops, DNS completely unresolved, required driver missing. |
| **MEDIUM** | Noteworthy issue but service still works. Coexistence detected, rate limiting active, stale config loaded. |
| **LOW** | Brief / transient / cosmetic issue. Single short disconnect, normal state change. |
| **INFO** | Purely informational. Client version, feature enabled, no action needed. |

When in doubt, downgrade. A wrongly-CRITICAL detection clutters the
top of every report; a wrongly-LOW one just shows up further down the
list.

## Cause-effect graph

`cause_effects.yaml` is a flat list of `[cause_id, effect_id]` pairs.
When both a cause and effect detection fire and the cause's first hit
precedes the effect's first hit, the effect is marked **secondary**
in the report.

Add an edge when:

- There's a real temporal-and-mechanistic dependency (`ZIA-009 → ZIA-003` because the storm causes the rapid-flapping pattern).
- One detection is the canonical "explainer" for another.

Don't add an edge when:

- Two findings are *concurrent symptoms* of a third cause.
- The relationship is speculative.
- The pair is already covered by a transitive chain.

The graph is acyclic — the validator rejects cycles.

## Quality gates

Three checks before committing a detection change:

```bash
# 1. DSL schema + cause-effect graph validation:
python3 -m zscaler_analyzer --validate-detections

# 2. Static lint over patterns (run from build5 root):
python3 tools/audit_detection_patterns.py --min 1

# 3. Behavioral test against a real bundle:
python3 -m zscaler_analyzer --analyze-dir /path/to/bundle --verbose
```

Each catches a different class of mistake. Details in
`AUTHORING_GUIDE.md` § "Quality gates".

## Versioning

Two layers:

- **Manifest version** — top-level `version:` in `detections_manifest.yaml`. Currently v2.7. Bump on every coherent set of detection changes.
- **Per-file version** — entries in `detections_manifest.yaml::files:` map. Bump the file's version when its detections change.

The GUI Detection Editor surfaces both: the manifest version next to
the count of detections at the top of the list, and the per-file
version next to the File dropdown when a detection is selected.

## What changed (recent)

- **2026-05-01 (v2.7)**: Reverted CSC-014 (AnyConnect Socket Filter Code-Sign Failure on macOS) — the bundle that motivated it was actually the route-table-overwrite pattern already covered by CSC-002 + CSC-009. Code-sign signatures in `acsock.log` were a benign reload during cleanup, not a fault.
- **2026-05-01 (v2.6)**: ZPA-003 broadened — added three new patterns to catch sustained read-side timeouts (`ZpnBrokerConn:0:Zpn socket read failed!.*Error: 60.*Timeout`), the UPM event signature (`zcc_zpa_failed_read_error`), and the all-brokers-cycling case (`connect timed out` near broker / `zpath.net`). Description rewritten to distinguish ZPA-003 (cannot recover) from MAC-022 (state flap, recovers between flips). Added home-router / ISP path-block diagnostic to fixes.
- **2026-04-29 (v2.5)**: ZIA-009 (Echo Timeout Storm) + ZIA-010 (Aggressive Forwarding-Profile Timeouts) added; cause-effect edges `[ZIA-010, ZIA-009]`, `[ZIA-009, ZIA-003]`, `[ZIA-009, DISC-001]`, `[ZIA-009, ZPA-002]` added. VPN-004 patched to remove six over-broad patterns.
- **2026-04-28 (v2.4)**: CSC-011/012/013 added (DPD failure, tunnel-termination storm, generalized reconnect storm). PAC-001 split into server-substituted vs client-substituted template variables.
- **2026-04-28 (v2.3)**: 6 new macOS detections (MAC-040..045). NET-003 / SYS-001 / SYS-002 / ZDX-002 / LNX-* / WIN-002 false-positive sweeps. 9 detections gained `recovery:` blocks.
- **2026-04-27 (v2.2)**: 10 new network-state-snapshot detections (NET-030..039). `categories.yaml` introduced.
- **2026-04-23 (v2.1)**: NET-026 (proxy CONNECT storm) and ZIA-008 (ZPHM port exhaustion) added.

Full audit history is in `../AUDIT_DETECTIONS.md`.

## See also

- **`AUTHORING_GUIDE.md`** — how to write a new detection (with worked example).
- **`../ARCHITECTURE.md`** — how detections fit into the analyzer pipeline.
- **`../DSL_DESIGN.md`** — full grammar of the `detect:` block.
- **`../AUDIT_DETECTIONS.md`** — chronological detection-quality changelog.
- **`../tools/audit_detection_patterns.py`** — the static lint described above.
