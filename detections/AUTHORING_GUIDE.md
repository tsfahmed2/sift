# Detection Authoring Guide

*Last refreshed: 2026-12-20 — reflects manifest v3.1.2 / 286 detections / 482 cause-effect pairs.*

This guide is for the person who has just opened a Sift report, spotted a
real-world failure pattern not yet covered, and wants to add it. It walks
through the mental model, the YAML schema, and the quality gates you
need to clear before merging.

If you only have ten minutes, jump straight to
[Worked example: how ZIA-009 was authored](#worked-example-how-zia-009-was-authored)
— it covers the full lifecycle of a real detection added in this build.

---

## Why detections look the way they do

A detection answers three questions for the analyst reading a report:

1. **What broke?** (`name`, `description`)
2. **How do we know?** (`detect.match.any_of` patterns + matched evidence)
3. **What do we do?** (`fixes`)

Everything else in the schema — `severity`, `category`, `log_sources`,
`enrich`, the cause-effect graph — is plumbing that helps the report
prioritize, deduplicate, and explain. Detections that get those three
questions right are useful even if the plumbing is sparse. Detections
that overmatch the first question or wave hands at the third question
are *worse than nothing* because they crowd out real findings.

The single biggest authoring mistake is matching too broadly: writing
patterns that fire on healthy log lines as well as broken ones. The
[Quality gates](#quality-gates) section codifies the checks that keep
that from happening.

---

## Mental model: DSL, not legacy patterns

Sift originally had two parallel detection paths — a legacy regex
scanner driven by a top-level `patterns:` field, and a newer DSL engine
driven by a `detect:` block. **The migration is complete.** All 286
current detections use only the DSL. Never reintroduce top-level
`patterns:` in a new YAML — the engine's CLI validator now requires a
`detect:` block on every detection.

The DSL gives you four operators under `detect:`. In practice you'll
almost always use the first.

| Operator | When to use | Example |
|---|---|---|
| `match` | One or more regex patterns; finding fires when ≥1 line matches (or ≥`threshold` lines if specified). | VPN-004, CSC-006, most current detections |
| `burst` | Same as match but with built-in time-window semantics for storm detections. | (rarely used today; storms are usually `match` + `threshold`) |
| `correlate` | Finding fires only when pattern A is followed by pattern B within window N. Used to express cause+effect within a single detection. | (advanced; few examples in the current set) |
| `unresolved` | Finding fires when *no* matching "recovery" line follows a "trigger" line. Useful for hung states. | MAC-030, see worked example below |

You'll mostly write `detect.match.any_of: [...]`. The operator-specific
fields are documented in `DSL_DESIGN.md` if you need them.

### `unresolved` worked example

Use `unresolved` when you want to detect a *hung state*: a trigger event
occurred but the expected resolution event never appeared. This is
different from `match` + `threshold` (which counts occurrences) — `unresolved`
fires exactly once, when the resolution window closes without recovery.

```yaml
- id: MAC-030
  name: ZIA Tunnel Left in Unresolved State After Reconnect Attempt
  severity: HIGH
  category: Disconnect
  platforms: [macos]
  description: |
    The ZIA tunnel initiated a reconnect but never logged a successful
    CONNECTED outcome within the observation window. This indicates the
    reconnect loop stalled — possibly due to a dead interface, DNS
    resolution failure, or a certificate rejection that wasn't retried.
  log_sources:
    - ZSATunnel.*\.log
  detect:
    unresolved:
      condition:
        match:
          any_of:
            - 'ZIA state changed.*To:RECONNECTING'
          sources:
            - ZSATunnel.*\.log
      resolved_by:
        match:
          any_of:
            - 'ZIA state changed.*To:CONNECTED'
          sources:
            - ZSATunnel.*\.log
      resolved_within: 120s          # if CONNECTED not seen within 2 min → finding
  fixes:
    - 'IMMEDIATE: Check whether ZSATunnel.log shows a final "To:CONNECTED"
      entry after the trigger. If it does not, the tunnel stalled.'
    - 'WORKAROUND: Restart Zscaler Client Connector (ZCC tray → Logout and
      back in, or: sudo launchctl kickstart -k system/com.zscaler.tunnel).'
    - 'INVESTIGATE: Check DNS resolution to the ZIA cloud: dig +short
      <cloud>.zscaler.net. If that fails, DNS is the upstream blocker.'
    - 'VERIFY: A healthy reconnect shows "To:RECONNECTING" followed within
      30s by "To:CONNECTED" in ZSATunnel.log.'
```

Key fields for `unresolved`:

| Field | Required | What it does |
|---|---|---|
| `trigger.any_of` | yes | Patterns that mark the "start" of a state that should be resolved. |
| `recovery.any_of` | yes | Patterns that mark successful resolution. If any recovery line appears *after* the trigger, the finding is suppressed. |
| `window_seconds` | yes | How many seconds to wait after the last trigger before declaring the state unresolved. |
| `sources` | recommended | Scope the operator to the relevant log files — otherwise it searches the full event stream. |

One subtlety: if the trigger fires multiple times, the operator resets
the window on each new trigger. The finding fires once per *gap* — a
trigger sequence with no recovery that spans more than `window_seconds`.

Full grammar reference: `DSL_DESIGN.md § unresolved`.

---

## YAML schema

The minimum viable detection — copy this as your starting template:

```yaml
- id: SOME-NNN                         # Unique ID; see "Naming" below
  name: Short human-readable title
  severity: HIGH                       # CRITICAL | HIGH | MEDIUM | LOW | INFO
  category: Disconnect                 # Free-form grouping label
  description: |
    One paragraph in present tense saying what the underlying problem
    is and why it matters to the user. Avoid restating the trigger
    line; explain what the trigger means.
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
    - 'VERIFY: how to confirm the fix worked (a grep, a log line to
      look for, or an admin-portal field to check).'
```

`detect.match` supports same-event Boolean composition via `any_of` (disjunction),
`all_of` (same-event conjunction: every listed regex or nested `{any_of, all_of, not_any_of}`
clause must match the same log record), and `not_any_of` (exclusion veto).

Every field is justified below. Fields not listed here (`enrich`,
`platforms`, `wide_context`, `min_count`, `references`, `recovery`)
are optional extensions documented in their own section.

### Required fields

| Field | Type | What it's for |
|---|---|---|
| `id` | string | Stable identifier used by the report, the cause-effect graph, and external references. Once shipped, never change. |
| `name` | string | The bold title in the report card. Keep under ~60 chars. |
| `severity` | enum | Drives ordering and color in the report. See [Severity](#severity). |
| `category` | string | Used to group findings in the dashboard. Free-form, but reuse existing values when possible (`Disconnect`, `Authentication`, `DNS`, `VPN`, `Configuration`, `Performance`). |
| `description` | string | One or two paragraphs. The *why*, not the *what*. |
| `log_sources` | list of regex | Filenames Sift should look in. Top-level hint used to scope file collection. |
| `detect` | block | The matching logic. Almost always `detect.match.any_of`. |
| `fixes` | list of strings | Three to six remediation steps. See [Writing useful fixes](#writing-useful-fixes). |

### Severity

The decision tree:

- The user's tunnel is **down right now** and traffic is failing → `CRITICAL`
- Service will fail within hours, OR a security control is bypassed → `HIGH`
- Service degraded but traffic still flows; users may notice latency or sporadic errors → `MEDIUM`
- A normal lifecycle event or a one-off blip you want a record of → `LOW`
- Pure documentation: client version, feature enabled, no action required → `INFO`

When in doubt, downgrade. A wrongly-CRITICAL detection clutters the
top of every report; a wrongly-LOW one just shows up further down the
list. Better to be quiet and accurate.

### Naming

IDs follow `PREFIX-NNN`, where the prefix corresponds (loosely) to
the YAML file the detection lives in. Current prefixes in use:

```
authentication.yaml      AUTH-* EAP-* ENROLL-*
cisco_secure_client.yaml CSC-*
connectivity.yaml        DISC-* NET-* SLEEP-* TUNNEL-* CONN-*
dns.yaml                 DNS-*
har.yaml                 HAR-*  (browser HTTP archive; HAR-001..022 in v2.9)
macos.yaml               MAC-*
network_state.yaml       NET-* (NET-030 to NET-039 specifically)
system.yaml              SYS-* LNX-*
vpn.yaml                 VPN-*
windows.yaml             WIN-* MDM-* WLAN-* NLA-* NCSI-*
zia.yaml                 ZIA-* PAC-* CONN-* ZDX-* ZCC-* TLS-* M365-* PERF-*
zpa.yaml                 ZPA-*
```

To find the next free number in a prefix, grep:

```bash
grep -E '^- id: ZIA-' detections/zia.yaml | sort -V | tail -3
```

If you're adding a detection that doesn't fit any existing prefix
cleanly, prefer reusing the closest one over inventing a new prefix —
fewer prefixes is easier to navigate.

### Writing useful fixes

A fix is "useful" if a user reading the report can act on it without
chasing references. Patterns we encourage:

- **Lead with an immediate, low-risk action** the user can verify themselves: a grep, a setting to check, a service restart.
- **State the *exact* admin-portal navigation** if the fix lives in the Zscaler portal: `ZIA Admin → Client Connector Portal → Administration → Forwarding Profiles → Z-Tunnel 2.0 → Advanced` is helpful; "check your forwarding profile" is not.
- **Include a verification step** so the user knows when they're done. `grep -c '<error string>' ZSATunnel_*.log should return 0 after the fix` is a great closer.
- **Distinguish IMMEDIATE / POLICY / WORKAROUND / VERIFY** with prefixes when there's a layered fix path. ZIA-009's fixes are a worked example.

### Optional fields

```yaml
  platforms: [macos, windows, linux]   # Restricts the detection to listed OSes.
                                       # Use when a pattern is OS-specific
                                       # (e.g. utun naming, WFP filters).

  wide_context: true                   # Tells findings.py to pull a wider
                                       # surrounding-line window when this
                                       # detection emits evidence. Use for
                                       # detections where the matched line
                                       # alone isn't enough to read.

  min_count: 5                         # Suppresses the finding unless the
                                       # pattern matched at least N times.
                                       # Pairs well with detect.match.threshold.

  recovery:                            # Optional recovery-pattern block.
    any_of: ['ZIA state changed.*To:CONNECTED']
                                       # When a recovery line is observed
                                       # AFTER the trigger, the finding is
                                       # marked "recovered" in the report.

  references:                          # Outbound links shown in the
    - title: Zscaler — Forwarding Profile docs
      url: https://help.zscaler.com/...
                                       # Keep these to vendor-authoritative
                                       # sources; never link company-internal
                                       # URLs.
```

### Enrichment (`enrich:`)

`enrich:` post-processes matched lines to extract structured values
that the report can then aggregate. The most common shape — used by
ZIA-009 and CSC-013:

```yaml
enrich:
  counters:
    echo_timeouts: 'isUdpEchoServerUpImpl: Connection failed'
    flap_down_zia: zcc_zia_state_flap_down
  stats:
    - count_total
    - first_seen
    - last_seen
    - rate_per_minute
```

That produces a "this fired 44 times between 14:04 and 14:47, peaking
at 7/minute" panel in the report card. Use enrich for findings where
the *count* and *temporal shape* tell a story beyond just "this happened".

---

## Pattern style

Patterns are Python regex. The engine compiles them with `re.IGNORECASE`
off — patterns must match case as written.

### Lead with a literal anchor

Sift's scanner uses a literal-anchor prefilter: it extracts the first
unambiguous literal substring from each pattern and uses it as a fast
`in` check before running the full regex. Patterns that lead with a
literal token are 5–10× faster than patterns that don't.

```yaml
# Good: 'isUdpEchoServerUpImpl' is the literal anchor
- 'isUdpEchoServerUpImpl: Connection failed \(Error: Timeout\)'

# Mediocre: anchor is just '0x' (matches lots of unrelated lines first)
- '0x[A-F0-9]+.*timeout'

# Bad: no literal anchor; full regex runs on every line
- '[a-zA-Z]+\s*:\s*Connection.*'
```

### Keep patterns specific

The single most common authoring mistake is matching too broadly. The
fix-VPN-004 commit in this build is a textbook example — the pattern
`Not generating V6 translated address` was firing on healthy debug
telemetry because the heuristic only required *any* IPv6 mention in
tunnel logs. After tightening, only the five real-conflict signals
remained.

Smell tests for an over-broad pattern:

- It contains a config-key shape like `dropIpv6Traffic\s*=\s*[01]` — that matches both healthy and broken state.
- It uses a generic gerund: `Updating ...`, `Loading ...`, `Setting ...` — those almost always describe routine telemetry.
- It uses a negative phrasing without an error keyword: `Not generating ...`, `Skipping ...` — those describe healthy "decided not to do X" decisions.
- The bare-character length (after stripping regex metacharacters) is under 15 chars: `WFP.*fail`, `ZIA.*flap` will accidentally match unrelated lines.

The audit lint at `tools/audit_detection_patterns.py` automates these
checks. Run it before committing.

### Patterns that prove failure

Good patterns match a specific *failure event*, not a config snapshot
or a routine state observation. The patterns kept in VPN-004 after the
2026-04-29 patch are a model:

```yaml
any_of:
  # Each of these only appears when the dual-stack route conflict
  # actually happens — they're not present in healthy state.
  - 'No route exist for 2000::/3'                                    # route-install failure
  - 'current network stack:Dual_stack'                                # the dual-stack signal that triggers the bug
  - 'def iface ipv6:fe80::.*primary service:com\.cisco\.anyconnect'   # link-local-only utun5
  - 'ifconfig utun\d+ inet6 fc00::6440'                              # the failing route synthesis
  - 'writing to routing socket: not in table'                         # kernel rejection
```

Compare those against the patterns *removed*:

```yaml
# Removed — these matched healthy state too:
# - 'dropIpv6Traffic.*=\s*[01]'           (matches both 0 and 1 — config snapshot)
# - 'Trusted-VPN Profile Actions:'        (matches every profile dump)
# - 'Not generating V6 translated address' (matches DBG telemetry on healthy boxes)
# - 'deleteZIARoutes Called'               (routine cleanup)
```

When in doubt, prefer five specific patterns over one broad one.

### Enterprise-independence

Patterns are shared across organizations. Never hardcode:

- Customer domain names (`example.com`, `corp.internal`)
- Internal IP ranges (`10.x`, `172.16.x`)
- Employee names or email addresses
- Internal hostnames or SAML/IdP names
- Corporate policy text

Safe to hardcode:

- Public Zscaler cloud DNS suffixes (`zscaler.net`, `zscalerthree.net`, `zpa.zscaler.net`, `zscloud.net`)
- Protocol and product names (`DTLS`, `TLS`, `OAuth`, `SAML`, `AnyConnect`, `Secure Client`)
- Standard log-level keywords (`ERROR`, `WARN`, `DBG`, `INF`)
- RFC error codes and well-known reserved IPs (`100.64.0.0/10`, `2000::/3`)

If a pattern has to anchor on something that *could* be customer-specific
(say, a wildcard hostname), use a generic shape:

```yaml
# Bad: hardcodes the customer
- 'unable to reach gateway\.example\.com'

# Good: matches any gateway
- 'unable to reach gateway\.\w+'
- 'unable to reach .*gateway'
```

---

## Quality gates

Three checks should pass before you commit a new detection. Each
catches a different class of mistake.

### 1. The DSL validator

```bash
python3 -m zscaler_analyzer --validate-detections
```

Runs at startup of every analyzer invocation, but you can run it
explicitly to fail fast on schema mistakes. It checks:

- Every detection has a `detect:` block (legacy `patterns:` is rejected).
- Required fields are present and well-typed.
- All regex patterns compile.
- IDs are unique across all YAML files.
- Every entry in `cause_effects.yaml` references a real ID.
- No self-referential or cyclical cause-effect edges.

### 2. The pattern lint

```bash
python3 tools/audit_detection_patterns.py --min 1
```

Static lint over every detection's `match.any_of` patterns, looking
for the smell tests listed in [Pattern style](#pattern-style):
config-snapshot shapes, neutral gerunds, negative-phrasing telemetry,
patterns under 15 bare chars. Exits non-zero if any CRITICAL/HIGH
detection has ≥2 issues — wire it into CI as a guard.

The lint is heuristic and *will* over-flag. The output is a triage
list, not a fail-the-build list. Look at each flagged pattern and
decide whether it's specific enough in context.

### 3. Behavioral test on a real bundle

Run the analyzer against a bundle you know contains the target failure:

```bash
python3 -m zscaler_analyzer --analyze-dir /path/to/bundle --verbose
```

Verify in the output:

- Your detection ID appears
- The hit count is plausible (single digits to low thousands; if it's
  100K+, you're matching too broadly)
- The first few evidence lines actually look like the failure you
  intended to catch

Then verify it does *not* fire on a healthy bundle. If you don't have
one, the next-best proxy is a bundle from a system *not* experiencing
the target failure — your detection should produce zero or near-zero
hits there.

---

## Cause-effect graph

`detections/cause_effects.yaml` is a flat list of `[cause_id, effect_id]`
pairs. When both a cause and effect are detected and the cause's first
hit precedes the effect's first hit, the effect is marked **secondary**
in the report — the user sees the chain, not just the two findings in
isolation.

Add an edge when:

- There's a real temporal-and-mechanistic dependency. ZIA-009 → ZIA-003 is correct because the storm *causes* the rapid-flapping pattern.
- One detection is the canonical "explainer" for another. PAC-001 → ZIA-003 is correct because PAC parse failures are a known root cause for upstream ZIA flap.

Don't add an edge when:

- The two findings are *concurrent symptoms* of a third cause. (DNS-001 and TUNNEL-001 both follow from a NAT timeout, but neither causes the other.)
- The relationship is speculative. ("Network issues *can* cause anything" — too weak.)
- The pair is already covered by a transitive chain. (If A → B and B → C exist, you don't need to add A → C unless A directly causes C.)

The cause-effect graph is acyclic — the validator rejects cycles. If you
need to express "either of A or B can cause C", that's two separate edges
from the same C, not a cycle.

---

## Worked example: how ZIA-009 was authored

The detection ZIA-009 ("ZIA Tunnel Health-Check Echo Timeout Storm") was
added on 2026-04-29 in response to a real-world investigation. Walking
through it end-to-end:

**1. The trigger.** A bundle showed 44 instances of
`zcc_zia_state_flap_down` over a 25-minute window, all preceded by
`isUdpEchoServerUpImpl: Connection failed (Error: Timeout)` in
`ZSATunnel.log`. Investigation showed each timeout fired the flap, and
the cluster correlated precisely with high-CPU build periods on the
endpoint. Forwarding profile dump in the same logs showed
`DTLSTimeout: 9` — the 9-second budget against which the echo check
was timing out.

**2. Choosing the operator.** This is a "burst of failures" pattern,
so the right shape is `match.any_of` with a `threshold`. A single echo
timeout could be transient; three or more in close succession is the
storm signature. Threshold of 3 picks up real storms without firing on
isolated timeouts.

**3. Naming.** It's a ZIA-side tunnel health-check failure, so it
slots into `zia.yaml`. The prefix `ZIA-*` was at ZIA-008; the next
free number is ZIA-009.

**4. Writing the schema.** First draft:

```yaml
- id: ZIA-009
  name: ZIA Tunnel Health-Check Echo Timeout Storm (Client CPU Starvation)
  severity: HIGH
  category: Disconnect
  platforms: [macos, windows, linux]
  description: |
    [...one paragraph of the why...]
  log_sources:
    - ZSATunnel.*\.log
  detect:
    match:
      any_of:
        - 'isUdpEchoServerUpImpl: Connection failed \(Error: Timeout\)'
      sources:
        - ZSATunnel.*\.log
      threshold: 3
  enrich:
    counters:
      echo_timeouts: 'isUdpEchoServerUpImpl: Connection failed'
      flap_down_zia: zcc_zia_state_flap_down
      flap_down_zpa: zcc_zpa_state_flap_down
    stats: [count_total, first_seen, last_seen, rate_per_minute]
  fixes:
    - 'IMMEDIATE — enable Optimize for Unstable Connections: ZIA Admin → ...'
    - 'POLICY — relax DTLS timeouts: Request DTLSTimeout from 9 to 30-60s ...'
    - 'WORKAROUND (macOS) — sudo renice -10 -p $(pgrep ZscalerTunnel) ...'
    - 'CLEAN-SLATE FIX — separate forwarding profile for developer devices ...'
    - 'VERIFY — observe checkZtunnelHealth in ZSATunnel.log; healthy state ...'
```

**5. Cause-effect linkage.** ZIA-003 already exists for "ZIA Rapid State
Flapping", and the storm causes that pattern. Without an edge, both
findings would surface as independent root causes; with the edge,
ZIA-003 gets demoted to secondary when ZIA-009 fires. Added to
`cause_effects.yaml`:

```yaml
[ZIA-009, ZIA-003], [ZIA-009, DISC-001], [ZIA-009, ZPA-002]
```

**6. Validation.** All three quality gates passed. The DSL validator
confirmed the schema; the pattern lint flagged zero issues on ZIA-009
(its single match pattern is highly specific); a re-run against the
original bundle showed ZIA-009 firing with 44 hits and ZIA-003 marked
secondary.

**7. Companion detection.** Because the *config* alone (`DTLSTimeout: 9`,
`optimiseForUnstableConnections: 0`) predicts the storm before it
happens, ZIA-010 was added as an INFO-style "Aggressive ZIA
Forwarding-Profile Timeouts (Pre-Storm Risk)" detection. It fires on
the config dump alone, MEDIUM severity. Edge `[ZIA-010, ZIA-009]`
was added so the config detection is upstream of the storm detection.

That's the lifecycle. ~80 lines of YAML across two detections plus
four cause-effect edges.

---

## Troubleshooting

### Detection fires too many times

Almost always caused by an over-broad pattern. Run the audit lint:

```bash
python3 tools/audit_detection_patterns.py | grep -A20 'YOUR-ID'
```

If the lint flags a config-snapshot shape or a generic gerund, that's
the culprit. If the lint is clean but you're still over-matching, your
literal anchor is too short; add more context:

```yaml
# Before — anchor is just 'fail' (matches every fail line)
- 'tunnel.*fail'

# After — anchor is 'tunnel disconnected' (specific event)
- 'tunnel disconnected.*reason'
```

### Detection doesn't fire at all

Check, in order:

1. Does the literal anchor actually appear in the logs?
   `grep -F '<your literal>' /path/to/bundle/*.log`
2. Does the regex match when you test it in isolation?
   `python3 -c "import re; print(re.search(r'YOUR_PATTERN', 'one of your real log lines'))"`
3. Does `log_sources` list a regex that matches your file? (`ZSATunnel.*\.log` matches `ZSATunnel_*.log` and `ZSATunnel_*.log.zip`. `ZSATunnel\.log` matches *only* `ZSATunnel.log` literally — note the unescaped `.` in the first form is intentional.)
4. Is there a `min_count` or `threshold` set higher than the real hit count?

### Validator: "Pattern does not compile"

The full Python error usually points at the offending escape. Common
causes:

- Unescaped special chars: `(`, `)`, `[`, `]`, `{`, `}`, `+`, `?`, `.` outside a character class.
- Unbalanced groups: `(?i` instead of `(?i)`.
- YAML-vs-regex quoting collisions: an unquoted YAML scalar starting with `\` will be interpreted as a YAML escape. Wrap in single quotes when in doubt.

### Validator: "Duplicate ID"

Two detections in different YAML files share the same ID. Rename one;
prefer the rename to mean *the more specific* detection (since the
broader, older one usually has more report references already).

### Validator: "Cause-effect cycle"

You added `[A, B]` and there's already a chain `B → ... → A`. Decide
which direction is correct (one of the existing edges is wrong, or
your new edge is wrong) and fix.

---

## What changed (recent)

- **2026-05-13 (v2.9)**: 22 HAR-specific detections added (`har.yaml`, HAR-001..022) covering TLS/SSL errors, proxy failures, Chrome Private Network Access blocks, CORS preflight issues, MSAL token renewal failure, App Insights telemetry, DNS failures, high latency, HTTP 5xx bursts, and more. `_decode_har_file()` in `collectors.py` and `parse_har()` in `client_os_parsers.py` substantially expanded — now emit timing breakdowns, IP classification (RFC-6598/private/public), TLS details, auth flow labeling, CORS/WebSocket flags, security response headers, cache status, and App Insights body parsing. Cause-effect graph extended by ~60 edges: all 22 HAR detections wired into the graph, plus 39 previously orphaned DSL-alias detections (CSC-009-DSL, MAC-040..043, MDM-001-DSL, NCSI-001-DSL, NET-011-DSL, NET-031-DSL, PAC-001-DSL, STORM-001-DSL, VPN-004-DSL, WIN-005-DSL, WIN-005-RAPID-DSL, ZIA-003-DSL). GUI "Trace file only" mode now surfaces `.har`, `.plist`, `.ips`, `.crash`, `.reg`, `.wer`, `.nettrace` in the file browser. Timeline.yaml generic 401/403 pattern tightened to require product context, preventing false matches against unrelated web traffic.
- **2026-04-29**: VPN-004 patched to remove six over-broad patterns; ZIA-009 + ZIA-010 added; `tools/audit_detection_patterns.py` lint added; this guide rewritten.
- **2026-04-28**: 6 macOS-specific signals added (MAC-040..045 — ZDP not installed, DDIL empty config, keychain miss, TMS retry storm, ZNotificationManager suppression, ZDX log-fetch failures).
- **Pre-2026-04-28**: Migration to DSL completed (no detections retain top-level `patterns:`).

---

## See also

- `DSL_DESIGN.md` — full grammar of the `detect:` block, including `burst`, `correlate`, and `unresolved` operators. The `unresolved` operator also has a worked example inline in [this guide](#unresolved-worked-example).
- `ARCHITECTURE.md` — how detections fit into the larger pipeline (collection → indexing → detection → correlation → report).
- `cause_effects.yaml` — the live graph; useful as reference when authoring new edges.
- `tools/audit_detection_patterns.py` — the static lint described above.
- `tests/test_trace_parsers.py` — the universal-contract assertion (`assert_unified_output_present`); useful pattern when authoring tests for new detections.
