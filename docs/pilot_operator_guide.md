# Supervised Physical-Device Pilot Operator Guide

This guide specifies the supervised operator procedure for executing a one-device, eight-cell Sift clock-and-power pilot block (`experiments/pilot_workflow.py`) without automated OS sleep/wake forcing, clock tampering, live DNS edits, or automated VPN reconfiguration.

> **Simulation Boundary**: Local rehearsals (`pilot_workflow.py rehearse` or `--rehearsal`) exercise loopback HTTP sockets, virtual waits, and mocked OS command outputs (`simulated: true, physical_trials: 0`). They **do not** measure physical endpoint behavior.

---

## 1. Isolated Lab Prerequisites & Folder Separation

Keep all configuration, raw captures, receipts, and schedules **outside** every Sift Git repository in an access-controlled directory (e.g., `../pilot_block01/`).

Generate the one-device, one-day schedule (seed `210126`, 8 unique `2 × 4` cells: `awake`/`resume` × `sham`/`transient_resolved`/`persistent_dns`/`persistent_tunnel`):

```bash
python3 -B experiments/pilot_workflow.py plan \
    --devices 1 --days 1 --seed 210126 --pack default \
    --out ../pilot_block01
```

This creates four separated areas:
- `../pilot_block01/private_operator/`: `operator.csv`, `interventions.csv`, `schedule.json` (seen **only** by the test operator; never shared with reviewers or exported to blind replay).
- `../pilot_block01/private_evidence/`: raw per-episode vaults (`probes.jsonl`, `operator.jsonl`, `private_power.txt`, `timing_landmarks.json`, `candidate_logs/`).
- `../pilot_block01/blind/`: flat allowlisted `.log` (and optional approved `.db` ledger) files keyed by opaque episode ID (`E001`..`E008`).
- `../pilot_block01/reviewers/`: `reviewer1.csv`, `reviewer2.csv`, `adjudicated.csv` sorted by opaque episode ID with zero assignment columns.

Create `../lab_config.json` outside the repository using distinct non-loopback RFC1918 IPv4 targets and a dedicated `.test.` zone:

```json
{
  "direct": "192.168.50.10",
  "tunnel": "10.66.0.10",
  "dns_name": "service.sift.test.",
  "port": 8765,
  "timeout": 1.5,
  "rest_seconds": 180,
  "logs": [
    "/absolute/path/to/ZSATunnel_active.log"
  ]
}
```

Start the fixed-payload HTTP echo servers on the isolated direct and tunnel lab hosts and run the independent witness from a non-VPN observer host:

```bash
# Direct lab host
python3 -B experiments/pilot_workflow.py serve --bind 192.168.50.10 --port 8765 --receipts ../direct01.jsonl

# Tunnel-only destination lab host
python3 -B experiments/pilot_workflow.py serve --bind 10.66.0.10 --port 8765 --receipts ../tunnel01.jsonl

# Independent witness host (separate path from test endpoint VPN)
python3 -B experiments/pilot_workflow.py witness --config ../lab_config.json --out ../witness01.jsonl --seconds 1800
```

---

## 2. Read-Only Endpoint Setup (macOS & Windows)

### macOS Read-Only Instructions
1. Verify current power capabilities without modifying settings:
   - Run `pmset -g` and `pmset -g log | tail -n 40` in Terminal to confirm read access to sleep/wake/DarkWake entries.
2. Confirm active client log paths are regular UTF-8 `.log` files ending on newline boundaries and matching the active pack (`ZSATunnel*.log`, `ZSAService*.log` for `default`; `PanGPS*.log` for `globalprotect`). If the client writes only encrypted or binary rolling buffers, leave `"logs": []` and perform a single-episode manual export immediately after post-return probes close.
3. During `resume` trials, initiate normal user sleep manually (Apple menu -> **Sleep** or lid close per protocol) after the rest prompt prints `scheduled_return_utc`. Separate background `DarkWake` from interactive unlock (`interactive_readiness_utc`) when reviewing `pmset -g log`.

### Windows Read-Only Instructions
1. Verify available standby states and read-only System event log access without administrative changes:
   - Run `powercfg /a` to record whether the hardware uses S3 or Modern Standby (`S0 Low Power Idle`).
   - Confirm read access to `Microsoft-Windows-Kernel-Power` and `Microsoft-Windows-Power-Troubleshooter` via PowerShell:
     `Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName=@('Microsoft-Windows-Kernel-Power','Microsoft-Windows-Power-Troubleshooter')} -MaxEvents 5`
   - Where supported and pre-authorized, inspect existing `powercfg /sleepstudy` reports separately in private storage.
2. Confirm configured `.log` paths are readable regular files (no symlinks or partial trailing lines).
3. During `resume` trials, initiate normal OS sleep manually (Start -> Power -> **Sleep**) at the rest prompt and wake the machine manually near `scheduled_return_utc`. Do not count screen blanking or idle lock without standby entry as `resume`.

---

## 3. Per-Episode Execution, Review & Blind Export

Run trials strictly in the randomized `order` (`1..8`) listed in `private_operator/operator.csv` after completing an unrandomized `SETUP01` dry check:

```bash
# 1. Setup & ordinal check
python3 -B experiments/pilot_workflow.py preflight \
    --config ../lab_config.json \
    --schedule-dir ../pilot_block01 \
    --episode E004 \
    --out ../pilot_block01/private_evidence/E004 \
    --probe-live

# 2. Supervised capture (3 baseline + rest + 24 post-return @ 5s + manual restore + 3 recovery)
python3 -B experiments/pilot_workflow.py capture \
    --config ../lab_config.json \
    --schedule-dir ../pilot_block01 \
    --episode E004 \
    --out ../pilot_block01/private_evidence

# 3. Independent evidence review (service grace 15s is independent of Sift's 10s wake threshold)
python3 -B experiments/pilot_workflow.py review \
    --vault ../pilot_block01/private_evidence/E004 \
    --receipts ../direct01.jsonl ../tunnel01.jsonl \
    --witness ../witness01.jsonl \
    --actual-os-resume-utc 2026-12-21T15:30:02+00:00 \
    --interactive-readiness-utc 2026-12-21T15:30:05+00:00 \
    --grace 15 \
    --confirm-route --confirm-resolver --confirm-service \
    --confirm-power resume \
    --out ../pilot_block01/private_evidence/E004_review.json

# 4. Release preview, then allowlisted blind export
python3 -B experiments/pilot_workflow.py export-blind \
    --vault ../pilot_block01/private_evidence/E004 \
    --blind-root ../pilot_block01/blind \
    --preview

python3 -B experiments/pilot_workflow.py export-blind \
    --vault ../pilot_block01/private_evidence/E004 \
    --blind-root ../pilot_block01/blind \
    --execute
```

 Note on evidence review rules:
- `scheduled_return_utc`, `actual_os_resume_utc`, `interactive_readiness_utc`, and `first_transaction_utc` are recorded separately; any unverified timestamp remains `"unknown"`.
- Missing `(phase, slot, kind)` slots are flagged as `absent_attempt` and kept distinct from executed attempts that hit `TimeoutError` / `resolver_timeout`.
- An HTTP 5xx response on the tunnel target (`tunnel_http_server_error_not_tunnel_failure`) proves packets traversed the tunnel to the HTTP server and **cannot** confirm tunnel failure.
- `confirmed_service_state` remains `"unknown"` until route, resolver, destination service (including witness health), and power state are externally confirmed.

---

## 4. Restoration Steps

Execute restoration after **every** episode—including aborted, interrupted, or failed captures—before advancing to the next trial:
1. Restore the isolated `.test.` lab DNS record to return the direct private IPv4 address and verify positive resolution from an independent lab host (`TTL` expired or lab test zone reloaded).
2. Restore the isolated lab VPN/tunnel maintenance gate to normal forwarding and confirm `200 OK` on both direct and tunnel echo endpoints from the witness host.
3. Confirm the endpoint passes all 3 post-restoration recovery (`washout`) probe cycles (`direct=ok`, `named=ok`, `tunnel=ok`).
4. Record `verified_restored_utc` in `private_operator/interventions.csv`. Never silently delete or overwrite an incomplete vault folder; retain it and label the scheduled episode `capture_failure`, `protocol_deviation`, or `indeterminate`.

---

## 5. Stop Conditions

Halt the session immediately, restore all lab services to healthy state, and do not start subsequent scheduled episodes if any of the following occur:
1. **Failed baseline or failed recovery (`washout`)**: Any `direct`, `named`, or `tunnel` check fails during baseline or fails to recover after lab restoration.
2. **Direct control or witness failure (`control_down` / `witness_service_unhealthy`)**: The non-VPN reference path or independent service witness drops during an episode.
3. **Abnormal clock jump (`abnormal_clock_change` / `clock_jump`)**: Endpoint wall-vs-monotonic delta shifts unexpectedly (>100 ms within a single probe or >5 s unexplained drift across rest).
4. **Log rotation, truncation, or prefix mutation**: Active client logs rotate or truncate mid-episode repeatedly, preventing clean single-episode coverage without a predefined manual export fallback.
5. **Unintended network or policy exposure**: Any traffic reaches a non-lab address, corporate production tunnel policy overrides the isolated lab config, or the endpoint fails to enter/exit sleep cleanly twice in succession.

---

## 6. Checks That Explicitly Require Physical Hardware

The following checks **cannot** be validated by `rehearse`, `capture_check.py`, or synthetic corpora and remain unverified until executed on physical macOS and Windows endpoints in an isolated two-address lab:
1. **Actual OS suspend entry & wake latency**: Whether the laptop enters real S3 / Modern Standby (`win32`) or `Sleep` vs `DarkWake` (`darwin`) within `rest_seconds`, and the physical gap between `actual_os_resume_utc`, `interactive_readiness_utc`, and `first_transaction_utc`.
2. **Vendor client log flushing & rotation across suspend**: Whether real Zscaler Client Connector (`ZSATunnel_*.log`) or Palo Alto GlobalProtect (`PanGPS.log`) buffers partial lines, rotates on wake, or requires manual UI export.
3. **Real device power ledger availability & clock domain**: Whether `upm_device_events.db` or `gp_power_events.db` exists on the target client version, is readable without elevation, and records genuine wake transitions independent of log timestamps.
4. **Dual-NIC / VPN routing & DNS split-horizon behavior**: Whether the physical endpoint routes `direct` strictly outside the VPN and `tunnel` strictly inside the VPN while bounding OS stub-resolver caching across wake.
5. **Independent observer clock offset**: Physical NTP/PTP synchronization uncertainty between the endpoint, the echo receipt servers, and the witness host before and immediately after wake.

---

## 7. Eight-Trial First-Session Operator Checklist

Use this printable checklist during the first supervised one-device, one-day physical block (`--devices 1 --days 1 --seed 210126`, 8 randomized trials following `SETUP01`):

### A. Pre-Block Readiness (Once Before `SETUP01`)
- [ ] Frozen rule-to-class lock (`pack_coverage.py freeze`) and `schedule.json` digest archived in dated read-only storage outside the repository.
- [ ] Direct echo server (`192.168.50.10`), tunnel echo server (`10.66.0.10`), and independent witness (`witness.py` / `pilot_workflow.py witness`) running with NTP-synchronized clocks.
- [ ] `../lab_config.json` resides outside all Git checkouts; `.test.` DNS zone resolves to `direct`; endpoint routes `direct` outside VPN and `tunnel` strictly through VPN.
- [ ] Read-only endpoint power state documented (`powercfg /a` on Windows or `pmset -g` on macOS); client version, OS build, radio, power source, and time zone logged.
- [ ] Unrandomized `SETUP01` dry trial passes `preflight --probe-live`, 3 baseline cycles, ordinary sleep/wake with healthy services, 24 post-return cycles, 3 recovery cycles, `review`, and `export-blind --preview`.

### B. Per-Trial Execution Loop (Repeat in Exact `order` `1..8` from `private_operator/operator.csv`)
- [ ] **Trial `[ 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 ]` — Episode ID `E___`**: Run `pilot_workflow.py preflight` verifying ordinal match, zero output collisions, and clean trailing newline on active `.log` files.
- [ ] Start `pilot_workflow.py capture --episode E___`; confirm all 3 baseline cycles report `direct=ok named=ok tunnel=ok`.
- [ ] At rest prompt (`scheduled_return_utc` printed):
  - Endpoint operator: keep awake/idle (`awake`) **or** manually trigger normal OS sleep (`resume`).
  - Lab operator (on separate host): apply assigned lab maintenance state (`sham`, `transient_resolved`, `persistent_dns`, or `persistent_tunnel`) and record independent route/resolver/witness timestamps in `private_operator/interventions.csv`.
- [ ] Near `scheduled_return_utc`: wake endpoint manually if `resume`; allow all 24 post-return cycles (`5 s` cadence) to finish without manual probes.
- [ ] At restoration prompt: **restore DNS and VPN/tunnel lab targets to healthy operation**, confirm `200 OK` on witness, press Enter, and verify all 3 `washout` recovery cycles pass (`ok`).
- [ ] Record `scheduled_return_utc`, `actual_os_resume_utc` (from independent power evidence, or `"unknown"`), `interactive_readiness_utc`, and `verified_restored_utc`. If any check failed or deviated, keep the raw vault intact and note `capture_failure` / `protocol_deviation` / `indeterminate` (never re-run under the same ID).

### C. Post-Block Review, Blind Export & Scoring
- [ ] Run `pilot_workflow.py review` for each episode with server receipts, witness log, and verified `--confirm-route`, `--confirm-resolver`, `--confirm-service`, `--confirm-power`.
- [ ] Run `pilot_workflow.py export-blind --preview` and inspect approved vs blocked files; then run `--execute` into `blind/<EPISODE>/` (copying single-episode `.log` and verified `.db` ledger only).
- [ ] Two independent reviewers complete `reviewers/reviewer1.csv` and `reviewers/reviewer2.csv` without access to `private_operator/operator.csv` or Sift outputs.
- [ ] Record pre-reconciliation agreement (`score_paired_study.py agree`), adjudicate disagreements into `reviewers/adjudicated.csv`, lock predictions (`score_paired_study.py lock-predictions`), and run `score_paired_study.py score`.

---

## 8. Automated Test & Verification Instructions

Run the complete automated regression and research-workflow verification suite from a clean environment without triggering any physical sleep, clock, DNS, or VPN changes:

```bash
# Core CI gates & full pytest suite (including Stages 02-08 research workflow tests)
python3 -B -m zscaler_analyzer --validate-detections
python3 -B -m sift validate --product palo_alto_gp
python3 -B -m sift validate --product linux_systemd
python3 -B -m sift validate --product iot_gateway
python3 -B tools/audit_detection_patterns.py --min 1 --quiet
python3 -B -m pytest tests/ -v

# Labeled local pilot rehearsal, independent baseline check, and 96-row synthetic scorer rehearsal
python3 -B experiments/pilot_workflow.py rehearse --out ../verify_pilot_rehearsal
python3 -B experiments/independent_baseline.py --block-sift-imports spec
python3 -B experiments/score_paired_study.py synthetic-rehearsal-96 --out ../verify_scoring_96
```
