# Detection Authoring Guide

Every Sift detection is a declarative YAML mapping under `detections/*.yaml` (or `<product_dir>/detections/*.yaml`) validated by `DetectionValidator` (`DSL001`–`DSL134`).

## Minimal Detection Template

```yaml
- id: APP-001
  name: Upstream Connection Timeout Burst
  severity: HIGH                       # CRITICAL | HIGH | MEDIUM | LOW | INFO
  category: Connectivity
  description: >
    Three or more upstream connection timeouts occurred within five minutes,
    indicating degraded transport reachability or firewall blackholing.
  log_sources:
    - 'app.*\.log'
  detect:
    burst:
      match:
        any_of:
          - 'ERR upstream connection timed out'
        not_any_of:
          - 'healthcheck_dry_run=true'
        sources:
          - 'app.*\.log'
      threshold: 3
      window: 5m
  fixes:
    - 'IMMEDIATE: Verify upstream endpoint reachability and routing.'
    - 'VERIFY: Confirm timeout count drops to zero in subsequent bundles.'
```

## `detect:` Operators

| Operator | Purpose | Key Fields |
| :--- | :--- | :--- |
| `match` | Single-event Boolean regex matching | `pattern` OR `any_of` / `all_of`, optional `not_any_of`, `sources`, `extract`, `extract_record`, `where`, `threshold` |
| `burst` | Sliding time-window count threshold | `match`, `threshold`, `window` (`30s`, `5m`, `2h`, `1d`), optional `dedupe_within`, `group_by` |
| `correlate` | Cross-event temporal or presence join | `left`, `right`, `threshold`, `within` and/or `where`, optional `presence_gate: true` |
| `unresolved` | Trigger without subsequent recovery event | `condition`, `resolved_by`, optional `resolved_within`, `threshold` |

### Same-Event Boolean Composition (`any_of`, `all_of`, `not_any_of`)

`detect.match` supports exact single-event Boolean logic without regex lookaheads:

- `any_of`: Disjunction (`OR`) over regex strings or nested `{any_of, all_of, not_any_of}` clauses.
- `all_of`: Same-event conjunction (`AND`) — every listed regex or nested clause must match the same log record.
- `not_any_of`: Veto (`NOT`) — excludes any record matching any listed regex or nested clause.

```yaml
detect:
  match:
    all_of:
      - any_of: ['shuttle', 'orbiter']
      - 'boarding'
    not_any_of:
      - 'simulation_drill'
```

## Cause-Effect Dependency Graph (`cause_effects.yaml`)

Directed causal hypotheses are declared as `[CAUSE_ID, EFFECT_ID]` pairs in `detections/cause_effects.yaml`:

```yaml
- [APP-001, APP-002]
```

## Validation & Interactive Rule Debugging

Run static validation, pattern false-positive linting, and single-rule tracing before committing any detection change:

```bash
sift validate --product-dir my_product
python3 tools/audit_detection_patterns.py --detections-dir my_product/detections --min 1
sift test-rule my_product/detections/rules.yaml my_product/sample_bundle/app.log
```

For the full worked authoring walkthrough and remediation style guidelines, see `detections/AUTHORING_GUIDE.md` in the repository root.
