"""Tests for power_model.py — clock calibration, the power timeline, and
sleep-time tagging of findings.

Each test encodes something the 2026-06 dark-wake investigation got wrong
by hand before the model existed: reading UTC log times as local, and
treating failures logged in dark-wake windows as an outage a user saw.

Run: python3 -m pytest tests/test_power_model.py -q
"""
import datetime as dt
import os
import sqlite3

import yaml

from zscaler_analyzer import power_model as pm
from zscaler_analyzer.analysis import RootCauseCorrelator
from zscaler_analyzer.detection_dsl import evaluate_detection, lines_to_events

TUNNEL = "/b/ZSATunnel_2026-06-09-02-30-01.079902.log"
SERVICE = "/b/ZSAService_2026-06-09-00-47-29.451063.log"
EPOCH = dt.datetime(1970, 1, 1)

# The device is at UTC-7. It suspends at 01:37:03 UTC (18:37:03 local) and
# fully wakes at 14:49:50 UTC.
SLEEP_UTC = dt.datetime(2026, 6, 9, 1, 37, 3)
WAKE_UTC = dt.datetime(2026, 6, 9, 14, 49, 50)
OFFSET = dt.timedelta(hours=-7)


def line(ts, text, src=TUNNEL):
    return (src, f"{ts:%Y-%m-%d %H:%M:%S}.000000(-0700)[53246:1] INF {text}")


def make_ledger(tmp_path, rows):
    """A minimal client event database: (utc_time, event_name) rows."""
    path = os.path.join(str(tmp_path), "upm_device_events.db")
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE EVENTS (EVENT_TIME INTEGER, EVENT_NAME TEXT)")
    con.executemany(
        "INSERT INTO EVENTS VALUES (?, ?)",
        [(int((t - EPOCH).total_seconds() * 1000), n) for t, n in rows])
    con.commit()
    con.close()
    return path


def night(shift=dt.timedelta(0)):
    """Client log lines for one night: the sleep notification, two dark-wake
    windows of five seconds, and the wake notification. `shift` moves every
    timestamp, to model a client that writes local time instead of UTC."""
    s, w = SLEEP_UTC + shift, WAKE_UTC + shift
    out = [line(s - dt.timedelta(seconds=2), "normal use", SERVICE),
           line(s, "sleep notification recvd: NSWorkspaceWillSleepNotification", SERVICE),
           line(s + dt.timedelta(seconds=1), "still running as sleep begins", SERVICE)]
    for start in (1000, 2000):
        for i in range(6):
            out.append(line(s + dt.timedelta(seconds=start + i),
                            "ZPHM: Changing proxy state from: [GOOD] to [BAD]"))
    out.append(line(w, "wake notification recvd: NSWorkspaceDidWakeNotification"))
    out.append(line(w + dt.timedelta(seconds=3), "leftover timeout after wake"))
    out.append(line(w + dt.timedelta(seconds=60), "normal use"))
    return out


class FakeFinding:
    def __init__(self, fid, matched, severity="HIGH"):
        self.id, self.name, self.severity = fid, fid, severity
        self.matched_lines = matched
        self.timeline = None


# ── clock calibration ────────────────────────────────────────────────────────

class TestClock:
    LEDGER = [(SLEEP_UTC, "sys_os_suspend"), (WAKE_UTC, "sys_os_resume")]

    def test_utc_logs_are_recognised(self, tmp_path):
        db = make_ledger(tmp_path, self.LEDGER)
        model = pm.build(night(), [db])
        assert model["clock"]["clock"] == "utc"
        assert model["clock"]["anchors_utc"] == 2
        assert model["clock"]["anchors_local"] == 0
        assert model["clock"]["offset"] == OFFSET

    def test_local_logs_are_recognised(self, tmp_path):
        db = make_ledger(tmp_path, self.LEDGER)
        model = pm.build(night(shift=OFFSET), [db])
        assert model["clock"]["clock"] == "local"

    def test_no_ledger_means_unverified_not_assumed(self):
        model = pm.build(night(), [])
        assert model["clock"]["clock"] is None
        assert pm.to_dict(model)["clock"]["client_log_clock"] == "unverified"
        # the suspend is still known from the log's own notifications
        assert len(model["timeline"].intervals) == 1

    def test_ledger_fills_in_a_suspend_whose_sleep_line_is_missing(self, tmp_path):
        db = make_ledger(tmp_path, self.LEDGER)
        lines = [l for l in night() if "sleep notification" not in l[1]]
        model = pm.build(lines, [db])
        assert model["clock"]["clock"] == "utc"          # the wake line anchors it
        assert model["timeline"].state_at(SLEEP_UTC + dt.timedelta(seconds=1000)) == "asleep"


# ── power timeline ───────────────────────────────────────────────────────────

class TestTimeline:
    def setup_method(self):
        self.tl = pm.build(night(), [])["timeline"]

    def test_states(self):
        at = lambda sec, base=SLEEP_UTC: self.tl.state_at(base + dt.timedelta(seconds=sec))
        assert at(-2) == "awake"
        assert at(1000) == "asleep"
        assert at(3, WAKE_UTC) == "waking"       # leftovers of the last window
        assert at(60, WAKE_UTC) == "awake"

    def test_wake_windows_exclude_sleep_entry_and_the_full_wake(self):
        # two dark wakes; not the second after the sleep notification, and
        # not the wake notification itself
        assert len(self.tl.wake_windows) == 2
        st = self.tl.stats()
        assert st["wake_windows"] == 2
        assert st["window_median_s"] == 5
        assert st["window_max_s"] == 5
        assert st["gap_median_s"] == 995
        assert 0 < st["run_fraction"] < 0.001


class TestMissedWake:
    """A wake notification can be missing. The model must not then call
    the following awake hours sleep."""

    def test_second_sleep_without_a_wake_drops_the_first(self):
        a, b, c = (SLEEP_UTC + dt.timedelta(hours=h) for h in (0, 24, 36))
        assert pm._pair([(a, "sleep"), (b, "sleep"), (c, "wake")]) == [(b, c)]

    def test_wake_then_sleep_in_the_same_second_stays_asleep(self):
        t = SLEEP_UTC + dt.timedelta(hours=1)
        later = t + dt.timedelta(minutes=1)
        marks = [(SLEEP_UTC, "sleep"), (t, "wake"), (t, "sleep"), (later, "wake")]
        assert pm._pair(marks) == [(SLEEP_UTC, t), (t, later)]

    def test_service_start_ends_a_suspend(self):
        # The machine restarted while asleep: no wake notification, then a
        # day of normal use.
        boot = SLEEP_UTC + dt.timedelta(hours=10)
        lines = [line(SLEEP_UTC, "sleep notification recvd: NSWorkspaceWillSleepNotification", SERVICE),
                 line(boot, "Starting Service version 4.8.0.191", SERVICE)]
        lines += [line(boot + dt.timedelta(seconds=20 * i), "ERR real daytime failure")
                  for i in range(1, 200)]
        tl = pm.build(lines, [])["timeline"]
        assert tl.intervals == [(SLEEP_UTC, boot)]
        day = FakeFinding("X-6", [l for l in lines if "daytime failure" in l[1]])
        pm.annotate_findings([day], tl)
        assert day.sleep_time is False
        assert day.power_context == {"awake": 199}

    def test_screen_unlock_ends_a_suspend(self):
        unlock = SLEEP_UTC + dt.timedelta(hours=10)
        lines = [line(SLEEP_UTC, "sleep notification recvd: NSWorkspaceWillSleepNotification", SERVICE),
                 line(unlock, "Screen getting Unlocked", SERVICE),
                 line(unlock + dt.timedelta(minutes=5), "normal use", SERVICE)]
        tl = pm.build(lines, [])["timeline"]
        assert tl.state_at(unlock + dt.timedelta(minutes=5)) == "awake"

    def test_running_lines_are_not_clock_anchors(self, tmp_path):
        # An unlock one second after the wake must not be counted as a
        # third sleep/wake event checked against the ledger.
        db = make_ledger(tmp_path, TestClock.LEDGER)
        lines = night() + [line(WAKE_UTC + dt.timedelta(seconds=1), "Screen getting Unlocked", SERVICE)]
        assert pm.build(lines, [db])["clock"]["anchors_utc"] == 2


# ── findings ─────────────────────────────────────────────────────────────────

class TestFindings:
    def setup_method(self):
        self.lines = night()
        self.tl = pm.build(self.lines, [])["timeline"]

    def test_sleep_time_finding_is_tagged(self):
        asleep = FakeFinding("X-1", [l for l in self.lines if "GOOD] to [BAD" in l[1]])
        awake = FakeFinding("X-2", [l for l in self.lines if "normal use" in l[1]])
        other = FakeFinding("X-3", [("/b/AppInfo.log", "no timestamp here")])
        pm.annotate_findings([asleep, awake, other], self.tl)
        assert asleep.sleep_time is True
        assert asleep.power_context == {"asleep": 12}
        assert awake.sleep_time is False
        assert not hasattr(other, "power_context")

    def test_mostly_awake_finding_is_not_sleep_time(self):
        mixed = FakeFinding("X-4", [l for l in self.lines
                                    if "normal use" in l[1] or "still running" in l[1]])
        pm.annotate_findings([mixed], self.tl)
        assert mixed.sleep_time is False
        assert mixed.power_context == {"awake": 2, "asleep": 1}

    def test_hits_that_cannot_be_placed_count_against_the_tag(self):
        asleep = [l for l in self.lines if "GOOD] to [BAD" in l[1]]           # 12
        db_row = ("/b/upm_device_events.db", "[SQLITE_ANALYSIS] event=x count=614")
        mostly = FakeFinding("X-7", asleep + [db_row])                         # 12 of 13
        partly = FakeFinding("X-8", asleep[:9] + [db_row, db_row])             # 9 of 11
        pm.annotate_findings([mostly, partly], self.tl)
        assert mostly.sleep_time is True
        assert partly.sleep_time is False
        assert partly.power_context == {"asleep": 9, "untimed": 2}
        assert "2 could not be placed in time." in pm.finding_html(partly)

    def test_other_client_logs_are_placed_in_time_too(self):
        upm = "/b/ZSAUpm_ZDeviceEvents_2026-06-09-00-47-40.065848.log.zip"
        hit = line(SLEEP_UTC + dt.timedelta(seconds=1001), "saving event zcc_proxy_health_bad", upm)
        f = FakeFinding("X-9", [hit])
        pm.annotate_findings([f], self.tl)
        assert f.power_context == {"asleep": 1}

    def test_sleep_time_finding_is_not_a_root_cause(self):
        asleep = FakeFinding("X-1", [], severity="CRITICAL")
        asleep.sleep_time = True
        awake = FakeFinding("X-2", [], severity="LOW")
        corr = RootCauseCorrelator([asleep, awake])
        roots, secondary = corr.correlate()
        assert [f.id for f in roots] == ["X-2"]
        assert [f.id for f in corr.sleep_time] == ["X-1"]
        assert not getattr(asleep, "unexplained", False)


# ── ledger ───────────────────────────────────────────────────────────────────

def test_ledger_counts_events_inside_suspends(tmp_path):
    rows = [(SLEEP_UTC, "sys_os_suspend"), (WAKE_UTC, "sys_os_resume")]
    rows += [(SLEEP_UTC + dt.timedelta(minutes=10 * i), "health_bad") for i in range(1, 21)]
    rows += [(WAKE_UTC + dt.timedelta(minutes=10 * i), "health_bad") for i in range(1, 6)]
    model = pm.build([], [make_ledger(tmp_path, rows)])
    led = model["ledger"]
    assert led["events"] == [{"name": "health_bad", "total": 25, "in_suspend": 20}]


# ── report output ────────────────────────────────────────────────────────────

def test_report_states_the_clock_and_lists_sleep_time_findings(tmp_path):
    db = make_ledger(tmp_path, TestClock.LEDGER)
    lines = night()
    model = pm.build(lines, [db])
    f = FakeFinding("X-1", [l for l in lines if "GOOD] to [BAD" in l[1]])
    pm.annotate_findings([f], model["timeline"])
    page = pm.render_html(model, [f])
    assert "timestamps are <strong>UTC</strong>" in page
    assert "UTC-07:00" in page
    assert "local Mon 18:37" in page             # the suspend, in device local time
    assert "1 finding belongs to the sleep cycle" in page
    assert 'href="#finding-X-1"' in page
    assert "12 of 12 hits fell while the machine was suspended." in pm.finding_html(f)


def test_finding_line_separates_hits_logged_just_after_wake():
    lines = night()
    tl = pm.build(lines, [])["timeline"]
    f = FakeFinding("X-5", [l for l in lines
                            if "GOOD] to [BAD" in l[1] or "leftover" in l[1]])
    pm.annotate_findings([f], tl)
    assert f.power_context == {"asleep": 12, "waking": 1}
    assert ("12 of 13 hits fell while the machine was suspended "
            "and 1 in the 10 s after it woke.") in pm.finding_html(f)


def test_ledger_table_lists_awake_and_suspended_counts(tmp_path):
    rows = list(TestClock.LEDGER)
    rows += [(SLEEP_UTC + dt.timedelta(minutes=10 * i), "health_bad") for i in range(1, 21)]
    rows += [(WAKE_UTC + dt.timedelta(minutes=10 * i), "health_bad") for i in range(1, 6)]
    page = pm.render_html(pm.build(night(), [make_ledger(tmp_path, rows)]), [])
    assert "<td>health_bad</td><td>20</td><td>5</td><td>80%</td>" in page


# ── the detections that describe the mechanism ───────────────────────────────

with open(os.path.join(os.path.dirname(__file__), "..", "detections", "macos.yaml"), encoding="utf-8") as _mac_fh:
    MAC = {d["id"]: d for d in yaml.safe_load(_mac_fh)}
T0 = dt.datetime(2026, 6, 9, 2, 30, 7)


def fired(det_id, lines):
    return evaluate_detection(MAC[det_id], lines_to_events(lines)).fired


def test_mac063_tunnel_down_through_sleep():
    down = line(T0, "ZTMT::detectAndHandleT2Deadlock recording state change "
                    "from: [TUNNEL_FORWARDING] to [CONNECTING]")
    up = lambda minutes: line(T0 + dt.timedelta(minutes=minutes),
                              "ZTMT::detectAndHandleT2Deadlock recording state change "
                              "from: [CONNECTING] to [TUNNEL_FORWARDING]")
    assert fired("MAC-063", [down, up(739)])     # the reference night: 12 h 19 m
    assert not fired("MAC-063", [down, up(5)])   # an ordinary reconnect


def test_mac064_proxy_remarked_bad_while_already_bad():
    state = lambda i, old: line(T0 + dt.timedelta(seconds=i),
                                f"ZPHM: Changing proxy state from: [{old}] to [BAD]")
    assert fired("MAC-064", [state(i, "BAD") for i in range(3)])
    assert not fired("MAC-064", [state(i, "BAD") for i in range(2)])
    assert not fired("MAC-064", [state(i, "GOOD") for i in range(5)])


def test_mac057_fires_without_debug_lines():
    # Zipped logs carry no debug lines by default. The INFO-level sleep
    # line must be enough.
    asleep = line(T0, "Skip raising ZPN connection failure events because "
                      "system is in sleep state. Reason: read_failure")
    conns = [line(T0 + dt.timedelta(seconds=1), f"===> ID={i}, TUN-Proxy: connection to 192.0.2.1")
             for i in range(12)]
    assert fired("MAC-057", [asleep] + conns)
    assert not fired("MAC-057", conns)


def test_mac065_probe_spanning_a_sleep_gap():
    probe = lambda ms: line(T0, "ZPHM: onProxyHealthResult: [IP: [192.0.2.1] "
                                f"Port: [443]] = millis:{ms}")
    assert fired("MAC-065", [probe(1029623)])
    assert not fired("MAC-065", [probe(59)])
