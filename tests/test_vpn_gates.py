"""Bidirectional verification of the presence-gated AnyConnect family.

The original VPN-003/004/005 fired on every device (their 'evidence' was
ZCC's own configureTunDNS lines, Zscaler's fc00::6440 utun prefix, and
ZCC's own 'Checking VPN for:' probe). The gated replacements must:
  (a) stay silent without AnyConnect present  — verified on the real
      2026-06-09 bundle by the regression harness (must_not_fire), and
      by the negative test here;
  (b) FIRE when AnyConnect is genuinely present — synthetic fixture here.
"""
import glob
import os

import yaml

from zscaler_analyzer.detection_dsl import evaluate_detection, lines_to_events

with open(os.path.join(os.path.dirname(__file__), "..", "detections", "vpn.yaml"), encoding="utf-8") as _vpn_fh:
    DET = {d["id"]: d for d in yaml.safe_load(_vpn_fh)}

PRESENCE = [
    ("AppInfo.log",
     "  501  4242  /opt/cisco/secureclient/bin/vpnagentd -secureclient"),
    ("AppInfo.log",
     "  *  com.cisco.secureclient.vpnextension (5.1.4.74) Cisco Secure "
     "Client - AnyConnect VPN [activated enabled]"),
]


def _events(extra):
    return lines_to_events(PRESENCE + extra)


def test_vpn003_fires_with_anyconnect_and_corp_dns():
    evs = _events([("AppInfo.log", "resolver #1 nameserver[0] : 10.250.16.21")])
    assert evaluate_detection(DET["VPN-003"], evs).fired


def test_vpn003_silent_without_anyconnect():
    evs = lines_to_events(
        [("AppInfo.log", "resolver #1 nameserver[0] : 10.250.16.21")])
    assert not evaluate_detection(DET["VPN-003"], evs).fired


def test_vpn004_fires_with_anyconnect_and_ipv6_symptom():
    evs = _events([("ZSATunnel_x.log",
                    "2026-06-11 09:00:02.000000(-0700)[1:2] INF def iface "
                    "ipv6:fe80::1234 primary service:com.cisco.anyconnect.vpn")])
    assert evaluate_detection(DET["VPN-004"], evs).fired


def test_vpn004_silent_on_zscaler_own_ipv6_lines():
    # fc00::6440 is ZSCALER's utun prefix — the original false-positive bait
    evs = lines_to_events([("ZSATunnel_x.log",
                            "2026-06-11 09:00:02.000000(-0700)[1:2] INF "
                            "ifconfig utun4 inet6 fc00::6440:1")])
    assert not evaluate_detection(DET["VPN-004"], evs).fired


def test_vpn005_fires_on_positive_presence():
    assert evaluate_detection(DET["VPN-005"], _events([])).fired


def test_vpn005_silent_on_zcc_probe_line():
    # ZCC's own coexistence probe is NOT evidence of AnyConnect presence
    evs = lines_to_events([("ZSATunnel_x.log",
                            "2026-06-11 09:00:02.000000(-0700)[1:2] INF "
                            "Checking VPN for: Cisco AnyConnect")])
    assert not evaluate_detection(DET["VPN-005"], evs).fired
