"""
Pytest configuration and shared fixtures for enterprise_config tests.
"""

import pytest


@pytest.fixture
def sample_zscaler_log_lines():
    """
    Standard Zscaler tunnel log lines for testing.
    Includes cloud instance, VPN, AD, PAC, forwarding profile, and bypass events.
    """
    return [
        "2026-04-10 14:30:22.123(PDT) INFO  connecting to gateway.zscalerthree.net",
        "2026-04-10 14:30:23.456(PDT) INFO  VPN detected: sslvpn.corp.example.com",
        "2026-04-10 14:30:24.789(PDT) INFO  _kerberos._tcp.ad.example.com found",
        "2026-04-10 14:30:25.000(PDT) INFO  PAC URL: https://pac.zscalerthree.net/getpac?user=test",
        "2026-04-10 14:30:26.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"proxyActionType\":\"TUNNEL\",\"tunnel2FallbackType\":\"T1_WITH_BYPASS\",\"primaryTransport\":\"DTLS\",\"zpnActionType\":\"TUNNEL\",\"redirectWebTraffic\":1,\"dropIpv6Traffic\":false,\"blockUnreachableDomainsTraffic\":1,\"enablePacketTunnel\":0,\"latencyBasedZenEnablement\":false,\"systemProxy\":\"{}\"}",
        "2026-04-10 14:30:27.111(PDT) INFO  gpproxy.internal.example.com unreachable",
        "2026-04-10 14:30:28.222(PDT) INFO  _ldap._tcp.corp.example.com lookup failed",
    ]


@pytest.fixture
def pac_javascript_log_lines():
    """Log lines containing a complete PAC file JavaScript body."""
    return [
        "2026-04-10 14:35:00.000(PDT) INFO  Fetching PAC from server",
        "2026-04-10 14:35:01.000(PDT) INFO  function FindProxyForURL(url, host) {",
        "2026-04-10 14:35:01.100(PDT) INFO    // Bypass direct access to internal domains",
        "2026-04-10 14:35:01.200(PDT) INFO    if (shExpMatch(url, \"*.internal.example.com\")) {",
        "2026-04-10 14:35:01.300(PDT) INFO      return \"DIRECT\";",
        "2026-04-10 14:35:01.400(PDT) INFO    }",
        "2026-04-10 14:35:01.500(PDT) INFO    if (dnsDomainIs(host, \"secure.example.com\")) {",
        "2026-04-10 14:35:01.600(PDT) INFO      return \"DIRECT\";",
        "2026-04-10 14:35:01.700(PDT) INFO    }",
        "2026-04-10 14:35:01.800(PDT) INFO    if (shExpMatch(url, \"*.saas.example.com\")) {",
        "2026-04-10 14:35:01.900(PDT) INFO      return \"PROXY proxy.example.com:8080\";",
        "2026-04-10 14:35:02.000(PDT) INFO    }",
        "2026-04-10 14:35:02.100(PDT) INFO    return \"PROXY 192.168.1.1:3128\";",
        "2026-04-10 14:35:02.200(PDT) INFO  }",
        "2026-04-10 14:35:03.000(PDT) INFO  PAC parsing completed",
    ]


@pytest.fixture
def empty_log_lines():
    """Empty log lines list."""
    return []


@pytest.fixture
def log_lines_with_non_strings():
    """Log lines list containing non-string items."""
    return [
        "2026-04-10 14:30:22.123(PDT) INFO  connecting to gateway.zscalerthree.net",
        None,
        123,
        "2026-04-10 14:30:23.456(PDT) INFO  VPN detected: sslvpn.corp.example.com",
        ["list", "item"],
        {"dict": "item"},
        "2026-04-10 14:30:24.789(PDT) INFO  _kerberos._tcp.ad.example.com found",
    ]


@pytest.fixture
def multiple_cloud_instances():
    """Log lines with multiple cloud instance references."""
    return [
        "2026-04-10 14:30:22.123(PDT) INFO  gateway.zscalerthree.net",
        "2026-04-10 14:30:23.456(PDT) INFO  pac.zscalerone.net",
        "2026-04-10 14:30:24.789(PDT) INFO  mobile.zscloud.net",
        "2026-04-10 14:30:25.000(PDT) INFO  login.zscalertwo.net",
    ]


@pytest.fixture
def multiple_vpn_domains():
    """Log lines with various VPN domain patterns."""
    return [
        "2026-04-10 14:30:22.123(PDT) INFO  vpn.corp.example.com detected",
        "2026-04-10 14:30:23.456(PDT) INFO  sslvpn.internal.example.com",
        "2026-04-10 14:30:24.789(PDT) INFO  gpproxy.secure.example.com unreachable",
        "2026-04-10 14:30:25.000(PDT) INFO  globalprotect-vpn.prod.example.com",
    ]


@pytest.fixture
def multiple_ad_domains():
    """Log lines with Active Directory domain patterns."""
    return [
        "2026-04-10 14:30:22.123(PDT) INFO  _kerberos._tcp.ad.example.com",
        "2026-04-10 14:30:23.456(PDT) INFO  _ldap._tcp.corp.example.com",
        "2026-04-10 14:30:24.789(PDT) INFO  office.corp.internal.com",
        "2026-04-10 14:30:25.000(PDT) INFO  _kerberos._tcp.us-west.ad.example.com",
    ]


@pytest.fixture
def multiple_pac_urls():
    """Log lines with various PAC URL patterns."""
    return [
        "2026-04-10 14:30:22.123(PDT) INFO  PAC URL: https://pac.zscalerthree.net/getpac?user=test&time=123",
        "2026-04-10 14:30:23.456(PDT) INFO  Fallback PAC: https://pac.zscalerone.net/getpac?user=fallback",
        "2026-04-10 14:30:24.789(PDT) INFO  Corporate PAC: https://pac.corp.example.com/pac.js",
    ]


@pytest.fixture
def forwarding_profile_logs():
    """Log lines with multiple forwarding profile updates."""
    return [
        "2026-04-10 14:30:22.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"proxyActionType\":\"TUNNEL\",\"tunnel2FallbackType\":\"T1_WITH_BYPASS\",\"primaryTransport\":\"DTLS\",\"zpnActionType\":\"TUNNEL\",\"redirectWebTraffic\":1,\"dropIpv6Traffic\":false,\"blockUnreachableDomainsTraffic\":0,\"enablePacketTunnel\":1,\"latencyBasedZenEnablement\":true,\"systemProxy\":\"{}\"}",
        "2026-04-10 14:31:22.000(PDT) INFO  Updating forwarding profile to: (TUNNEL_LOCAL_PROXY) {\"proxyActionType\":\"ENFORCE_PROXY\",\"tunnel2FallbackType\":\"NONE\",\"primaryTransport\":\"TLS\",\"zpnActionType\":\"NONE\",\"redirectWebTraffic\":0,\"dropIpv6Traffic\":true,\"blockUnreachableDomainsTraffic\":1,\"enablePacketTunnel\":0,\"latencyBasedZenEnablement\":false,\"systemProxy\":\"{\\\"pacDataPath\\\":\\\"https://pac.zscalerthree.net/getpac\\\"}\"}",
    ]


@pytest.fixture
def bypass_sequence_logs():
    """Log lines showing bypass failure chains."""
    return [
        "2026-04-10 14:30:00.000(PDT) INFO  WinHttpGetProxyForUrl Failed",
        "2026-04-10 14:30:05.000(PDT) INFO  PAC download failed",
        "2026-04-10 14:30:10.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"proxyActionType\":\"TUNNEL\"}",
        "2026-04-10 14:30:15.000(PDT) INFO  bypassReason=3 in service discovery",
        "2026-04-10 14:30:20.000(PDT) INFO  tunnel disconnect detected",
    ]


@pytest.fixture
def vpn_bypass_sequence_logs():
    """Log lines showing VPN-triggered bypass sequences."""
    return [
        "2026-04-10 14:30:00.000(PDT) INFO  VPN detected",
        "2026-04-10 14:30:05.000(PDT) INFO  networkType changed to TRUSTED",
        "2026-04-10 14:30:10.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"proxyActionType\":\"TUNNEL\"}",
        "2026-04-10 14:30:15.000(PDT) INFO  bypassReason=1",
        "2026-04-10 14:30:20.000(PDT) INFO  connection reset",
    ]


@pytest.fixture
def app_bypass_failure_logs():
    """Log lines showing app bypass failures."""
    return [
        "2026-04-10 14:30:00.000(PDT) INFO  [AppBypass] initialize failed",
        "2026-04-10 14:30:05.000(PDT) INFO  [AppBypass] error: invalid config",
        "2026-04-10 14:30:10.000(PDT) INFO  INTERNET_PER_CONN_PROXY_BYPASS failed",
        "2026-04-10 14:30:15.000(PDT) INFO  tunnel connection lost",
    ]
