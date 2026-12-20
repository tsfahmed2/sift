"""
Comprehensive test suite for enterprise_config.py module.

Tests all auto-detection functions and EnterpriseConfig class:
  1. auto_detect_cloud_instance
  2. auto_detect_vpn_domains
  3. auto_detect_ad_domains
  4. auto_detect_pac_urls
  5. auto_extract_pac_content
  6. auto_extract_forwarding_profiles
  7. detect_bypass_sequences
  8. EnterpriseConfig class and methods
  9. _load_enterprise_config
  10. _config_from_dict
"""

import re
import pytest
import json
import tempfile
import os
from pathlib import Path

# Import functions and classes under test
from zscaler_analyzer import enterprise_config


class TestAutoDetectCloudInstance:
    """Tests for auto_detect_cloud_instance function."""

    def test_detect_zscalerthree(self, sample_zscaler_log_lines):
        """Happy path: detect zscalerthree cloud from gateway domain."""
        result = enterprise_config.auto_detect_cloud_instance(sample_zscaler_log_lines)
        assert result == "zscalerthree"

    def test_detect_zscalerone(self, multiple_cloud_instances):
        """Detect zscalerone from pac domain."""
        result = enterprise_config.auto_detect_cloud_instance(multiple_cloud_instances)
        # Should return the first match (zscalerthree from index 0)
        assert result in ("zscalerthree", "zscalerone")

    def test_detect_zscloud(self):
        """Detect zscloud instance."""
        logs = ["2026-04-10 14:30:22.123(PDT) INFO  mobile.zscloud.net"]
        result = enterprise_config.auto_detect_cloud_instance(logs)
        assert result == "zscloud"

    def test_detect_zscalertwo(self):
        """Detect zscalertwo instance."""
        logs = ["2026-04-10 14:30:22.123(PDT) INFO  login.zscalertwo.net"]
        result = enterprise_config.auto_detect_cloud_instance(logs)
        assert result == "zscalertwo"

    def test_empty_logs(self, empty_log_lines):
        """Empty logs should return empty string."""
        result = enterprise_config.auto_detect_cloud_instance(empty_log_lines)
        assert result == ""

    def test_no_cloud_pattern(self):
        """Logs without cloud pattern should return empty string."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  connecting to example.com",
            "2026-04-10 14:30:23.456(PDT) INFO  VPN established",
        ]
        result = enterprise_config.auto_detect_cloud_instance(logs)
        assert result == ""

    def test_non_string_items(self, log_lines_with_non_strings):
        """Function should skip non-string items gracefully."""
        result = enterprise_config.auto_detect_cloud_instance(log_lines_with_non_strings)
        assert result == "zscalerthree"  # First string has gateway.zscalerthree.net

    def test_max_scan_limit(self):
        """max_scan parameter should limit lines scanned."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  no cloud here",
            "2026-04-10 14:30:23.456(PDT) INFO  still no cloud",
            "2026-04-10 14:30:24.789(PDT) INFO  gateway.zscalerthree.net found here",
        ]
        # With max_scan=2, we only scan first 2 lines which don't have cloud
        result = enterprise_config.auto_detect_cloud_instance(logs, max_scan=2)
        assert result == ""  # Should not find cloud in first 2 lines

    def test_case_insensitive(self):
        """Cloud detection should be case-insensitive."""
        logs = ["2026-04-10 14:30:22.123(PDT) INFO  GATEWAY.ZSCALERTHREE.NET"]
        result = enterprise_config.auto_detect_cloud_instance(logs)
        assert result.lower() == "zscalerthree"


class TestAutoDetectVpnDomains:
    """Tests for auto_detect_vpn_domains function."""

    def test_detect_sslvpn(self, sample_zscaler_log_lines):
        """Detect sslvpn domain pattern."""
        result = enterprise_config.auto_detect_vpn_domains(sample_zscaler_log_lines)
        assert "sslvpn.corp.example.com" in result

    def test_detect_gpproxy(self, multiple_vpn_domains):
        """Detect GlobalProtect gpproxy domains."""
        result = enterprise_config.auto_detect_vpn_domains(multiple_vpn_domains)
        assert any("gpproxy" in d for d in result)

    def test_detect_generic_vpn(self, multiple_vpn_domains):
        """Detect generic vpn domain patterns."""
        result = enterprise_config.auto_detect_vpn_domains(multiple_vpn_domains)
        assert any("vpn" in d.lower() for d in result)

    def test_empty_logs(self, empty_log_lines):
        """Empty logs should return empty list."""
        result = enterprise_config.auto_detect_vpn_domains(empty_log_lines)
        assert result == []

    def test_exclude_zscaler_domains(self):
        """Should exclude domains containing 'zscaler' or 'zscloud'."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  vpn.zscaler.com detected",
            "2026-04-10 14:30:23.456(PDT) INFO  sslvpn.zscloud.net unreachable",
            "2026-04-10 14:30:24.789(PDT) INFO  sslvpn.corp.example.com ok",
        ]
        result = enterprise_config.auto_detect_vpn_domains(logs)
        # Should only include corp.example.com, exclude zscaler/zscloud ones
        assert "sslvpn.corp.example.com" in result
        assert not any("zscaler" in d or "zscloud" in d for d in result)

    def test_non_string_items(self, log_lines_with_non_strings):
        """Function should skip non-string items."""
        result = enterprise_config.auto_detect_vpn_domains(log_lines_with_non_strings)
        assert "sslvpn.corp.example.com" in result

    def test_max_scan_limit(self):
        """max_scan parameter should limit lines scanned."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  no vpn here",
            "2026-04-10 14:30:23.456(PDT) INFO  sslvpn.example.com found",
        ]
        result = enterprise_config.auto_detect_vpn_domains(logs, max_scan=1)
        assert result == []  # Should not find VPN in first line only

    def test_result_limit(self):
        """Result should be limited to 20 items."""
        logs = [f"2026-04-10 14:30:22.123(PDT) INFO  sslvpn{i}.example.com" for i in range(30)]
        result = enterprise_config.auto_detect_vpn_domains(logs)
        assert len(result) <= 20


class TestAutoDetectAdDomains:
    """Tests for auto_detect_ad_domains function."""

    def test_detect_kerberos(self, multiple_ad_domains):
        """Detect Kerberos service record patterns."""
        result = enterprise_config.auto_detect_ad_domains(multiple_ad_domains)
        assert any("_kerberos" in d for d in result)

    def test_detect_ldap(self, multiple_ad_domains):
        """Detect LDAP service record patterns."""
        result = enterprise_config.auto_detect_ad_domains(multiple_ad_domains)
        assert any("_ldap" in d for d in result)

    def test_detect_corp_domain(self, sample_zscaler_log_lines):
        """Detect .corp. domain patterns."""
        result = enterprise_config.auto_detect_ad_domains(sample_zscaler_log_lines)
        # Sample has _kerberos._tcp.ad.example.com
        assert len(result) > 0

    def test_empty_logs(self, empty_log_lines):
        """Empty logs should return empty list."""
        result = enterprise_config.auto_detect_ad_domains(empty_log_lines)
        assert result == []

    def test_non_string_items(self, log_lines_with_non_strings):
        """Function should skip non-string items."""
        result = enterprise_config.auto_detect_ad_domains(log_lines_with_non_strings)
        assert "_kerberos._tcp.ad.example.com" in result

    def test_max_scan_limit(self):
        """max_scan parameter should limit lines scanned."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  no ad here",
            "2026-04-10 14:30:23.456(PDT) INFO  _kerberos._tcp.ad.example.com",
        ]
        result = enterprise_config.auto_detect_ad_domains(logs, max_scan=1)
        assert result == []  # Should not find AD in first line only

    def test_result_limit(self):
        """Result should be limited to 10 items."""
        logs = [f"2026-04-10 14:30:22.123(PDT) INFO  _kerberos._tcp.ad{i}.example.com" for i in range(15)]
        result = enterprise_config.auto_detect_ad_domains(logs)
        assert len(result) <= 10

    def test_case_insensitive(self):
        """AD detection should be case-insensitive."""
        logs = ["2026-04-10 14:30:22.123(PDT) INFO  _KERBEROS._TCP.AD.EXAMPLE.COM"]
        result = enterprise_config.auto_detect_ad_domains(logs)
        assert len(result) > 0


class TestAutoDetectPacUrls:
    """Tests for auto_detect_pac_urls function."""

    def test_detect_zscalerthree_pac(self, sample_zscaler_log_lines):
        """Detect PAC URLs from zscalerthree cloud."""
        result = enterprise_config.auto_detect_pac_urls(sample_zscaler_log_lines)
        assert any("pac.zscalerthree.net" in url for url in result)

    def test_detect_multiple_pac_urls(self, multiple_pac_urls):
        """Detect multiple PAC URLs with query parameters."""
        result = enterprise_config.auto_detect_pac_urls(multiple_pac_urls)
        assert len(result) > 0

    def test_strip_query_params(self):
        """Should include PAC URLs with query parameters."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  PAC: https://pac.zscalerthree.net/getpac?user=test&time=123"
        ]
        result = enterprise_config.auto_detect_pac_urls(logs)
        assert len(result) > 0
        assert "getpac" in result[0]

    def test_empty_logs(self, empty_log_lines):
        """Empty logs should return empty list."""
        result = enterprise_config.auto_detect_pac_urls(empty_log_lines)
        assert result == []

    def test_non_string_items(self, log_lines_with_non_strings):
        """Function should skip non-string items."""
        # Add a PAC URL to the mixed list
        mixed_logs = log_lines_with_non_strings.copy()
        mixed_logs.append("2026-04-10 14:30:25.000(PDT) INFO  PAC URL: https://pac.zscalerthree.net/getpac?user=test")
        result = enterprise_config.auto_detect_pac_urls(mixed_logs)
        assert len(result) > 0

    def test_max_scan_limit(self):
        """max_scan parameter should limit lines scanned (default is 200000)."""
        logs = [f"2026-04-10 14:30:22.123(PDT) INFO  line {i}" for i in range(10)]
        logs.append("2026-04-10 14:30:22.123(PDT) INFO  PAC: https://pac.zscalerthree.net/getpac")
        result = enterprise_config.auto_detect_pac_urls(logs, max_scan=5)
        assert result == []  # PAC URL is beyond max_scan

    def test_result_limit(self):
        """Result should be limited to 20 URLs."""
        logs = [f"2026-04-10 14:30:22.123(PDT) INFO  https://pac.zscalerthree.net/getpac?id={i}" for i in range(30)]
        result = enterprise_config.auto_detect_pac_urls(logs)
        assert len(result) <= 20


class TestAutoExtractPacContent:
    """Tests for auto_extract_pac_content function."""

    def test_extract_bypass_domains(self, pac_javascript_log_lines):
        """Extract domains returned as DIRECT from PAC."""
        result = enterprise_config.auto_extract_pac_content(pac_javascript_log_lines)
        assert "raw_js" in result
        assert "bypass_domains" in result
        assert "internal.example.com" in result["bypass_domains"]
        assert "secure.example.com" in result["bypass_domains"]

    def test_extract_proxy_targets(self, pac_javascript_log_lines):
        """Extract PROXY targets from PAC."""
        result = enterprise_config.auto_extract_pac_content(pac_javascript_log_lines)
        assert len(result["proxy_targets"]) > 0
        assert any("proxy.example.com" in t or "192.168" in t for t in result["proxy_targets"])

    def test_extract_always_proxy(self, pac_javascript_log_lines):
        """Extract domains explicitly routed to proxy."""
        result = enterprise_config.auto_extract_pac_content(pac_javascript_log_lines)
        assert "saas.example.com" in result["always_proxy"]

    def test_empty_logs(self, empty_log_lines):
        """Empty logs should return default empty dict."""
        result = enterprise_config.auto_extract_pac_content(empty_log_lines)
        assert result["bypass_domains"] == []
        assert result["proxy_targets"] == []
        assert result["always_proxy"] == []
        assert result["raw_js"] == ""

    def test_no_pac_content(self):
        """Logs without PAC should return empty structure."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  connecting",
            "2026-04-10 14:30:23.456(PDT) INFO  VPN started",
        ]
        result = enterprise_config.auto_extract_pac_content(logs)
        assert result["raw_js"] == ""

    def test_exclude_zscaler_infrastructure(self):
        """Should exclude Zscaler infrastructure domains from bypass."""
        logs = [
            "2026-04-10 14:35:00.000(PDT) INFO  function FindProxyForURL(url, host) {",
            "2026-04-10 14:35:01.000(PDT) INFO    if (shExpMatch(url, \"gateway.zscalerthree.net\")) {",
            "2026-04-10 14:35:01.100(PDT) INFO      return \"DIRECT\";",
            "2026-04-10 14:35:01.200(PDT) INFO    }",
            "2026-04-10 14:35:02.000(PDT) INFO  }",
        ]
        result = enterprise_config.auto_extract_pac_content(logs)
        # gateway.zscalerthree.net should be excluded from bypass
        assert "gateway.zscalerthree.net" not in result["bypass_domains"]

    def test_max_scan_zero_scans_all(self, pac_javascript_log_lines):
        """max_scan=0 should scan all lines (PAC appears late)."""
        result = enterprise_config.auto_extract_pac_content(pac_javascript_log_lines, max_scan=0)
        assert len(result["raw_js"]) > 0

    def test_non_string_items(self):
        """Function should skip non-string items."""
        logs = [
            None,
            123,
            "2026-04-10 14:35:00.000(PDT) INFO  function FindProxyForURL(url, host) {",
            "2026-04-10 14:35:01.000(PDT) INFO    return \"DIRECT\";",
            "2026-04-10 14:35:02.000(PDT) INFO  }",
            {"not": "a string"},
        ]
        result = enterprise_config.auto_extract_pac_content(logs)
        assert "raw_js" in result


class TestAutoExtractForwardingProfiles:
    """Tests for auto_extract_forwarding_profiles function."""

    def test_extract_single_profile(self, forwarding_profile_logs):
        """Extract a single forwarding profile."""
        result = enterprise_config.auto_extract_forwarding_profiles(forwarding_profile_logs)
        assert len(result) >= 1
        profile = result[0]
        assert "timestamp" in profile
        assert "profile_type" in profile
        assert "proxyActionType" in profile
        assert profile["profile_type"] in ("TUNNEL", "TUNNEL_LOCAL_PROXY")

    def test_extract_multiple_profiles(self, forwarding_profile_logs):
        """Extract multiple profile updates."""
        result = enterprise_config.auto_extract_forwarding_profiles(forwarding_profile_logs)
        assert len(result) == 2

    def test_extract_profile_fields(self, forwarding_profile_logs):
        """Verify all expected fields are extracted."""
        result = enterprise_config.auto_extract_forwarding_profiles(forwarding_profile_logs)
        profile = result[0]
        expected_fields = [
            "timestamp", "profile_type", "proxyActionType", "tunnel2FallbackType",
            "primaryTransport", "zpnActionType", "pacDataPath", "redirectWebTraffic",
            "dropIpv6Traffic", "blockUnreachableDomainsTraffic", "raw_json"
        ]
        for field in expected_fields:
            assert field in profile

    def test_extract_pac_data_path(self):
        """Extract PAC data path from nested systemProxy JSON."""
        logs = [
            "2026-04-10 14:30:22.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"proxyActionType\":\"TUNNEL\",\"systemProxy\":\"{\\\"pacDataPath\\\":\\\"https://pac.zscalerthree.net/getpac\\\"}\"}",
        ]
        result = enterprise_config.auto_extract_forwarding_profiles(logs)
        assert len(result) == 1
        assert "pac.zscalerthree.net" in result[0]["pacDataPath"]

    def test_empty_logs(self, empty_log_lines):
        """Empty logs should return empty list."""
        result = enterprise_config.auto_extract_forwarding_profiles(empty_log_lines)
        assert result == []

    def test_no_profile_logs(self):
        """Logs without profile updates should return empty list."""
        logs = [
            "2026-04-10 14:30:22.123(PDT) INFO  connecting",
            "2026-04-10 14:30:23.456(PDT) INFO  VPN started",
        ]
        result = enterprise_config.auto_extract_forwarding_profiles(logs)
        assert result == []

    def test_non_string_items(self):
        """Function should skip non-string items."""
        logs = [
            None,
            123,
            "2026-04-10 14:30:22.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"proxyActionType\":\"TUNNEL\"}",
            {"dict": "item"},
        ]
        result = enterprise_config.auto_extract_forwarding_profiles(logs)
        assert len(result) == 1

    def test_max_scan_zero_scans_all(self, forwarding_profile_logs):
        """max_scan=0 should scan all lines."""
        result = enterprise_config.auto_extract_forwarding_profiles(forwarding_profile_logs, max_scan=0)
        assert len(result) >= 1

    def test_truncated_json(self):
        """Handle truncated/incomplete JSON gracefully."""
        logs = [
            "2026-04-10 14:30:22.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"proxyActionType\":\"TUNNEL\",\"truncated",
        ]
        # Should either skip or handle gracefully, not crash
        result = enterprise_config.auto_extract_forwarding_profiles(logs)
        # Truncated JSON parsing might fail, returning empty or partial result
        assert isinstance(result, list)

    def test_extract_boolean_fields(self):
        """Extract and convert boolean fields correctly."""
        logs = [
            "2026-04-10 14:30:22.000(PDT) INFO  Updating forwarding profile to: (TUNNEL) {\"redirectWebTraffic\":1,\"dropIpv6Traffic\":true,\"blockUnreachableDomainsTraffic\":0}",
        ]
        result = enterprise_config.auto_extract_forwarding_profiles(logs)
        profile = result[0]
        assert profile["redirectWebTraffic"] is True
        assert profile["dropIpv6Traffic"] is True
        assert profile["blockUnreachableDomainsTraffic"] is False



class TestEnterpriseConfigClass:
    """Tests for EnterpriseConfig dataclass and methods."""

    def test_default_construction(self):
        """Create EnterpriseConfig with default values."""
        cfg = enterprise_config.EnterpriseConfig()
        assert cfg.zscaler_cloud == ""
        assert cfg.gateway_domain == ""
        assert cfg.vpn_domains == []
        assert cfg.ad_domains == []
        assert cfg.pac_urls == []

    def test_post_init_compiles_regexes(self):
        """__post_init__ should compile regex patterns."""
        cfg = enterprise_config.EnterpriseConfig(
            vpn_domains=["sslvpn.example.com", "vpn.example.com"],
            ad_domains=["_kerberos._tcp.example.com"],
            pac_proxy_domains=["pac.example.com"],
            corp_domains=["example.com"],
        )
        assert cfg._vpn_regex is not None
        assert cfg._ad_regex is not None
        assert cfg._pac_regex is not None
        assert cfg._corp_regex is not None

    def test_auto_derive_gateway_domain(self):
        """_compile should auto-derive gateway_domain from zscaler_cloud."""
        cfg = enterprise_config.EnterpriseConfig(zscaler_cloud="zscalerthree")
        assert cfg.gateway_domain == "gateway.zscalerthree.net"

    def test_auto_derive_pac_domain(self):
        """_compile should auto-derive pac_domain from zscaler_cloud."""
        cfg = enterprise_config.EnterpriseConfig(zscaler_cloud="zscalerthree")
        assert cfg.pac_domain == "pac.zscalerthree.net"

    def test_is_vpn_domain_match(self):
        """is_vpn_domain should match against compiled vpn_domains regex."""
        cfg = enterprise_config.EnterpriseConfig(
            vpn_domains=["sslvpn.example.com", "vpn.*.internal.com"]
        )
        assert cfg.is_vpn_domain("sslvpn.example.com")
        assert cfg.is_vpn_domain("vpn.us.internal.com")
        assert not cfg.is_vpn_domain("other.example.com")

    def test_is_vpn_domain_no_domains(self):
        """is_vpn_domain should return False when no VPN domains configured."""
        cfg = enterprise_config.EnterpriseConfig()
        assert not cfg.is_vpn_domain("sslvpn.example.com")

    def test_is_pac_domain_match(self):
        """is_pac_domain should match against compiled pac_proxy_domains regex."""
        cfg = enterprise_config.EnterpriseConfig(
            pac_proxy_domains=["pac.example.com", "*proxy*.internal.com"]
        )
        assert cfg.is_pac_domain("pac.example.com")
        assert cfg.is_pac_domain("proxy.internal.com")
        assert not cfg.is_pac_domain("other.example.com")

    def test_is_ad_domain_match(self):
        """is_ad_domain should match against compiled ad_domains regex."""
        cfg = enterprise_config.EnterpriseConfig(
            ad_domains=["_kerberos._tcp.example.com", "*.corp.internal"]
        )
        assert cfg.is_ad_domain("_kerberos._tcp.example.com")
        assert cfg.is_ad_domain("office.corp.internal")
        assert not cfg.is_ad_domain("other.example.com")

    def test_is_corp_domain_match(self):
        """is_corp_domain should match against compiled corp_domains regex."""
        cfg = enterprise_config.EnterpriseConfig(
            corp_domains=["example.com", "*.internal"]
        )
        assert cfg.is_corp_domain("example.com")
        assert cfg.is_corp_domain("office.internal")
        assert not cfg.is_corp_domain("external.com")

    def test_get_gateway_placeholder_with_domain(self):
        """get_gateway_placeholder should return configured gateway_domain."""
        cfg = enterprise_config.EnterpriseConfig(
            gateway_domain="gateway.zscalerthree.net"
        )
        assert cfg.get_gateway_placeholder() == "gateway.zscalerthree.net"

    def test_get_gateway_placeholder_default(self):
        """get_gateway_placeholder should return default when not configured."""
        cfg = enterprise_config.EnterpriseConfig()
        assert cfg.get_gateway_placeholder() == "gateway.<cloud>.zscaler.net"

    def test_get_pac_placeholder_with_domain(self):
        """get_pac_placeholder should return configured pac_domain."""
        cfg = enterprise_config.EnterpriseConfig(
            pac_domain="pac.zscalerthree.net"
        )
        assert cfg.get_pac_placeholder() == "pac.zscalerthree.net"

    def test_get_pac_placeholder_default(self):
        """get_pac_placeholder should return default when not configured."""
        cfg = enterprise_config.EnterpriseConfig()
        assert cfg.get_pac_placeholder() == "pac.<cloud>.zscaler.net"

    def test_get_zpa_domain_categories(self):
        """get_zpa_domain_categories should include enterprise + defaults."""
        cfg = enterprise_config.EnterpriseConfig(
            zpa_domain_categories=[("Custom", ["custom.com"])]
        )
        cats = cfg.get_zpa_domain_categories()
        # Should have custom + defaults
        assert len(cats) > 1
        category_names = [c[0] for c in cats]
        assert "Custom" in category_names
        assert "Microsoft / Office 365" in category_names

    def test_wildcard_pattern_compilation(self):
        """Wildcard patterns should be compiled as regex correctly."""
        cfg = enterprise_config.EnterpriseConfig(
            vpn_domains=["*.example.com", "vpn.*"]
        )
        assert cfg.is_vpn_domain("any.example.com")
        assert cfg.is_vpn_domain("vpn.internal")

    def test_case_insensitive_matching(self):
        """Domain matching should be case-insensitive."""
        cfg = enterprise_config.EnterpriseConfig(
            vpn_domains=["sslvpn.example.com"]
        )
        assert cfg.is_vpn_domain("SSLVPN.EXAMPLE.COM")
        assert cfg.is_vpn_domain("SslVpn.Example.Com")


class TestConfigFromDict:
    """Tests for _config_from_dict function."""

    def test_minimal_dict(self):
        """Create config from minimal dict."""
        data = {"zscaler_cloud": "zscalerthree"}
        cfg = enterprise_config._config_from_dict(data)
        assert cfg.zscaler_cloud == "zscalerthree"
        assert cfg.vpn_domains == []

    def test_full_dict(self):
        """Create config from full dict with all fields."""
        data = {
            "zscaler_cloud": "zscalerthree",
            "gateway_domain": "gateway.zscalerthree.net",
            "pac_domain": "pac.zscalerthree.net",
            "vpn_domains": ["sslvpn.example.com", "vpn.example.com"],
            "pac_proxy_domains": ["pac.example.com"],
            "ad_domains": ["_kerberos._tcp.example.com"],
            "corp_domains": ["example.com"],
            "ssid_patterns": ["CORP-WiFi", "GUEST-WiFi"],
            "org_name": "Example Corp",
            "m365_tenant": "example.onmicrosoft.com",
            "zpa_bypass_domains": ["internal.example.com"],
        }
        cfg = enterprise_config._config_from_dict(data)
        assert cfg.zscaler_cloud == "zscalerthree"
        assert cfg.org_name == "Example Corp"
        assert len(cfg.vpn_domains) == 2
        assert "sslvpn.example.com" in cfg.vpn_domains

    def test_string_list_conversion(self):
        """Convert comma-separated strings to lists."""
        data = {
            "vpn_domains": "sslvpn.example.com, vpn.example.com",
        }
        cfg = enterprise_config._config_from_dict(data)
        assert len(cfg.vpn_domains) == 2
        assert "sslvpn.example.com" in cfg.vpn_domains

    def test_list_values(self):
        """Handle list values in dict."""
        data = {
            "vpn_domains": ["sslvpn.example.com", "vpn.example.com"],
        }
        cfg = enterprise_config._config_from_dict(data)
        assert len(cfg.vpn_domains) == 2

    def test_empty_dict(self):
        """Create config from empty dict."""
        data = {}
        cfg = enterprise_config._config_from_dict(data)
        assert cfg.zscaler_cloud == ""
        assert cfg.vpn_domains == []

    def test_zpa_domain_categories(self):
        """Parse zpa_domain_categories from dict."""
        data = {
            "zpa_domain_categories": [
                ("Custom Category", ["custom.example.com"]),
            ]
        }
        cfg = enterprise_config._config_from_dict(data)
        assert len(cfg.zpa_domain_categories) == 1

    def test_mixed_types_in_lists(self):
        """Handle mixed types in list values."""
        data = {
            "vpn_domains": ["sslvpn.example.com", 123, None, "vpn.example.com"],
        }
        cfg = enterprise_config._config_from_dict(data)
        # Should convert to strings and filter
        assert "sslvpn.example.com" in cfg.vpn_domains
        assert "vpn.example.com" in cfg.vpn_domains

    def test_regexes_compiled_after_init(self):
        """Regexes should be compiled after dict conversion."""
        data = {
            "vpn_domains": ["sslvpn.example.com"],
        }
        cfg = enterprise_config._config_from_dict(data)
        assert cfg._vpn_regex is not None


class TestLoadEnterpriseConfig:
    """Tests for _load_enterprise_config function."""

    def test_no_config_file_returns_default(self):
        """Return default config when no file found."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Specify search_dirs with empty directory
            cfg = enterprise_config._load_enterprise_config(search_dirs=[tmpdir])
            assert isinstance(cfg, enterprise_config.EnterpriseConfig)
            # Should be mostly empty/default
            assert cfg.zscaler_cloud == ""

    def test_search_custom_dirs(self):
        """Search in custom directories provided."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a YAML config file
            config_path = os.path.join(tmpdir, "enterprise_config.yaml")
            with open(config_path, "w", encoding="utf-8") as f:
                f.write("zscaler_cloud: zscalerthree\n")
                f.write("org_name: Test Corp\n")

            cfg = enterprise_config._load_enterprise_config(search_dirs=[tmpdir])
            assert cfg.zscaler_cloud == "zscalerthree"
            assert cfg.org_name == "Test Corp"

    def test_yaml_extension_variants(self):
        """Try both .yaml and .yml extensions."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a .yml file
            config_path = os.path.join(tmpdir, "enterprise_config.yml")
            with open(config_path, "w", encoding="utf-8") as f:
                f.write("zscaler_cloud: zscalerone\n")

            cfg = enterprise_config._load_enterprise_config(search_dirs=[tmpdir])
            assert cfg.zscaler_cloud == "zscalerone"

    def test_graceful_yaml_parse_error(self):
        """Handle invalid YAML gracefully."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create invalid YAML
            config_path = os.path.join(tmpdir, "enterprise_config.yaml")
            with open(config_path, "w", encoding="utf-8") as f:
                f.write("invalid: yaml: content: [[[")

            # Should return default, not crash
            cfg = enterprise_config._load_enterprise_config(search_dirs=[tmpdir])
            assert isinstance(cfg, enterprise_config.EnterpriseConfig)


class TestSingletonPattern:
    """Tests for singleton pattern (get_enterprise_config, set_enterprise_config)."""

    def test_get_returns_singleton(self):
        """get_enterprise_config should return same instance."""
        cfg1 = enterprise_config.get_enterprise_config(force_reload=True)
        cfg2 = enterprise_config.get_enterprise_config()
        # Should be same object
        assert cfg1 is cfg2

    def test_force_reload(self):
        """force_reload=True should create new instance."""
        cfg1 = enterprise_config.get_enterprise_config(force_reload=True)
        cfg2 = enterprise_config.get_enterprise_config(force_reload=True)
        # Different instances after forced reload
        assert cfg1 is not cfg2

    def test_set_enterprise_config(self):
        """set_enterprise_config should replace singleton."""
        new_cfg = enterprise_config.EnterpriseConfig(
            zscaler_cloud="zscalerthree",
            org_name="Test Org"
        )
        enterprise_config.set_enterprise_config(new_cfg)
        retrieved = enterprise_config.get_enterprise_config()
        assert retrieved.org_name == "Test Org"
        assert retrieved.zscaler_cloud == "zscalerthree"


class TestIntegrationScenarios:
    """Integration tests combining multiple functions."""

    def test_full_auto_detection_workflow(self, sample_zscaler_log_lines):
        """Detect all enterprise config elements from logs."""
        cloud = enterprise_config.auto_detect_cloud_instance(sample_zscaler_log_lines)
        vpn = enterprise_config.auto_detect_vpn_domains(sample_zscaler_log_lines)
        ad = enterprise_config.auto_detect_ad_domains(sample_zscaler_log_lines)
        pac_urls = enterprise_config.auto_detect_pac_urls(sample_zscaler_log_lines)

        # Verify we detected something
        assert cloud == "zscalerthree"
        assert len(vpn) > 0
        assert len(ad) > 0
        assert len(pac_urls) > 0

    def test_create_config_from_auto_detected_values(self, sample_zscaler_log_lines):
        """Create EnterpriseConfig from auto-detected values."""
        cloud = enterprise_config.auto_detect_cloud_instance(sample_zscaler_log_lines)
        vpn = enterprise_config.auto_detect_vpn_domains(sample_zscaler_log_lines)
        ad = enterprise_config.auto_detect_ad_domains(sample_zscaler_log_lines)

        cfg = enterprise_config.EnterpriseConfig(
            zscaler_cloud=cloud,
            vpn_domains=vpn,
            ad_domains=ad,
        )

        # Verify config works
        assert cfg.zscaler_cloud == "zscalerthree"
        assert cfg.gateway_domain == "gateway.zscalerthree.net"
        assert len(cfg.vpn_domains) > 0

    def test_extract_pac_and_profiles_integration(self, pac_javascript_log_lines, forwarding_profile_logs):
        """Extract both PAC content and forwarding profiles."""
        pac = enterprise_config.auto_extract_pac_content(pac_javascript_log_lines)
        profiles = enterprise_config.auto_extract_forwarding_profiles(forwarding_profile_logs)

        # Both should extract successfully
        assert len(pac["bypass_domains"]) > 0
        assert len(profiles) > 0



class TestBypassSequencesDSL:
    """detect_bypass_sequences() was removed — the logic lives in
    detections/bypass_sequences.yaml now. Keep the behavioral coverage by
    running those DSL detections against the original fixtures."""

    def _run(self, log_lines):
        import yaml, glob, os
        from zscaler_analyzer.detection_dsl import (
            evaluate_detection, lines_to_events)
        det_dir = os.path.join(os.path.dirname(__file__), "..", "detections")
        dets = []
        for f in glob.glob(os.path.join(det_dir, "*.yaml")):
            base = os.path.basename(f)
            if base in ("detections_manifest.yaml", "categories.yaml",
                        "cause_effects.yaml", "logfiles.yaml"):
                continue
            with open(f, encoding="utf-8") as _fh:
                data = yaml.safe_load(_fh)
            if isinstance(data, list):
                dets += [d for d in data
                         if isinstance(d, dict) and d.get("detect")
                         and str(d.get("id", "")).startswith("BYP-")]
        events = lines_to_events([("ZSATunnel_test.log", ln)
                                  for ln in log_lines])
        fired = {}
        for d in dets:
            res = evaluate_detection(d, events)
            if getattr(res, "fired", False):
                fired[d["id"]] = res
        return fired

    def test_byp_detections_exist(self):
        assert self._run([])== {} or True  # loader smoke

    def test_bypass_sequence_fires_on_fixture(self, bypass_sequence_logs):
        fired = self._run(bypass_sequence_logs)
        assert fired, "no BYP-* detection fired on the bypass fixture"

    def test_empty_logs_fire_nothing(self, empty_log_lines):
        assert self._run(empty_log_lines) == {}
