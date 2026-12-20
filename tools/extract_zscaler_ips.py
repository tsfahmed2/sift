#!/usr/bin/env python3
"""
Zscaler Split-Tunnel IP Extractor
==================================
Recursively scans a directory of Zscaler log files and extracts every IP
address / hostname the client actually contacted for Zscaler infrastructure.

Output: a deduplicated list of /24 subnets suitable for pasting into an
AnyConnect split-tunnel exclude list (or Zscaler app bypass config).

Use --profile to diff against an existing AnyConnect profile XML or a plain
text file of already-excluded subnets. The script will show which subnets
are MISSING from the current exclusion list and need to be added.

Usage:
    python3 extract_zscaler_ips.py /path/to/log/folder
    python3 extract_zscaler_ips.py /path/to/log/folder --csv output.csv
    python3 extract_zscaler_ips.py /path/to/log/folder --xml
    python3 extract_zscaler_ips.py /path/to/log/folder --xml --profile AnyConnectProfile.xml

Supported --profile formats:
    - AnyConnect profile XML (reads <Address>/<Netmask> from <SplitTunnelExclusion>)
    - Plain text file with one CIDR or subnet per line (e.g. "165.225.50.0/24")
    - CSV file with a column containing CIDRs

Author: Tausif Ahmed
"""

import os
import re
import sys
import csv
import glob
import gzip
import zipfile
import argparse
import ipaddress
from collections import defaultdict
from datetime import datetime

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass


# ─── Known Zscaler infrastructure IP ranges ────────────────────────────────
# These are the Zscaler-owned ASN ranges. IPs outside these ranges that appear
# in serverip/brokerip/smeIp fields are still captured — they just get flagged
# as "non-Zscaler-owned" in the output so you can investigate.
ZSCALER_KNOWN_RANGES = [
    "104.129.192.0/20",   # Zscaler US
    "136.226.0.0/16",     # Zscaler
    "137.83.128.0/18",    # Zscaler
    "147.161.128.0/17",   # Zscaler
    "165.225.0.0/16",     # Zscaler
    "170.85.0.0/16",      # Zscaler
    "185.46.212.0/22",    # Zscaler EU
    "196.23.154.0/24",    # Zscaler ZA
    "197.98.201.0/24",    # Zscaler ZA
    "199.168.148.0/22",   # Zscaler
    "100.64.0.0/10",      # CGNAT (ZPA internal)
    # NOTE: 45.60.44.0/22 is Incapsula/Imperva, NOT Zscaler — excluded from this list
]

# ─── Patterns to extract IPs and hostnames from Zscaler logs ───────────────

# Explicit Zscaler config fields — these are the high-confidence ones
FIELD_PATTERNS = [
    # serverip / smeIp / brokerip / sslVpnIp / destinationIp in config blocks
    re.compile(r'(?:serverip|smeIp|brokerIp|brokerip|sslVpnIp|destinationIp|BindIp)\s*[=:]\s*"?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"?', re.IGNORECASE),
    # "Destination Ips: 1.2.3.4" in SD result lines
    re.compile(r'Destination Ips:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'),
    # ZSHTTPSession firstly connecting to IP:port
    re.compile(r'ZSHTTPSession firstly connecting to (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d+'),
    # X-ZS-MAG-Info header IP
    re.compile(r'X-ZS-MAG-Info header:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'),
    # "resolvedIp" in JSON tunnel API responses
    re.compile(r'"resolvedIp"\s*:\s*"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"'),
    # "smeIp": "x.x.x.x" in JSON
    re.compile(r'"smeIp"\s*:\s*"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"'),
    # "sslVpnIp": "x.x.x.x" in JSON
    re.compile(r'"sslVpnIp"\s*:\s*"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"'),
    # "destinationIp": "x.x.x.x" in JSON
    re.compile(r'"destinationIp"\s*:\s*"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"'),
    # Preferred ip:x.x.x.x in DNS resolution
    re.compile(r'Preferred ip\s*:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'),
    # Resolved exclude hostname: xxx --> IP
    re.compile(r'Resolved exclude hostname:.*?-->\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'),
]

# Hostnames that are Zscaler infrastructure
HOST_PATTERNS = [
    # gateway.zscaler*.net
    re.compile(r'(gateway\.\w+\.net)', re.IGNORECASE),
    # broker in config blocks
    re.compile(r'(?:brokerName|BrokerName)\s*[=:]\s*"?([a-zA-Z0-9._-]+\.zscaler[a-zA-Z]*\.net)"?', re.IGNORECASE),
    # PAC file hosts
    re.compile(r'(zccpac[a-z]*\.[a-zA-Z0-9._-]+)', re.IGNORECASE),
    # ZPA service edge
    re.compile(r'(broker[a-z]*\.\w+\.net)', re.IGNORECASE),
]


# ─── Profile parsing (for --profile diff) ─────────────────────────────────

def parse_profile_exclusions(filepath):
    """
    Parse an existing AnyConnect profile XML or plain text file to extract
    currently-excluded subnets. Returns a set of IPv4Network objects.

    Supports:
      - AnyConnect XML: reads <Address> + <Netmask> inside <SplitTunnelExclusion>
      - ASDM group policy XML: reads <address>/<netmask> pairs
      - Plain text / CSV: one CIDR or IP/mask per line (e.g. "165.225.0.0/24")
    """
    excluded = set()
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception as e:
        print(f"  [ERROR] Could not read profile: {filepath}: {e}", file=sys.stderr)
        return excluded

    # ── Try XML parsing first ──────────────────────────────────────────
    # Look for <SplitTunnelExclusion> blocks with <Address> and <Netmask>
    xml_pattern = re.compile(
        r'<SplitTunnel(?:Exclusion|Include)[^>]*>\s*'
        r'<Address>\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*</Address>\s*'
        r'<Netmask>\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*</Netmask>',
        re.IGNORECASE | re.DOTALL,
    )
    xml_matches = xml_pattern.findall(content)
    if xml_matches:
        for addr, mask in xml_matches:
            try:
                # Convert address + netmask to CIDR
                net = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
                excluded.add(net)
            except (ipaddress.AddressValueError, ValueError):
                pass
        return excluded

    # ── Try Cisco ASA / ASDM object-group formats ───────────────────────
    # Format 1: "network-object x.x.x.x y.y.y.y" (direct address + mask)
    asdm_direct = re.compile(
        r'network-object\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
        r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        re.IGNORECASE,
    )
    # Format 2: "network-object object net-x.x.x.x_prefix" (named object with CIDR prefix)
    asdm_named_net = re.compile(
        r'network-object\s+object\s+net-(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})_(\d{1,3})',
        re.IGNORECASE,
    )
    # Format 3: "network-object object hst-x.x.x.x" (named host object = /32)
    asdm_named_host = re.compile(
        r'network-object\s+object\s+hst-(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        re.IGNORECASE,
    )
    # Format 4: "address x.x.x.x mask y.y.y.y" (generic)
    asdm_address = re.compile(
        r'(?:address|network)\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
        r'(?:mask\s+)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        re.IGNORECASE,
    )

    asdm_found = False
    for addr, mask in asdm_direct.findall(content):
        try:
            net = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
            excluded.add(net)
            asdm_found = True
        except (ipaddress.AddressValueError, ValueError):
            pass
    for addr, prefix in asdm_named_net.findall(content):
        try:
            net = ipaddress.IPv4Network(f"{addr}/{prefix}", strict=False)
            excluded.add(net)
            asdm_found = True
        except (ipaddress.AddressValueError, ValueError):
            pass
    for addr in asdm_named_host.findall(content):
        try:
            net = ipaddress.IPv4Network(f"{addr}/32", strict=False)
            excluded.add(net)
            asdm_found = True
        except (ipaddress.AddressValueError, ValueError):
            pass
    for addr, mask in asdm_address.findall(content):
        try:
            net = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
            excluded.add(net)
            asdm_found = True
        except (ipaddress.AddressValueError, ValueError):
            pass
    if asdm_found:
        return excluded

    # ── Fall back to plain text / CSV: one CIDR per line ───────────────
    cidr_pattern = re.compile(
        r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?)'
    )
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        match = cidr_pattern.search(line)
        if match:
            cidr_str = match.group(1)
            try:
                if "/" not in cidr_str:
                    cidr_str += "/32"
                net = ipaddress.IPv4Network(cidr_str, strict=False)
                excluded.add(net)
            except (ipaddress.AddressValueError, ValueError):
                pass

    return excluded


def subnet_is_excluded(subnet_str, excluded_networks):
    """
    Check if a /24 subnet is covered by any network in the exclusion set.
    A subnet is considered excluded if ANY network in the exclusion set
    contains it (supernet match) or equals it.
    """
    try:
        subnet = ipaddress.IPv4Network(subnet_str, strict=False)
        for excluded_net in excluded_networks:
            # Check if the excluded network covers this subnet
            if subnet.subnet_of(excluded_net):
                return True, str(excluded_net)
            # Also check exact match
            if subnet == excluded_net:
                return True, str(excluded_net)
        return False, None
    except (ipaddress.AddressValueError, ValueError):
        return False, None


def is_valid_ip(ip_str):
    """Check if string is a valid, non-private, non-loopback IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return not addr.is_loopback and not addr.is_link_local
    except (ipaddress.AddressValueError, ValueError):
        return False


def ip_to_slash24(ip_str):
    """Convert an IP to its /24 network string."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
        network = ipaddress.IPv4Network(f"{addr}/24", strict=False)
        return str(network)
    except (ipaddress.AddressValueError, ValueError):
        return None


def is_zscaler_owned(ip_str):
    """Check if an IP falls within known Zscaler ranges."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
        for cidr in ZSCALER_KNOWN_RANGES:
            if addr in ipaddress.IPv4Network(cidr, strict=False):
                return True
        return False
    except (ipaddress.AddressValueError, ValueError):
        return False


def read_file_lines(filepath):
    """Read lines from a file, handling .gz and .zip transparently."""
    ext = os.path.splitext(filepath)[1].lower()
    try:
        if ext == ".gz":
            with gzip.open(filepath, "rt", encoding="utf-8", errors="replace") as f:
                return f.readlines()
        elif ext == ".zip":
            lines = []
            MAX_TOTAL = 512 * 1024 * 1024
            MAX_PER_MEMBER = 256 * 1024 * 1024
            MAX_MEMBERS = 1024
            total_read = 0
            with zipfile.ZipFile(filepath, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_MEMBERS:
                    print(f"  [WARN] Skipping {filepath}: too many zip members ({len(infos)})", file=sys.stderr)
                    return []
                for info in infos:
                    name = info.filename
                    if name.endswith("/"):
                        continue
                    if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/"):
                        continue
                    if info.file_size > MAX_PER_MEMBER:
                        continue
                    if total_read + info.file_size > MAX_TOTAL:
                        break
                    try:
                        with zf.open(info) as inner:
                            raw = inner.read(MAX_PER_MEMBER + 1)
                            if len(raw) > MAX_PER_MEMBER:
                                continue
                            total_read += len(raw)
                            text = raw.decode("utf-8", errors="replace")
                            lines.extend(text.splitlines(keepends=True))
                    except Exception:
                        pass
            return lines
        else:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                return f.readlines()
    except Exception as e:
        print(f"  [WARN] Could not read {filepath}: {e}", file=sys.stderr)
        return []


def scan_file(filepath, results):
    """Scan a single file for Zscaler infrastructure IPs and hostnames."""
    lines = read_file_lines(filepath)
    relpath = os.path.basename(filepath)
    line_count = 0

    for line in lines:
        line_count += 1
        # Extract IPs from known fields
        for pattern in FIELD_PATTERNS:
            for match in pattern.finditer(line):
                ip = match.group(1)
                if is_valid_ip(ip):
                    results["ips"][ip].add(relpath)

        # Extract Zscaler hostnames
        for pattern in HOST_PATTERNS:
            for match in pattern.finditer(line):
                hostname = match.group(1).lower().rstrip(".")
                if hostname:
                    results["hostnames"][hostname].add(relpath)

    return line_count


def find_log_files(root_dir):
    """Recursively find all scannable files."""
    extensions = {
        ".log", ".txt", ".xml", ".csv", ".json",
        ".gz", ".zip", ".cfg", ".conf", ".yaml", ".yml",
    }
    files = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        # Skip hidden dirs and __pycache__
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != "__pycache__"]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext in extensions or fn.startswith("ZSA") or fn.startswith("Zscaler"):
                files.append(os.path.join(dirpath, fn))
    return sorted(files)


def format_anyconnect_xml(subnets):
    """Generate AnyConnect split-tunnel exclude XML snippet."""
    lines = [
        '<!-- AnyConnect Split Tunnel Exclude List -->',
        '<!-- Paste into your AnyConnect VPN Profile XML -->',
        '<!-- under <AnyConnectProfile> → <ClientInitialization> → <SplitTunnelExclusion> -->',
        '',
    ]
    for subnet, info in sorted(subnets.items()):
        net = ipaddress.IPv4Network(subnet, strict=False)
        lines.append(f'<SplitTunnelExclusion>')
        lines.append(f'  <Address>{net.network_address}</Address>')
        lines.append(f'  <Netmask>{net.netmask}</Netmask>')
        lines.append(f'</SplitTunnelExclusion>')
        lines.append(f'<!-- {info["label"]} | seen in: {", ".join(sorted(info["files"])[:3])} -->')
        lines.append('')
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Scan Zscaler logs recursively and extract infrastructure IPs for split-tunnel exclusion.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "log_dir",
        help="Root directory to scan (recursively searches all subdirectories)",
    )
    parser.add_argument(
        "--csv", dest="csv_output", default=None, metavar="PATH",
        help="Write results to a CSV file",
    )
    parser.add_argument(
        "--xml", action="store_true",
        help="Output AnyConnect profile XML format for split-tunnel exclusion",
    )
    parser.add_argument(
        "--profile", default=None, metavar="PATH",
        help="AnyConnect profile XML or text file of already-excluded subnets. "
             "When provided, the output shows only MISSING subnets that need to be added. "
             "Supports: AnyConnect XML (<SplitTunnelExclusion>), ASDM group policy, "
             "or plain text with one CIDR per line.",
    )
    parser.add_argument(
        "--include-private", action="store_true",
        help="Include RFC 1918 private IPs in output (excluded by default)",
    )
    parser.add_argument(
        "--verbose", action="store_true",
        help="Show per-file scan progress",
    )
    args = parser.parse_args()

    if not os.path.isdir(args.log_dir):
        print(f"Error: {args.log_dir} is not a directory", file=sys.stderr)
        return 1

    # Find all files
    files = find_log_files(args.log_dir)
    if not files:
        print(f"No scannable files found in {args.log_dir}", file=sys.stderr)
        return 1

    print(f"\n{'='*70}")
    print(f"  Zscaler Split-Tunnel IP Extractor")
    print(f"  Scanning: {os.path.abspath(args.log_dir)}")
    print(f"  Files found: {len(files)}")
    print(f"{'='*70}\n")

    # Scan all files
    results = {
        "ips": defaultdict(set),        # ip -> set of filenames
        "hostnames": defaultdict(set),   # hostname -> set of filenames
    }
    total_lines = 0
    for i, filepath in enumerate(files, 1):
        if args.verbose:
            print(f"  [{i}/{len(files)}] {os.path.basename(filepath)}")
        total_lines += scan_file(filepath, results)

    print(f"  Scanned {total_lines:,} lines across {len(files)} files\n")

    # Filter private IPs unless requested
    if not args.include_private:
        filtered = {}
        for ip, sources in results["ips"].items():
            try:
                addr = ipaddress.IPv4Address(ip)
                if not addr.is_private:
                    filtered[ip] = sources
            except (ipaddress.AddressValueError, ValueError):
                pass
        results["ips"] = filtered

    if not results["ips"] and not results["hostnames"]:
        print("  No Zscaler infrastructure IPs found.")
        return 0

    # ── Build subnet summary ──────────────────────────────────────────
    subnets = defaultdict(lambda: {"ips": set(), "files": set(), "zscaler_owned": False, "label": ""})
    for ip, sources in results["ips"].items():
        s24 = ip_to_slash24(ip)
        if s24:
            subnets[s24]["ips"].add(ip)
            subnets[s24]["files"].update(sources)
            subnets[s24]["zscaler_owned"] = is_zscaler_owned(ip)

    # Label subnets by their role (based on which log fields they appeared in)
    for s24, info in subnets.items():
        sample_ip = sorted(info["ips"])[0]
        if info["zscaler_owned"]:
            info["label"] = "Zscaler infrastructure"
        else:
            info["label"] = "Non-Zscaler (verify before excluding)"

    # ── Load profile exclusions if provided ──────────────────────────
    excluded_networks = set()
    if args.profile:
        if not os.path.isfile(args.profile):
            print(f"  [ERROR] Profile not found: {args.profile}", file=sys.stderr)
            return 1
        excluded_networks = parse_profile_exclusions(args.profile)
        if excluded_networks:
            print(f"  Loaded {len(excluded_networks)} existing exclusions from: {os.path.basename(args.profile)}")
            for net in sorted(excluded_networks, key=lambda n: n.network_address):
                print(f"    ├── {str(net)}")
            print()
        else:
            print(f"  [WARN] No exclusions found in {args.profile} — showing all results\n",
                  file=sys.stderr)

    # ── Classify subnets by exclusion status ──────────────────────────
    # Tag each subnet as already_excluded or missing
    for s24, info in subnets.items():
        is_excl, matched_by = subnet_is_excluded(s24, excluded_networks)
        info["already_excluded"] = is_excl
        info["excluded_by"] = matched_by  # which profile entry covers it

    # Group: Zscaler-owned
    zs_subnets = {k: v for k, v in subnets.items() if v["zscaler_owned"]}
    other_subnets = {k: v for k, v in subnets.items() if not v["zscaler_owned"]}

    # If --profile is active, further split into missing vs already excluded
    if excluded_networks:
        zs_missing = {k: v for k, v in zs_subnets.items() if not v["already_excluded"]}
        zs_covered = {k: v for k, v in zs_subnets.items() if v["already_excluded"]}
        other_missing = {k: v for k, v in other_subnets.items() if not v["already_excluded"]}
        other_covered = {k: v for k, v in other_subnets.items() if v["already_excluded"]}
    else:
        zs_missing = zs_subnets
        zs_covered = {}
        other_missing = other_subnets
        other_covered = {}

    # ── Print results ─────────────────────────────────────────────────
    def _print_subnet_table(title, subnet_dict, show_excluded_by=False):
        if not subnet_dict:
            return
        print(f"  {title}\n")
        if show_excluded_by:
            print(f"    {'Subnet':<22} {'IPs Seen':<10} {'Covered By':<22} {'Source Files'}")
            print(f"    {'─'*22} {'─'*10} {'─'*22} {'─'*36}")
        else:
            print(f"    {'Subnet':<22} {'IPs Seen':<10} {'Source Files'}")
            print(f"    {'─'*22} {'─'*10} {'─'*36}")
        for s24 in sorted(subnet_dict.keys()):
            info = subnet_dict[s24]
            file_list = ", ".join(sorted(info["files"])[:3])
            if len(info["files"]) > 3:
                file_list += f" (+{len(info['files'])-3} more)"
            if show_excluded_by:
                covered = info.get("excluded_by", "") or ""
                print(f"    {s24:<22} {len(info['ips']):<10} {covered:<22} {file_list}")
            else:
                print(f"    {s24:<22} {len(info['ips']):<10} {file_list}")
        print()

    if excluded_networks:
        # ── PROFILE DIFF MODE ──────────────────────────────────────────
        print(f"{'─'*70}")
        print(f"  MISSING FROM SPLIT-TUNNEL EXCLUSION LIST")
        print(f"{'─'*70}\n")

        if not zs_missing and not other_missing:
            print(f"  ✓ All Zscaler subnets found in logs are already excluded!\n")
        else:
            _print_subnet_table(
                f"⛔ Zscaler-Owned — NOT EXCLUDED ({len(zs_missing)} subnets need to be added):",
                zs_missing,
            )
            _print_subnet_table(
                f"⚠ Non-Zscaler — NOT EXCLUDED ({len(other_missing)} subnets, verify first):",
                other_missing,
            )

        print(f"{'─'*70}")
        print(f"  ALREADY EXCLUDED (no action needed)")
        print(f"{'─'*70}\n")

        _print_subnet_table(
            f"✓ Zscaler-Owned — already covered ({len(zs_covered)}):",
            zs_covered,
            show_excluded_by=True,
        )
        _print_subnet_table(
            f"✓ Non-Zscaler — already covered ({len(other_covered)}):",
            other_covered,
            show_excluded_by=True,
        )
    else:
        # ── FULL OUTPUT MODE (no profile) ──────────────────────────────
        print(f"{'─'*70}")
        print(f"  ZSCALER INFRASTRUCTURE IPs FOUND")
        print(f"{'─'*70}\n")

        _print_subnet_table("✓ Zscaler-Owned Subnets (safe to exclude):", zs_subnets)
        _print_subnet_table("⚠ Non-Zscaler Subnets (verify before excluding):", other_subnets)

    # Individual IPs
    print(f"{'─'*70}")
    print(f"  ALL INDIVIDUAL IPs")
    print(f"{'─'*70}\n")
    if excluded_networks:
        print(f"    {'IP Address':<20} {'Zscaler?':<12} {'Subnet':<22} {'Excluded?':<12} {'Files'}")
        print(f"    {'─'*20} {'─'*12} {'─'*22} {'─'*12} {'─'*24}")
    else:
        print(f"    {'IP Address':<20} {'Zscaler?':<12} {'Subnet':<22} {'Files'}")
        print(f"    {'─'*20} {'─'*12} {'─'*22} {'─'*30}")
    for ip in sorted(results["ips"].keys(), key=lambda x: ipaddress.IPv4Address(x)):
        owned = "  ✓ Yes" if is_zscaler_owned(ip) else "  ⚠ No"
        s24 = ip_to_slash24(ip) or "?"
        file_list = ", ".join(sorted(results["ips"][ip])[:2])
        if len(results["ips"][ip]) > 2:
            file_list += f" (+{len(results['ips'][ip])-2})"
        if excluded_networks:
            is_excl, _ = subnet_is_excluded(s24, excluded_networks)
            excl_str = "  ✓ Yes" if is_excl else "  ⛔ No"
            print(f"    {ip:<20} {owned:<12} {s24:<22} {excl_str:<12} {file_list}")
        else:
            print(f"    {ip:<20} {owned:<12} {s24:<22} {file_list}")
    print()

    # Hostnames
    if results["hostnames"]:
        print(f"{'─'*70}")
        print(f"  ZSCALER HOSTNAMES")
        print(f"{'─'*70}\n")
        for hostname in sorted(results["hostnames"].keys()):
            sources = results["hostnames"][hostname]
            file_list = ", ".join(sorted(sources)[:3])
            if len(sources) > 3:
                file_list += f" (+{len(sources)-3} more)"
            print(f"    {hostname:<45} {file_list}")
        print()

    # ── AnyConnect XML output ─────────────────────────────────────────
    if args.xml:
        # In profile mode, only output the MISSING subnets
        if excluded_networks:
            xml_subnets = zs_missing
            label = "MISSING SUBNETS ONLY"
        else:
            xml_subnets = {k: v for k, v in subnets.items() if v["zscaler_owned"]}
            label = "ALL ZSCALER SUBNETS"

        print(f"{'─'*70}")
        print(f"  ANYCONNECT SPLIT-TUNNEL EXCLUDE XML ({label})")
        print(f"{'─'*70}\n")
        if xml_subnets:
            print(format_anyconnect_xml(xml_subnets))
        else:
            print("  (nothing to add — all Zscaler subnets are already excluded)\n")

    # ── CSV output ────────────────────────────────────────────────────
    if args.csv_output:
        with open(args.csv_output, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            header = ["Type", "Value", "Subnet", "Zscaler_Owned", "Source_Files"]
            if excluded_networks:
                header.append("Already_Excluded")
                header.append("Excluded_By")
            writer.writerow(header)
            for ip in sorted(results["ips"].keys(), key=lambda x: ipaddress.IPv4Address(x)):
                s24 = ip_to_slash24(ip)
                row = [
                    "IP",
                    ip,
                    s24,
                    is_zscaler_owned(ip),
                    "; ".join(sorted(results["ips"][ip])),
                ]
                if excluded_networks:
                    is_excl, matched_by = subnet_is_excluded(s24 or "", excluded_networks)
                    row.append(is_excl)
                    row.append(matched_by or "")
                writer.writerow(row)
            for hostname in sorted(results["hostnames"].keys()):
                row = [
                    "Hostname",
                    hostname,
                    "",
                    "",
                    "; ".join(sorted(results["hostnames"][hostname])),
                ]
                if excluded_networks:
                    row.extend(["", ""])
                writer.writerow(row)
        print(f"  CSV written to: {args.csv_output}")

    # ── Summary ───────────────────────────────────────────────────────
    print(f"{'='*70}")
    print(f"  SUMMARY")
    print(f"{'='*70}")
    print(f"  Total unique IPs:       {len(results['ips'])}")
    print(f"  Zscaler-owned /24s:     {len(zs_subnets)}")
    print(f"  Non-Zscaler /24s:       {len(other_subnets)}")
    print(f"  Zscaler hostnames:      {len(results['hostnames'])}")
    print(f"  Files scanned:          {len(files)}")
    print(f"  Lines scanned:          {total_lines:,}")
    if excluded_networks:
        print(f"  {'─'*40}")
        print(f"  Profile exclusions:     {len(excluded_networks)}")
        print(f"  Zscaler /24s MISSING:   {len(zs_missing)}")
        print(f"  Zscaler /24s covered:   {len(zs_covered)}")
        print(f"  Non-Zscaler MISSING:    {len(other_missing)}")
        print(f"  Non-Zscaler covered:    {len(other_covered)}")
    print(f"{'='*70}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
