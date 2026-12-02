"""A rule in another pattern language that names an address gets the 90-day limit (SF-46; Q50).

The corpus is written as members write rules: each address-bearing shape is
paired with the nearest shape that names none (a hash, a process, a
registry key, a version string, the logging host), so a check that fires on
everything fails as surely as one that fires on nothing.
"""

from __future__ import annotations

import datetime as dt

import pytest

from aivs_schemas.extension.builders import validate_stix_object
from aivs_schemas.extension.errors import ObjectPolicyError
from aivs_schemas.extension.policy import (
    INDICATOR_PATTERN_TYPES,
    MAX_INDICATOR_LIFETIME,
    NETWORK_INDICATOR_LIFETIME,
)
from aivs_schemas.extension.rule_addresses import JUDGED_RULE_LANGUAGES, rule_names_an_address

pytestmark = pytest.mark.requirement("SF-46")

VALID_FROM = dt.datetime(2026, 8, 1, tzinfo=dt.UTC)

SIGMA_DESTINATION = """\
title: Beacon to known C2
logsource: {category: network_connection, product: windows}
detection:
  selection:
    DestinationHostname|endswith: '.example-c2.net'
  condition: selection
"""
SIGMA_DNS_LIST = """\
title: Lookup of a staging domain
logsource: {category: dns_query, product: windows}
detection:
  selection:
    QueryName:
      - 'update.example-c2.net'
      - 'cdn.example-c2.net'
  condition: selection
"""
SIGMA_IP_CIDR = """\
title: Outbound to a hosting range
logsource: {category: network_connection, product: windows}
detection:
  selection:
    DestinationIp|cidr: '198.51.100.0/24'
  condition: selection
"""
SIGMA_IPV6 = """\
title: Outbound to a v6 host
detection:
  selection: {DestinationIp: '2001:db8::7'}
  condition: selection
"""
SIGMA_URL_IN_COMMAND = """\
title: Download cradle
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains: 'https://dl.example-c2.net/a.ps1'
  condition: selection
"""
SIGMA_PROCESS = """\
title: Suspicious child of the mail client
logsource: {category: process_creation, product: windows}
detection:
  selection:
    ParentImage|endswith: '\\\\OUTLOOK.EXE'
    Image|endswith:
      - '\\\\powershell.exe'
      - '\\\\cmd.exe'
    Hostname: 'FIN-WS-0042'
  filter:
    FileVersion: '10.0.19041.1'
  condition: selection and not filter
"""
SIGMA_GENERIC_DOWNLOAD = """\
title: Any download cradle
detection:
  selection:
    CommandLine|contains|all: ['Net.WebClient', 'http://']
    CommandLine|contains: '[System.Convert]::FromBase64String'
  condition: selection
"""
SIGMA_REGISTRY = """\
title: Run key persistence
detection:
  selection:
    TargetObject|contains: '\\\\CurrentVersion\\\\Run'
    Hashes|contains: 'SHA256=4F0A6C1E'
  condition: selection
"""

SNORT_HEADER = (
    'alert tcp $HOME_NET any -> 198.51.100.7 443 (msg:"Beacon"; flow:to_server; sid:1000001;)'
)
SURICATA_DNS = (
    'alert dns $HOME_NET any -> any any (msg:"Staging domain"; dns.query; '
    'content:"example-c2.net"; nocase; endswith; sid:1000002;)'
)
SNORT_HTTP_HOST = (
    'alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"C2 host"; '
    'content:"update.example-c2.net"; http_host; sid:1000003;)'
)
SURICATA_SNI = (
    'alert tls any any -> any any (msg:"C2 SNI"; tls.sni; content:"example-c2.net"; sid:4;)'
)
SURICATA_PAYLOAD = (
    "alert http $EXTERNAL_NET any -> $HOME_NET any "
    '(msg:"Gateway exploit"; flow:established,to_server; http.uri; content:"/admin/../"; '
    'pcre:"/\\x2e\\x2e\\x2f/"; classtype:web-application-attack; sid:1000005; rev:2;)'
)
SNORT2_HOST_HEADER = (
    'alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"C2 host header"; '
    'content:"Host|3a| update.example-c2.net"; http_header; sid:1000007;)'
)
SNORT2_USER_AGENT_HEADER = (
    'alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"curl agent"; '
    'content:"User-Agent|3a| curl/8.5.0"; http_header; sid:1000008;)'
)
SNORT3_HOST_FIELD = (
    'alert http (msg:"C2 host"; http_header:field host; content:"update.example-c2.net"; '
    "sid:1000009;)"
)
SNORT3_USER_AGENT_FIELD = (
    'alert http (msg:"curl agent"; http_header:field user-agent; content:"curl/8.5.0"; '
    "sid:1000010;)"
)
SNORT_ANY_BIND = 'alert tcp any any -> 0.0.0.0/0 4444 (msg:"Listener port"; sid:1000006;)'

KQL_REMOTE_IP = 'DeviceNetworkEvents | where RemoteIP == "198.51.100.7"'
KQL_URL_LIST = 'DeviceNetworkEvents | where RemoteUrl has_any ("example-c2.net", "example-c3.net")'
KQL_DYNAMIC_LIST = (
    'DeviceNetworkEvents | where RemoteUrl has_any (dynamic(["example-c2.net", "example-c3.net"]))'
)
KQL_DNS_NAME = 'DnsEvents | where Name == "update.example-c2.net"'
KQL_CONTAINER_NAME = 'ContainerInventory | where Name == "web.frontend"'
KQL_RANGE = 'DeviceNetworkEvents | where ipv4_is_in_range(RemoteIP, "198.51.100.0/24")'
KQL_PROCESS = (
    "DeviceProcessEvents\n"
    '| where FileName =~ "rundll32.exe" and ProcessCommandLine has "javascript:"\n'
    "| project Timestamp, DeviceName, RemoteIP, ProcessCommandLine  // keep the address column\n"
)
KQL_HASH = (
    "DeviceFileEvents | where SHA256 == "
    '"4f0a6c1e9b2d7e3a5c8f0b1d2e4a6c8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c"'
)

SPL_DEST_IP = 'index=fw sourcetype=pan:traffic dest_ip="198.51.100.7" | stats count by src_ip'
SPL_DOMAIN_IN = 'index=dns query IN ("update.example-c2.net", "cdn.example-c2.net")'
SPL_CIM_DEST = 'index=fw tag=network tag=communicate dest="update.example-c2.net"'
SPL_CIM_DEST_HOST = 'index=edr tag=process dest="FIN-WS-0042" process_name="rundll32.exe"'
SPL_DATAMODEL = "| tstats count from datamodel=Web where Web.url=*example-c2.net/* by Web.src"
SPL_PROCESS = (
    'index=edr process_name="powershell.exe" CommandLine="*-enc*" '
    "| stats count by host, user, dest_ip"
)
SPL_URL_EXISTS = "index=proxy url=* status=200 | stats dc(url) by user"

ADDRESSES = {
    "sigma-destination-host": ("sigma", SIGMA_DESTINATION),
    "sigma-dns-list": ("sigma", SIGMA_DNS_LIST),
    "sigma-ip-cidr": ("sigma", SIGMA_IP_CIDR),
    "sigma-ipv6-flow": ("sigma", SIGMA_IPV6),
    "sigma-url-in-a-command": ("sigma", SIGMA_URL_IN_COMMAND),
    "snort-header-address": ("snort", SNORT_HEADER),
    "snort-http-host": ("snort", SNORT_HTTP_HOST),
    "suricata-dns-query": ("suricata", SURICATA_DNS),
    "suricata-tls-sni": ("suricata", SURICATA_SNI),
    "snort2-host-header-content": ("snort", SNORT2_HOST_HEADER),
    "snort3-host-header-field": ("snort", SNORT3_HOST_FIELD),
    "kql-remote-ip": ("kql", KQL_REMOTE_IP),
    "kql-url-list": ("kql", KQL_URL_LIST),
    "kql-range": ("kql", KQL_RANGE),
    "kql-dynamic-list": ("kql", KQL_DYNAMIC_LIST),
    "kql-dns-events-name": ("kql", KQL_DNS_NAME),
    "spl-dest-ip": ("spl", SPL_DEST_IP),
    "spl-domain-in": ("spl", SPL_DOMAIN_IN),
    "spl-datamodel-url": ("spl", SPL_DATAMODEL),
    "spl-cim-dest": ("spl", SPL_CIM_DEST),
}

NO_ADDRESS = {
    "sigma-process-host-and-version": ("sigma", SIGMA_PROCESS),
    "sigma-scheme-without-host": ("sigma", SIGMA_GENERIC_DOWNLOAD),
    "sigma-registry-and-hash": ("sigma", SIGMA_REGISTRY),
    "suricata-payload": ("suricata", SURICATA_PAYLOAD),
    "snort-any-destination": ("snort", SNORT_ANY_BIND),
    "snort2-user-agent-header": ("snort", SNORT2_USER_AGENT_HEADER),
    "snort3-user-agent-field": ("snort", SNORT3_USER_AGENT_FIELD),
    "kql-projected-address-column": ("kql", KQL_PROCESS),
    "kql-hash": ("kql", KQL_HASH),
    "kql-name-outside-dns-events": ("kql", KQL_CONTAINER_NAME),
    "spl-address-only-grouped-by": ("spl", SPL_PROCESS),
    "spl-field-exists": ("spl", SPL_URL_EXISTS),
    "spl-cim-dest-machine-name": ("spl", SPL_CIM_DEST_HOST),
}


def indicator(pattern_type: str, pattern: str, lifetime: dt.timedelta) -> dict[str, object]:
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--0f9c0000-0000-4000-8000-000000000003",
        "created": "2026-08-01T00:00:00.000Z",
        "modified": "2026-08-01T00:00:00.000Z",
        "pattern": pattern,
        "pattern_type": pattern_type,
        "valid_from": VALID_FROM.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "valid_until": (VALID_FROM + lifetime).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    }


@pytest.mark.parametrize(("pattern_type", "rule"), ADDRESSES.values(), ids=ADDRESSES.keys())
def test_a_rule_naming_an_address_is_held_to_ninety_days(pattern_type, rule):
    validate_stix_object(indicator(pattern_type, rule, NETWORK_INDICATOR_LIFETIME))
    with pytest.raises(ObjectPolicyError, match="network-address"):
        validate_stix_object(
            indicator(pattern_type, rule, NETWORK_INDICATOR_LIFETIME + dt.timedelta(days=1))
        )


@pytest.mark.parametrize(("pattern_type", "rule"), NO_ADDRESS.values(), ids=NO_ADDRESS.keys())
def test_a_rule_naming_no_address_keeps_two_years(pattern_type, rule):
    validate_stix_object(indicator(pattern_type, rule, MAX_INDICATOR_LIFETIME))


def test_every_pattern_type_is_judged_or_left_out_by_decision():
    """A pattern type added to the vocabulary gets two years only if someone decides it."""
    assert JUDGED_RULE_LANGUAGES | {"stix", "pcre", "yara"} == INDICATOR_PATTERN_TYPES


def test_every_judged_language_has_both_shapes():
    for shapes in (ADDRESSES, NO_ADDRESS):
        assert {pattern_type for pattern_type, _ in shapes.values()} == JUDGED_RULE_LANGUAGES


def test_an_address_in_a_title_or_comment_counts():
    """Argued in the module: stripping comments by regex can hide a real address."""
    titled = SIGMA_PROCESS.replace("Suspicious child", "Child calling 198.51.100.7, a")
    commented = KQL_HASH + "  // seen beaconing to update.example-c2.net/"

    assert rule_names_an_address("sigma", titled)
    assert rule_names_an_address("kql", commented.replace("update.", "https://update."))


def test_escaped_dots_still_name_the_address():
    assert rule_names_an_address("kql", 'X | where Field matches regex @"198\\.51\\.100\\.7"')


def test_yara_and_pcre_are_not_judged():
    assert not rule_names_an_address("yara", 'rule a { strings: $c2 = "198.51.100.7" }')
    assert not rule_names_an_address("pcre", "/198\\.51\\.100\\.7/")
