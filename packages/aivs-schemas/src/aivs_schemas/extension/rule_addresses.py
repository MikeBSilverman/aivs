"""Whether a detection rule in another pattern language names a network address (SF-46; Q50).

An address is reassigned and a domain re-registered, so an indicator naming
one is held to the 90-day limit whatever language it is written in. STIX
patterns are judged by observable type in ``policy.py``. This module judges
the five rule languages a member's SIEM or IDS runs: Sigma, Snort, Suricata,
KQL and SPL. YARA and PCRE are not judged: YARA matches file content, where an
embedded address marks the file rather than asking anyone to block the
address, and a PCRE indicator has no fields to tell an address from any other
text.

**Errors go in the safe direction.** A false hit costs the filer a 90-day
expiry on a rule that could have had two years, and they can refile; a miss
puts an address on members' block lists for two years. So the checks read the
whole rule, comments and titles included, and do not try to strip comments:
a regex that strips ``#`` to the end of a line would also hide an address after
a ``#`` inside a quoted value, which is a miss. A rule whose title names an
address is almost always a rule about that address.

Three signals, any one of which is enough:

* an IP address literal (IPv4 or IPv6, optionally with a prefix length),
  checked with :mod:`ipaddress` so that version strings with an octet over
  255, MAC addresses and clock times do not count;
* a URL with a host (``scheme://host.tld``);
* a field the language uses for an address or host name, matched against a
  value: a Sigma detection key; a KQL comparison with a string literal or a
  ``dynamic([...])`` list, and ``Name`` in a ``DnsEvents`` query; an SPL
  comparison with a dotted value, CIM's ``dest`` included; a Snort or
  Suricata host or DNS buffer, a Snort 3 ``http_header:field host``, or a Host
  header written into a Snort 2 ``content``.

What none of them sees is an address deliberately disguised (a decimal
integer, a hex-encoded Snort ``content``, a regex that splits it). That is a
filer working against the rule, not a mistake it catches; reviewers judge it.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from typing import Final

__all__ = ["JUDGED_RULE_LANGUAGES", "rule_names_an_address"]

_IPV4_CANDIDATE: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?(?!\w|\.[0-9])"
)
#: Two or more colons between hex groups; :mod:`ipaddress` decides the rest.
#: A ``::`` touching a word (PowerShell's ``[Type]::Method``) is not a candidate.
_IPV6_CANDIDATE: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/[0-9]{1,3})?(?![\w:])"
)
_URL_WITH_HOST: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z][A-Za-z0-9+.-]{1,15}://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", re.ASCII
)

#: Sigma field names (lower case) that hold an address or a remote host name,
#: from the Sysmon, DNS, proxy, firewall and ECS taxonomies. ``Hostname`` and
#: ``ComputerName`` are left out: they name the machine the log came from.
_SIGMA_ADDRESS_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "destinationhostname",
        "destinationip",
        "sourcehostname",
        "sourceip",
        "queryname",
        "query",
        "dst_ip",
        "src_ip",
        "dst_host",
        "cs-host",
        "r-dns",
        "c-uri",
        "url",
        "destination.ip",
        "destination.domain",
        "source.ip",
        "dns.question.name",
        "url.domain",
        "url.full",
    }
)
#: A Sigma detection key: a block key (``Field|mod:``), a list item, or a key
#: in a flow mapping (``{Field: value}``).
_SIGMA_KEY: Final[re.Pattern[str]] = re.compile(
    r"(?:^[ \t]*(?:-[ \t]*)?|[{,][ \t]*)([A-Za-z0-9_.\-]+)(?:\|[\w|]+)?[ \t]*:", re.MULTILINE
)

_KQL_ADDRESS_FIELD: Final[re.Pattern[str]] = re.compile(
    r"\b(?:RemoteIP|RemoteUrl|DestinationIP|DestinationIp|SourceIP|SourceIp|IPAddress"
    r"|DestinationHostName|DestinationHostname|QueryName|Url)\s*"
    r"(?:==|=~|!=|!~|has(?:_any|_all|_cs|prefix|suffix)?|!has|contains(?:_cs)?"
    r"|endswith(?:_cs)?|startswith(?:_cs)?|in~?|matches\s+regex)\s*"
    r"\(?\s*(?:dynamic\s*\(\s*\[\s*)?@?[\"']",
    re.IGNORECASE,
)

#: ``Name`` is the queried host in ``DnsEvents`` and something else in other
#: tables (a container's name in ``ContainerInventory``), so it counts only in
#: a query that reads ``DnsEvents``.
_KQL_DNS_TABLE: Final[re.Pattern[str]] = re.compile(r"\bDnsEvents\b")
_KQL_DNS_NAME: Final[re.Pattern[str]] = re.compile(
    r"\bName\s*(?:==|=~|has(?:_any)?|endswith|in~?)\s*\(?\s*(?:dynamic\s*\(\s*\[\s*)?@?[\"']"
)

_SPL_ADDRESS_FIELD: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w])(?:\w+\.)?(?:dest_ip|src_ip|dest|dest_host|src_host|dest_domain|src_domain|domain"
    r"|url|url_domain|uri_host|query|dest_dns|dns_query)"
    r"\s*(?:!?=|\s+IN\s*\()\s*\(?\s*\"?[^\"\s,)]*\.",
    re.IGNORECASE,
)

#: Snort 2 content modifiers, Snort 3 header fields and Suricata sticky
#: buffers that inspect a host name: the DNS query, the HTTP Host header, the
#: TLS server name.
_IDS_HOST_BUFFER: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w.])(?:dns[._]query|http[._](?:raw_)?host(?:\.raw)?|tls[._]sni"
    r"|http_header\s*:\s*field\s+host)(?![\w.-])",
    re.IGNORECASE,
)
#: A Host header written into a content match, as Snort 2 rules on
#: ``http_header`` do: ``content:"Host|3a| evil.example"``.
_IDS_HOST_CONTENT: Final[re.Pattern[str]] = re.compile(
    r"content\s*:\s*!?\s*\"Host(?:\|3a\||:)\s*[A-Za-z0-9-]+\.[A-Za-z0-9.-]+",
    re.IGNORECASE,
)


def _names_an_ip(text: str) -> bool:
    unescaped = text.replace("\\.", ".")
    for candidate in (
        *_IPV4_CANDIDATE.findall(unescaped),
        *_IPV6_CANDIDATE.findall(unescaped),
    ):
        if _is_an_address(candidate):
            return True
    return False


def _is_an_address(candidate: str) -> bool:
    try:
        network = ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        return False
    # 0.0.0.0 and :: name no host: a bind-anywhere or "any" in a rule's text.
    return not network.network_address.is_unspecified


def _names_a_url(text: str) -> bool:
    return _URL_WITH_HOST.search(text) is not None


def _sigma_field(rule: str) -> bool:
    return any(key.lower() in _SIGMA_ADDRESS_FIELDS for key in _SIGMA_KEY.findall(rule))


def _kql_field(rule: str) -> bool:
    if _KQL_ADDRESS_FIELD.search(rule) is not None:
        return True
    return _KQL_DNS_TABLE.search(rule) is not None and _KQL_DNS_NAME.search(rule) is not None


def _spl_field(rule: str) -> bool:
    return _SPL_ADDRESS_FIELD.search(rule) is not None


def _ids_buffer(rule: str) -> bool:
    return _IDS_HOST_BUFFER.search(rule) is not None or _IDS_HOST_CONTENT.search(rule) is not None


#: Each judged language's address fields. The literal checks apply to all five.
_ADDRESS_FIELDS: Final[Mapping[str, Callable[[str], bool]]] = {
    "sigma": _sigma_field,
    "snort": _ids_buffer,
    "suricata": _ids_buffer,
    "kql": _kql_field,
    "spl": _spl_field,
}

JUDGED_RULE_LANGUAGES: Final[frozenset[str]] = frozenset(_ADDRESS_FIELDS)


def rule_names_an_address(pattern_type: str, rule: str) -> bool:
    """Whether ``rule``, in ``pattern_type``, names a network address.

    False for a language this module does not judge (see the module docstring).
    """
    address_field = _ADDRESS_FIELDS.get(pattern_type)
    if address_field is None:
        return False
    return _names_an_ip(rule) or _names_a_url(rule) or address_field(rule)
