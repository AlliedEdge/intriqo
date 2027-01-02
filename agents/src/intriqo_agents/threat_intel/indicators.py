"""No DNS resolution or URL access. Explicit structured fields only."""

import hashlib
import ipaddress
import re
from collections.abc import Iterable
from typing import cast
from urllib.parse import urlsplit, urlunsplit

from intriqo_agents.state.evidence import EvidenceRecord
from intriqo_agents.threat_intel.contracts import Indicator, Kind, NetworkScope

FIELDS = {
    "source_address": "IP",
    "destination_address": "IP",
    "source_ip": "IP",
    "destination_ip": "IP",
    "domain": "DOMAIN",
    "fqdn": "DOMAIN",
    "dns_query": "DOMAIN",
    "url": "URL",
    "sha256": "SHA256",
    "sha1": "SHA1",
    "md5": "MD5",
}


def scope(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> NetworkScope:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return scope(ip.ipv4_mapped)
    scope_attributes: tuple[tuple[str, NetworkScope], ...] = (
        ("is_unspecified", "UNSPECIFIED"),
        ("is_loopback", "LOOPBACK"),
        ("is_link_local", "LINK_LOCAL"),
        ("is_multicast", "MULTICAST"),
        ("is_reserved", "RESERVED"),
    )
    for attr, name in scope_attributes:
        if getattr(ip, attr):
            return name
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "SHARED"
    private_ranges = (
        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") if ip.version == 4 else ("fc00::/7",)
    )
    if any(ip in ipaddress.ip_network(network) for network in private_ranges):
        return "PRIVATE"
    return "PUBLIC" if ip.is_global else "RESERVED"


def domain(value: str) -> str:
    if not value.isascii():
        raise ValueError("Unicode domains require explicit reviewed A-label representation")
    normalized = value.lower().removesuffix(".")
    if len(normalized) > 253 or "." not in normalized or re.fullmatch(r"[0-9.]+", normalized):
        raise ValueError("Invalid domain")
    if any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in normalized.split(".")
    ):
        raise ValueError("Invalid domain")
    for label in normalized.split("."):
        if label.startswith("xn--"):
            if label.encode().decode("idna").encode("idna").decode() != label:
                raise ValueError("Invalid IDNA label")
    return normalized


def normalize(
    value: object, kind: str | None = None, refs: Iterable[str] = (), observed_at: str | None = None
) -> Indicator:
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise ValueError("Invalid indicator value")
    cleaned = value.strip(" \t\r\n")
    if any(ord(c) < 33 or ord(c) == 127 for c in cleaned):
        raise ValueError("Invalid indicator controls")
    if kind is None:
        if "://" in cleaned:
            kind = "URL"
        elif re.fullmatch(r"[0-9a-fA-F]{64}", cleaned):
            kind = "SHA256"
        elif re.fullmatch(r"[0-9a-fA-F]{40}", cleaned):
            kind = "SHA1"
        elif re.fullmatch(r"[0-9a-fA-F]{32}", cleaned):
            kind = "MD5"
        else:
            try:
                ipaddress.ip_address(cleaned)
                kind = "IP"
            except ValueError:
                kind = "DOMAIN"
    warnings = []
    network: NetworkScope = "NOT_APPLICABLE"
    method = "ASCII_TRIM"
    if kind in {"IP", "IPV4", "IPV6"}:
        if "%" in cleaned:
            raise ValueError("Scoped IPv6 not supported")
        ip = ipaddress.ip_address(cleaned)
        if kind in {"IPV4", "IPV6"} and kind != f"IPV{ip.version}":
            raise ValueError("IP version mismatch")
        kind = f"IPV{ip.version}"
        normalized = ip.compressed
        network = scope(ip)
        method += ";IPADDRESS_COMPRESSED"
    elif kind == "DOMAIN":
        normalized = domain(cleaned)
        method += ";ASCII_DNS_CASE_AND_ROOT_DOT"
    elif kind == "URL":
        parsed = urlsplit(cleaned)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or "\\" in cleaned
            or "%" in parsed.netloc
        ):
            raise ValueError("Unsafe URL")
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Invalid port")
        try:
            ip = ipaddress.ip_address(parsed.hostname)
            host = ip.compressed
            network = scope(ip)
            if ip.version == 6:
                host = f"[{host}]"
        except ValueError:
            host = domain(parsed.hostname)
        host += f":{port}" if port is not None else ""
        normalized = urlunsplit(
            (parsed.scheme.lower(), host, parsed.path, parsed.query, parsed.fragment)
        )
        method += ";URL_SCHEME_HOST_ONLY_PATH_QUERY_FRAGMENT_PRESERVED"
    elif kind in {"SHA256", "SHA1", "MD5"}:
        length = {"SHA256": 64, "SHA1": 40, "MD5": 32}[kind]
        if not re.fullmatch(f"[0-9a-fA-F]{{{length}}}", cleaned):
            raise ValueError("Invalid hash")
        normalized = cleaned.lower()
        method += ";HEX_LOWERCASE"
        if kind in {"MD5", "SHA1"}:
            warnings.append(f"{kind}_LEGACY_COLLISION_RISK_NOT_IDENTITY_PROOF")
    else:
        raise ValueError("Unsupported indicator kind")
    return Indicator(
        indicator_id=hashlib.sha256(f"{kind}:{normalized}".encode()).hexdigest(),
        kind=cast(Kind, kind),
        original=value,
        normalized=normalized,
        normalization=method,
        network_scope=network,
        warnings=warnings,
        evidence_refs=list(refs),
        observed_at=observed_at,
    )


def extract(records: Iterable[EvidenceRecord]) -> tuple[list[Indicator], list[str]]:
    indicators = []
    gaps = []
    for record in records:
        if record.kind not in {"EVENT", "RELATED_EVENT"}:
            continue
        raw = record.to_dict()["attributes"]
        for payload in (raw, raw.get("details", {})):
            if not isinstance(payload, dict):
                continue
            for key, kind in FIELDS.items():
                if key not in payload or payload[key] is None:
                    continue
                try:
                    indicators.append(
                        normalize(payload[key], kind, (record.evidence_ref,), record.observed_at)
                    )
                except ValueError:
                    gaps.append(f"INVALID_INDICATOR_FIELD:{key}")
    # Preserve every distinct original spelling and its provenance; enrich unique IDs once.
    seen = set()
    unique = []
    for indicator in indicators:
        identity = (indicator.indicator_id, indicator.original, tuple(indicator.evidence_refs))
        if identity not in seen:
            unique.append(indicator)
            seen.add(identity)
    if len(unique) > 12:
        gaps.append("INDICATOR_BUDGET_EXCEEDED: retained first 12 structured observations")
    return unique[:12], sorted(set(gaps))
