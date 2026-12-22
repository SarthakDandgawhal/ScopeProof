"""Target parsing, single-host validation, and authorization guardrails."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
_LAB_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
)


class ScopeProofError(Exception):
    """Base class for expected, user-facing errors."""


class TargetError(ScopeProofError):
    """The supplied target is malformed or cannot be resolved."""


class AuthorizationError(ScopeProofError):
    """The operator has not attested authorization for a live scan."""


class ValidationError(ScopeProofError):
    """A CLI/API parameter failed validation."""


@dataclass(frozen=True)
class TargetSpec:
    input: str
    host: str
    hostname: str | None
    is_ip: bool
    version: int


def validate_target(raw: Any) -> TargetSpec:
    """Validate a single hostname or IP address; reject URLs, CIDRs, and ranges."""
    text = str(raw or "").strip()
    if not text:
        raise TargetError("Enter a single hostname or IP address.")
    if len(text) > 253:
        raise TargetError("Target is too long to be a hostname or IP address.")
    if any(ch.isspace() for ch in text):
        raise TargetError("Target must be a single host or IP address (no spaces or lists).")
    if "://" in text or any(ch in text for ch in "/\\?#@,;"):
        raise TargetError("Target must be a single host or IP address, not a URL, CIDR range, or list.")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]

    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    if ip is not None:
        return TargetSpec(input=str(raw).strip(), host=str(ip), hostname=None, is_ip=True, version=ip.version)

    candidate = text.rstrip(".").lower()
    if not candidate:
        raise TargetError("Enter a single hostname or IP address.")
    if ":" in candidate:
        raise TargetError("Target must be a single host or IP address; ports belong in the --ports option.")
    labels = candidate.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        raise TargetError("Target is not a valid hostname or IP address.")
    if all(label.isdigit() for label in labels):
        raise TargetError("Target looks like an invalid IP address.")
    return TargetSpec(input=str(raw).strip(), host=candidate, hostname=candidate, is_ip=False, version=0)


def resolve_target(spec: TargetSpec, timeout: float = 5.0) -> str:
    """Resolve a validated target to one IP address (IPv4 preferred)."""
    if spec.is_ip:
        return spec.host
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(spec.host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise TargetError(f"Could not resolve '{spec.host}': {exc}") from exc
    finally:
        socket.setdefaulttimeout(old_timeout)
    if not infos:
        raise TargetError(f"Could not resolve '{spec.host}'.")
    ipv4 = [info for info in infos if info[0] == socket.AF_INET]
    chosen = (ipv4 or infos)[0]
    return str(chosen[4][0])


def is_lab_ip(ip: str) -> bool:
    """True for loopback, RFC1918/private, link-local, documentation, and benchmark ranges.

    Live proof-of-execution is restricted to these ranges unless the operator passes
    the explicit public-target override. Reconnaissance itself only requires the
    authorization attestation.
    """
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return True
    return any(addr in network for network in _LAB_NETWORKS if addr.version == network.version)


def classify_scope(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if any(addr in network for network in _LAB_NETWORKS if addr.version == network.version):
        return "documentation/benchmark"
    if addr.is_private:
        return "private"
    return "public"
