"""Scope enforcement and SSRF protection for every outbound scan request.

Every request the scanning engine makes goes through :class:`ScopeGuard`:

1. The URL is parsed strictly (scheme, no userinfo, no control chars/backslashes, IDNA host).
2. Host, port, method and normalised path are checked against the target's authorised scope.
3. The host is resolved and **every** resolved address is checked against the address policy
   (loopback/private/link-local/metadata/reserved are refused unless an isolated lab mode is
   explicitly enabled; cloud-metadata addresses are refused always).
4. The caller connects to the validated IP (DNS pinning), which defeats DNS rebinding.

Redirects are never followed automatically; each ``Location`` goes back through the guard.
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import posixpath
import re
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[str]]]

DEFAULT_ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})

# Always refused, even in isolated-lab mode.
METADATA_ADDRESSES: frozenset[IPAddress] = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "169.254.169.254",  # AWS/GCP/Azure/OpenStack IMDS
        "169.254.170.2",  # AWS ECS task metadata
        "fd00:ec2::254",  # AWS IMDS IPv6
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud
    )
)
METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "metadata.azure.com",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_CTRL_RE = re.compile(r"[\x00-\x20\x7f\\]")


class ScopeViolation(Exception):
    """Raised when a request would leave the authorised scope or hit a prohibited address."""

    def __init__(self, reason: str, url: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.url = url


@dataclass(frozen=True)
class ParsedTarget:
    scheme: str
    host: str  # normalised, lowercase, IDNA-encoded, no brackets
    port: int
    path: str  # normalised, decoded path used for policy checks
    raw_path_query: str  # path + query exactly as it will be sent
    host_is_ip: bool


@dataclass
class ScopePolicy:
    """The authorised scope of a target. Nothing outside it is ever requested."""

    allowed_hosts: list[str]
    allowed_ports: list[int] = field(default_factory=list)  # empty = scheme default only
    allowed_paths: list[str] = field(default_factory=lambda: ["/*"])
    denied_paths: list[str] = field(default_factory=list)
    allowed_methods: frozenset[str] = DEFAULT_ALLOWED_METHODS
    allowed_schemes: frozenset[str] = frozenset({"https", "http"})
    allow_private: bool = False  # isolated local lab mode (requires global opt-in too)

    def __post_init__(self) -> None:
        self.allowed_hosts = [normalise_host(h) for h in self.allowed_hosts if h.strip()]
        self.allowed_methods = frozenset(m.upper() for m in self.allowed_methods)
        if not self.allowed_hosts:
            raise ValueError("A scope needs at least one allowed host")


def normalise_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h.startswith("*."):
        return "*." + _idna(h[2:])
    return _idna(h)


def _idna(h: str) -> str:
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeViolation(f"Invalid hostname: {h!r}") from exc


def normalise_path(path: str) -> str:
    """Percent-decode (twice, to catch double encoding) and resolve dot segments."""
    decoded = unquote(unquote(path or "/"))
    if "\x00" in decoded or "\\" in decoded:
        raise ScopeViolation("Path contains forbidden characters")
    norm = posixpath.normpath("/" + decoded.lstrip("/"))
    if path.endswith("/") and norm != "/":
        norm += "/"
    return norm.replace("//", "/")


def parse_url(url: str) -> ParsedTarget:
    if not isinstance(url, str) or not url or len(url) > 8192:
        raise ScopeViolation("Invalid URL", url)
    if _CTRL_RE.search(url):
        raise ScopeViolation("URL contains whitespace, control characters or backslashes", url)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ScopeViolation(f"Unparseable URL: {exc}", url) from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ScopeViolation(f"Scheme {scheme!r} is not allowed", url)
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ScopeViolation("Credentials in URLs are not allowed", url)
    if not parts.hostname:
        raise ScopeViolation("URL has no host", url)
    host = normalise_host(parts.hostname)
    host_is_ip = _is_ip(host)
    if not host_is_ip and _looks_like_numeric_host(host):
        # e.g. 2130706433, 0x7f000001, 017700000001, 127.1 — ambiguous legacy IP forms
        raise ScopeViolation("Ambiguous numeric hostnames are not allowed", url)
    effective_port = port or (443 if scheme == "https" else 80)
    raw = parts.path or "/"
    if parts.query:
        raw += "?" + parts.query
    return ParsedTarget(scheme, host, effective_port, normalise_path(parts.path), raw, host_is_ip)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _looks_like_numeric_host(host: str) -> bool:
    labels = host.split(".")
    return all(re.fullmatch(r"(0x[0-9a-f]*|[0-9]+)", label) for label in labels if label)


def host_matches(host: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if pat.startswith("*."):
            suffix = pat[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == pat:
            return True
    return False


def path_matches(path: str, patterns: list[str]) -> bool:
    for pat in patterns:
        p = pat if pat.startswith("/") else "/" + pat
        if fnmatch.fnmatchcase(path, p):
            return True
        # "/api" also covers "/api/..." ; "/api/" covers its children
        base = p.rstrip("*").rstrip("/")
        if not any(c in base for c in "*?[") and (path == base or path.startswith(base + "/")):
            return True
    return False


def classify_address(ip: IPAddress) -> str | None:
    """Return why an address is non-public, or ``None`` if it is a public unicast address."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return classify_address(ip.ipv4_mapped)
    if ip in METADATA_ADDRESSES:
        return "cloud-metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private:
        return "private"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_reserved:
        return "reserved"
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "carrier-grade-nat"
    if not ip.is_global:
        return "non-global"
    return None


def check_address(ip: IPAddress, allow_private: bool) -> None:
    reason = classify_address(ip)
    if reason is None:
        return
    if reason in ("cloud-metadata", "link-local", "multicast", "unspecified"):
        raise ScopeViolation(f"Destination {ip} is a prohibited {reason} address")
    if not allow_private:
        raise ScopeViolation(
            f"Destination {ip} is a {reason} address; enable isolated lab mode to test local targets"
        )


async def system_resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


@dataclass(frozen=True)
class ApprovedRequest:
    url: str
    method: str
    target: ParsedTarget
    ip: str  # pinned address to connect to


class ScopeGuard:
    def __init__(self, policy: ScopePolicy, resolver: Resolver = system_resolve) -> None:
        self.policy = policy
        self._resolve = resolver
        self._dns_cache: dict[tuple[str, int], str] = {}

    def check_static(self, url: str, method: str = "GET") -> ParsedTarget:
        """All checks that need no network: scheme, host, port, method and path."""
        p = self.policy
        target = parse_url(url)
        method = method.upper()
        if target.scheme not in p.allowed_schemes:
            raise ScopeViolation(f"Scheme {target.scheme} is outside the authorised scope", url)
        if target.host in METADATA_HOSTNAMES:
            raise ScopeViolation("Cloud metadata hostnames are always prohibited", url)
        if not host_matches(target.host, p.allowed_hosts):
            raise ScopeViolation(f"Host {target.host} is outside the authorised scope", url)
        allowed_ports = p.allowed_ports or [443 if target.scheme == "https" else 80]
        if target.port not in allowed_ports:
            raise ScopeViolation(f"Port {target.port} is outside the authorised scope", url)
        if method not in p.allowed_methods:
            raise ScopeViolation(f"Method {method} is not permitted for this target", url)
        if p.denied_paths and path_matches(target.path, p.denied_paths):
            raise ScopeViolation(f"Path {target.path} is explicitly denied", url)
        if not path_matches(target.path, p.allowed_paths or ["/*"]):
            raise ScopeViolation(f"Path {target.path} is outside the authorised scope", url)
        if target.host_is_ip:
            check_address(ipaddress.ip_address(target.host), p.allow_private)
        return target

    async def approve(self, url: str, method: str = "GET") -> ApprovedRequest:
        target = self.check_static(url, method)
        if target.host_is_ip:
            return ApprovedRequest(url, method.upper(), target, target.host)
        key = (target.host, target.port)
        ip = self._dns_cache.get(key)
        if ip is None:
            try:
                addresses = await self._resolve(target.host, target.port)
            except OSError as exc:
                raise ScopeViolation(f"Could not resolve {target.host}: {exc}", url) from exc
            if not addresses:
                raise ScopeViolation(f"{target.host} did not resolve", url)
            # Every address must pass: an attacker-controlled record set cannot sneak one in.
            for a in addresses:
                check_address(ipaddress.ip_address(a), self.policy.allow_private)
            ip = addresses[0]
            # Pin for the life of the scan so a later rebinding answer is never used.
            self._dns_cache[key] = ip
        return ApprovedRequest(url, method.upper(), target, ip)
