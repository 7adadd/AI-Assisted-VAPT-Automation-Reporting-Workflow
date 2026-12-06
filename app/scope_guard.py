"""Explicit per-engagement target validation for active, authorized lab scans."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
import socket
from typing import Callable, Iterable
from urllib.parse import parse_qsl, urlsplit, urlunsplit


_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
MAX_SCOPE_ENTRIES = 128


class ScopeViolation(ValueError):
    """Raised before execution when a target is not explicitly in scope."""


@dataclass(frozen=True)
class ScopeEntry:
    raw: str
    hostname: str | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    include_subdomains: bool = False

    def matches_host(self, hostname: str) -> bool:
        if self.hostname is None:
            return False
        if self.include_subdomains:
            return hostname.endswith("." + self.hostname) and hostname != self.hostname
        return hostname == self.hostname


def normalize_hostname(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host or len(host) > 253 or any(c in host for c in "/\\@?#[]"):
        raise ScopeViolation(f"Invalid hostname in scope: {value!r}")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeViolation(f"Invalid hostname in scope: {value!r}") from exc
    labels = host.split(".")
    if any(not _HOST_LABEL.fullmatch(label) for label in labels):
        raise ScopeViolation(f"Invalid hostname in scope: {value!r}")
    return host


def parse_scope(lines: str | Iterable[str]) -> tuple[ScopeEntry, ...]:
    values = lines.splitlines() if isinstance(lines, str) else list(lines)
    entries: list[ScopeEntry] = []
    seen: set[str] = set()
    for value in values:
        raw = value.strip()
        if not raw:
            continue
        if len(entries) >= MAX_SCOPE_ENTRIES:
            raise ScopeViolation(f"Scope is limited to {MAX_SCOPE_ENTRIES} entries")
        if raw in seen:
            continue
        seen.add(raw)
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            include_subdomains = raw.startswith("*.")
            host_value = raw[2:] if include_subdomains else raw
            try:
                ipaddress.ip_address(host_value)
            except ValueError:
                hostname = normalize_hostname(host_value)
                entries.append(ScopeEntry(raw, hostname=hostname, include_subdomains=include_subdomains))
            else:
                raise ScopeViolation(f"Invalid network in scope: {raw!r}")
        else:
            if network.prefixlen == 0:
                raise ScopeViolation("A catch-all /0 network cannot be used as scan scope")
            if network.is_multicast or network.is_unspecified:
                raise ScopeViolation(f"Multicast and unspecified networks are not allowed: {raw}")
            entries.append(ScopeEntry(raw, network=network))
    if not entries:
        raise ScopeViolation("Add at least one authorized IP, CIDR, or hostname")
    return tuple(entries)


def _default_resolver(hostname: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    addresses = set()
    for result in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM):
        addresses.add(ipaddress.ip_address(result[4][0]))
    return addresses


class ScopeGuard:
    """Fail-closed matcher for exact hosts, optional wildcards, IPs and CIDRs."""

    def __init__(
        self,
        lines: str | Iterable[str],
        resolver: Callable[[str], set[ipaddress.IPv4Address | ipaddress.IPv6Address]] = _default_resolver,
    ):
        self.entries = parse_scope(lines)
        self._resolver = resolver

    @property
    def scope_text(self) -> str:
        return "\n".join(entry.raw for entry in self.entries)

    def allows(self, target: str, *, resolve: bool = True) -> bool:
        host = target.strip().lower().rstrip(".")
        if not host:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if "/" in host:
                try:
                    target_network = ipaddress.ip_network(host, strict=False)
                except ValueError:
                    return False
                if target_network.num_addresses > 256:
                    return False
                return any(entry.network is not None and target_network.subnet_of(entry.network)
                           for entry in self.entries)
            try:
                hostname = normalize_hostname(host)
            except ScopeViolation:
                return False
            if any(entry.matches_host(hostname) for entry in self.entries):
                return True
            if not resolve or not any(entry.network is not None for entry in self.entries):
                return False
            try:
                addresses = self._resolver(hostname)
            except (OSError, ValueError):
                return False
            if not addresses:
                return False
            # Every resolved address must be covered; one out-of-scope address fails closed.
            return all(self._allows_ip(ip) for ip in addresses)
        else:
            return self._allows_ip(address)

    def require(self, target: str, *, resolve: bool = True) -> str:
        host = target.strip().lower().rstrip(".")
        if not self.allows(host, resolve=resolve):
            raise ScopeViolation(f"Target is outside the engagement scope: {target}")
        return host

    def require_url(self, url: str) -> str:
        if len(url) > 2048 or any(ord(c) < 32 or ord(c) == 127 for c in url) or "\\" in url:
            raise ScopeViolation("Target URL is too long or contains unsafe characters")
        try:
            parsed = urlsplit(url.strip())
            port = parsed.port
        except ValueError as exc:
            raise ScopeViolation("Invalid target URL") from exc
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ScopeViolation("Active web targets must use HTTP or HTTPS")
        if not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("Target URL must contain a hostname and no credentials")
        if parsed.fragment:
            raise ScopeViolation("Target URL fragments are not allowed")
        sensitive = re.compile(r"(?i)(?:token|secret|passw|session|cookie|jwt|api[_-]?key|auth)")
        if any(sensitive.search(key) for key, _ in parse_qsl(parsed.query, keep_blank_values=True)):
            raise ScopeViolation("Credential-like URL parameters are not allowed in the command audit")
        host = self.require(parsed.hostname)
        # Rebuild the authority from validated components instead of replaying userinfo/odd casing.
        display_host = f"[{host}]" if ":" in host else host
        authority = display_host + (f":{port}" if port is not None else "")
        path = parsed.path or "/"
        return urlunsplit((parsed.scheme.lower(), authority, path, parsed.query, ""))

    def filter_hosts(self, hostnames: Iterable[str]) -> list[str]:
        allowed = []
        for hostname in sorted(set(hostnames)):
            try:
                allowed.append(self.require(hostname))
            except ScopeViolation:
                continue
        return allowed

    def _allows_ip(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(entry.network is not None and address in entry.network for entry in self.entries)
