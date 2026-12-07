"""Endpoint targets: what the operator puts in scope and what the Red-Teamer may probe.

Accepts everything an operator is likely to paste:

    api.example.com                      -> TLS on 443
    api.example.com:8443                 -> TLS on 8443
    https://api.example.com:8443/v1?x=1  -> TLS on 8443 (path, query, credentials discarded)
    [2001:db8::10]:443 / 10.0.0.5        -> IPv6 / IPv4 literals
    smtp://mail.example.com              -> STARTTLS on 25   (also submission, imap, pop3, ftp, ldap,
                                            postgres, mysql, xmpp, nntp, sieve, lmtp)
    smtps://, imaps://, pop3s://, ldaps://, ftps://, wss://, grpcs://  -> implicit TLS, default ports
    ssh://bastion.example.com[:22]       -> SSH key exchange (KEXINIT) probe
    oidc://login.example.com             -> identity provider: OIDC discovery + JWKS token-signing keys
    *.example.com                        -> scope only: any subdomain may be probed

Credentials embedded in URLs (user:pass@) are dropped and never stored or logged.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

# scheme -> (default port, protocol, openssl -starttls value or None)
SCHEMES: dict[str, tuple[int, str, str | None]] = {
    "https": (443, "tls", None), "tls": (443, "tls", None), "wss": (443, "tls", None),
    "grpcs": (443, "tls", None), "h2": (443, "tls", None), "quic": (443, "tls", None),
    "smtps": (465, "tls", None), "imaps": (993, "tls", None), "pop3s": (995, "tls", None),
    "ldaps": (636, "tls", None), "ftps": (990, "tls", None), "ircs": (6697, "tls", None),
    "mqtts": (8883, "tls", None), "amqps": (5671, "tls", None), "kafka+ssl": (9093, "tls", None),
    "rediss": (6380, "tls", None),
    "smtp": (25, "starttls", "smtp"), "submission": (587, "starttls", "smtp"),
    "imap": (143, "starttls", "imap"), "pop3": (110, "starttls", "pop3"),
    "ftp": (21, "starttls", "ftp"), "ldap": (389, "starttls", "ldap"),
    "postgres": (5432, "starttls", "postgres"), "postgresql": (5432, "starttls", "postgres"),
    "mysql": (3306, "starttls", "mysql"), "xmpp": (5222, "starttls", "xmpp"),
    "nntp": (119, "starttls", "nntp"), "sieve": (4190, "starttls", "sieve"), "lmtp": (24, "starttls", "lmtp"),
    "ssh": (22, "ssh", None), "sftp": (22, "ssh", None),
    "oidc": (443, "oidc", None),
}
_HOST_RE = re.compile(r"^(?:\*\.)?(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*"
                      r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class TargetError(ValueError):
    """A target the operator or agent supplied cannot be parsed."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    protocol: str  # "tls" | "starttls" | "ssh" | "oidc"
    starttls: str | None = None
    scheme: str = "https"
    explicit_port: bool = False
    explicit_scheme: bool = False

    @property
    def wildcard(self) -> bool:
        return self.host.startswith("*.")

    @property
    def hostport(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"

    @property
    def canonical(self) -> str:
        return f"{self.scheme}://{self.hostport}"

    def to_dict(self) -> dict:
        return asdict(self) | {"canonical": self.canonical}


def _check_host(host: str, raw: str) -> str:
    host = host.strip().strip("[]").lower().rstrip(".")
    if not host:
        raise TargetError(f"no host in target {raw!r}")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not _HOST_RE.match(host):
        raise TargetError(f"invalid host {host!r} in target {raw!r}")
    return host


def _check_port(port: int, raw: str) -> int:
    if not 1 <= port <= 65535:
        raise TargetError(f"port out of range in target {raw!r}")
    return port


def parse_target(value: str, default_scheme: str = "https") -> Target:
    """Parse a host, host:port, [v6]:port or URL into a Target. Raises TargetError."""
    raw = str(value).strip()
    if not raw:
        raise TargetError("empty target")
    if "://" in raw:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in SCHEMES:
            raise TargetError(f"unsupported scheme {scheme!r} in {raw!r}; supported: {', '.join(sorted(SCHEMES))}")
        try:
            port = parts.port
        except ValueError as exc:
            raise TargetError(f"invalid port in target {raw!r}") from exc
        host = parts.hostname or ""
        explicit_scheme = True
    else:
        scheme, explicit_scheme = default_scheme, False
        hostpart = raw.split("/", 1)[0].rsplit("@", 1)[-1]
        if hostpart.startswith("["):
            host, _, rest = hostpart[1:].partition("]")
            port = rest[1:] if rest.startswith(":") else None
        elif hostpart.count(":") == 1:
            host, port = hostpart.split(":")
        else:
            host, port = hostpart, None  # bare host or bare IPv6 literal
        try:
            port = int(port) if port not in (None, "") else None
        except ValueError as exc:
            raise TargetError(f"invalid port in target {raw!r}") from exc
        if port == 22:
            scheme = "ssh"
    default_port, protocol, starttls = SCHEMES[scheme]
    return Target(host=_check_host(host, raw), port=_check_port(port or default_port, raw), protocol=protocol,
                  starttls=starttls, scheme=scheme, explicit_port=port is not None, explicit_scheme=explicit_scheme)


def load_targets_file(path: str | Path) -> list[str]:
    """One target per line; blank lines and #-comments ignored."""
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def host_matches(host: str, pattern: str) -> bool:
    host = host.lower().strip("[]").rstrip(".")
    return host == pattern or (pattern.startswith("*.") and host.endswith(pattern[1:]))
