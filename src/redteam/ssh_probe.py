"""SSH post-quantum key-exchange probe.

Reads the server's SSH_MSG_KEXINIT (RFC 4253 §7.1), which every SSH server sends in clear text
right after the version banner, before any authentication. No credentials, no login attempt,
no dependency on an `ssh` binary: we send our banner, read the server's algorithm lists, and
disconnect.

Verdicts:
  SSH_PQ_HYBRID_READY   server offers an ML-KEM hybrid (mlkem768x25519-sha256, OpenSSH 9.9+)
  SSH_PQ_NON_NIST       only sntrup761x25519 (post-quantum, but not a NIST FIPS 203 algorithm)
  SSH_CLASSICAL_ONLY    only classical key exchange (curve25519 / ECDH / DH): harvestable today
  SSH_UNREACHABLE       no SSH server answered
"""
from __future__ import annotations

import socket
import struct
from datetime import datetime, timezone

CLIENT_BANNER = b"SSH-2.0-pqc_security_suite_probe\r\n"
MLKEM_KEX = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
SNTRUP_KEX = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
_NAME_LISTS = ("kex_algorithms", "server_host_key_algorithms", "encryption_c2s", "encryption_s2c",
               "mac_c2s", "mac_s2c", "compression_c2s", "compression_s2c")
_MAX_PACKET = 64 * 1024


class SSHProbeError(Exception):
    pass


class _Reader:
    def __init__(self, sock: socket.socket):
        self.sock, self.buf = sock, b""

    def _fill(self, n: int) -> None:
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise SSHProbeError("connection closed by server")
            self.buf += chunk

    def line(self, limit: int = 8192) -> bytes:
        while b"\n" not in self.buf:
            if len(self.buf) > limit:
                raise SSHProbeError("no SSH banner (line too long)")
            self._fill(len(self.buf) + 1)
        line, _, self.buf = self.buf.partition(b"\n")
        return line.rstrip(b"\r")

    def take(self, n: int) -> bytes:
        self._fill(n)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def parse_kexinit(payload: bytes) -> dict:
    """Parse an SSH_MSG_KEXINIT payload into its name-lists."""
    if not payload or payload[0] != 20:
        raise SSHProbeError(f"expected SSH_MSG_KEXINIT (20), got message type {payload[0] if payload else None}")
    off, out = 17, {}  # 1 byte type + 16 byte cookie
    for name in _NAME_LISTS:
        if off + 4 > len(payload):
            raise SSHProbeError("truncated KEXINIT")
        (ln,) = struct.unpack(">I", payload[off:off + 4])
        off += 4
        out[name] = [a for a in payload[off:off + ln].decode("ascii", "replace").split(",") if a]
        off += ln
    return out


def build_kexinit(kex: list[str], host_keys: list[str], ciphers: list[str] | None = None) -> bytes:
    """Build a KEXINIT payload (used by tests and local fake servers)."""
    ciphers = ciphers or ["chacha20-poly1305@openssh.com"]
    lists = [kex, host_keys, ciphers, ciphers, ["hmac-sha2-256"], ["hmac-sha2-256"], ["none"], ["none"], [], []]
    body = bytes([20]) + b"\x00" * 16
    for lst in lists:
        s = ",".join(lst).encode()
        body += struct.pack(">I", len(s)) + s
    return body + b"\x00" + b"\x00\x00\x00\x00"


def frame_packet(payload: bytes) -> bytes:
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def probe_ssh_kex(host: str, port: int = 22, timeout: float = 8.0, include_transcripts: bool = False) -> dict:
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    started = datetime.now(timezone.utc).isoformat()
    base = {"target": target, "protocol": "ssh", "started": started}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            r = _Reader(sock)
            banner = b""
            for _ in range(20):  # servers may send text lines before the version string
                banner = r.line()
                if banner.startswith(b"SSH-"):
                    break
            if not banner.startswith(b"SSH-"):
                raise SSHProbeError("no SSH version banner")
            sock.sendall(CLIENT_BANNER)
            (length,) = struct.unpack(">I", r.take(4))
            if not 5 <= length <= _MAX_PACKET:
                raise SSHProbeError(f"implausible packet length {length}")
            packet = r.take(length)
            payload = packet[1:length - packet[0]]
            algs = parse_kexinit(payload)
    except (OSError, SSHProbeError, struct.error) as exc:
        return {**base, "verdict": "SSH_UNREACHABLE", "error": f"{type(exc).__name__}: {exc}",
                "key_exchange": "NONE",
                "remediation": "Verify the SSH endpoint is reachable from the audit host."}

    kex = algs["kex_algorithms"]
    mlkem = [k for k in kex if k in MLKEM_KEX]
    sntrup = [k for k in kex if k in SNTRUP_KEX]
    classical = [k for k in kex if k not in MLKEM_KEX | SNTRUP_KEX and not k.startswith(("ext-info", "kex-strict"))]
    pq_preferred = bool(mlkem) and (not classical or kex.index(mlkem[0]) < kex.index(classical[0]))
    ciphers = sorted(set(algs.get("encryption_c2s", []) + algs.get("encryption_s2c", [])))
    macs = sorted(set(algs.get("mac_c2s", []) + algs.get("mac_s2c", [])))
    weak_sym = [c for c in ciphers if any(w in c.lower() for w in ("aes128", "3des", "arcfour", "blowfish", "cast128"))]
    weak_mac = [m for m in macs if any(w in m.lower() for w in ("sha1", "md5"))]
    if mlkem:
        verdict = "SSH_PQ_HYBRID_READY"
        remediation = ("ML-KEM hybrid key exchange offered. Put it first in KexAlgorithms and drop classical-only "
                       "methods once all clients support it.")
        if not pq_preferred:
            remediation = ("ML-KEM hybrid is offered AFTER classical KEX algorithms; move mlkem768x25519-sha256 "
                           "first in KexAlgorithms so clients prefer post-quantum negotiation.")
    elif sntrup:
        verdict = "SSH_PQ_NON_NIST"
        remediation = ("Only sntrup761x25519 is offered: post-quantum, but not FIPS 203. Upgrade to OpenSSH 9.9+ "
                       "and enable mlkem768x25519-sha256 for compliance (NIST IR 8547 / CNSA 2.0).")
    else:
        verdict = "SSH_CLASSICAL_ONLY"
        remediation = ("Only classical key exchange: recorded SSH sessions are harvest-now-decrypt-later exposed. "
                       "Upgrade to OpenSSH 9.9+ and set KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,"
                       "curve25519-sha256.")
    res = {
        **base,
        "verdict": verdict,
        "server_banner": banner.decode("ascii", "replace")[:120],
        "key_exchange": (mlkem or sntrup or classical or ["NONE"])[0],
        "pq_kex_offered": mlkem + sntrup,
        "pq_preferred": pq_preferred,
        "classical_kex_offered": classical,
        "weak_symmetric_offered": weak_sym + weak_mac,
        "host_key_algorithms": algs["server_host_key_algorithms"],
        "pq_host_keys": False,  # no standardized ML-DSA SSH host keys yet; authentication stays classical
        "remediation": remediation,
    }
    if include_transcripts:
        res["kexinit"] = algs
    return res
