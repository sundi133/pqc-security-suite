"""Passive Runtime Shadow-Crypto Sensor & Flow Correlator.

Parses real TLS 1.2 / 1.3 ClientHello & ServerHello handshake records directly from
wire bytes (e.g. captured by an eBPF kprobe, Envoy tap, or K8s DaemonSet sensor)
with zero external dependencies and zero inline latency, then correlates observed
runtime flows against scanned Git repositories to uncover shadow cryptography.
"""
from __future__ import annotations

import struct

# IANA TLS Supported Groups (including NIST FIPS 203 ML-KEM hybrids & deprecated Kyber drafts)
TLS_GROUPS: dict[int, str] = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "X25519",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0xFE31: "X25519Kyber768Draft00-legacy",
    0xFE32: "X25519Kyber768Draft00-legacy",
}

PQ_GROUP_IDS = frozenset({0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED})
DRAFT_GROUP_IDS = frozenset({0x6399, 0xFE31, 0xFE32})

TLS_CIPHERS: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
}

TLS_VERSIONS: dict[int, str] = {
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}


class TLSParseError(ValueError):
    pass


def _strip_record_header(data: bytes) -> bytes:
    """Accept either a TLS record (0x16 ...) or a bare handshake message (0x01 / 0x02 ...)."""
    if len(data) < 6:
        raise TLSParseError("truncated TLS payload")
    if data[0] == 0x16:  # TLSPlaintext Handshake record
        rec_len = struct.unpack(">H", data[3:5])[0]
        if len(data) < 5 + rec_len:
            raise TLSParseError("truncated TLS record")
        return data[5: 5 + rec_len]
    return data


def _parse_extensions(buf: bytes, is_server: bool) -> dict:
    out: dict = {"sni": None, "supported_groups": [], "key_share_groups": [], "supported_versions": []}
    off = 0
    while off + 4 <= len(buf):
        ext_type, ext_len = struct.unpack(">HH", buf[off: off + 4])
        off += 4
        if off + ext_len > len(buf):
            break
        body = buf[off: off + ext_len]
        off += ext_len

        if ext_type == 0x0000 and len(body) >= 5:  # server_name (SNI)
            pos = 2
            while pos + 3 <= len(body):
                ntype, nlen = struct.unpack(">BH", body[pos: pos + 3])
                pos += 3
                if ntype == 0 and pos + nlen <= len(body):
                    out["sni"] = body[pos: pos + nlen].decode("ascii", "replace")
                    break
                pos += nlen
        elif ext_type == 0x000A and len(body) >= 2:  # supported_groups
            glen = struct.unpack(">H", body[0:2])[0]
            for pos in range(2, min(2 + glen, len(body) - 1), 2):
                gid = struct.unpack(">H", body[pos: pos + 2])[0]
                out["supported_groups"].append((gid, TLS_GROUPS.get(gid, f"0x{gid:04x}")))
        elif ext_type == 0x002B:  # supported_versions
            if is_server and len(body) >= 2:
                v = struct.unpack(">H", body[0:2])[0]
                out["supported_versions"].append(TLS_VERSIONS.get(v, f"0x{v:04x}"))
            elif not is_server and len(body) >= 3:
                vlen = body[0]
                for pos in range(1, min(1 + vlen, len(body) - 1), 2):
                    v = struct.unpack(">H", body[pos: pos + 2])[0]
                    out["supported_versions"].append(TLS_VERSIONS.get(v, f"0x{v:04x}"))
        elif ext_type == 0x0033:  # key_share
            if is_server and len(body) >= 2:
                gid = struct.unpack(">H", body[0:2])[0]
                out["key_share_groups"].append((gid, TLS_GROUPS.get(gid, f"0x{gid:04x}")))
            elif not is_server and len(body) >= 2:
                klen = struct.unpack(">H", body[0:2])[0]
                pos = 2
                end = min(2 + klen, len(body))
                while pos + 4 <= end:
                    gid, entry_len = struct.unpack(">HH", body[pos: pos + 4])
                    out["key_share_groups"].append((gid, TLS_GROUPS.get(gid, f"0x{gid:04x}")))
                    pos += 4 + entry_len
    return out


def parse_tls_handshake(data: bytes) -> dict:
    """Parse a TLS ClientHello (0x01) or ServerHello (0x02) record into structured PQC telemetry."""
    hs = _strip_record_header(data)
    hs_type = hs[0]
    if hs_type not in (0x01, 0x02):
        raise TLSParseError(f"expected ClientHello (1) or ServerHello (2), got handshake type {hs_type}")
    hs_len = int.from_bytes(hs[1:4], "big")
    body = hs[4: 4 + hs_len]
    if len(body) < 35:
        raise TLSParseError("truncated TLS Hello body")

    legacy_ver = struct.unpack(">H", body[0:2])[0]
    off = 34  # 2 version + 32 random
    sid_len = body[off]
    off += 1 + sid_len
    if off >= len(body):
        raise TLSParseError("truncated session id")

    is_server = hs_type == 0x02
    ciphers: list[str] = []
    if is_server:
        if off + 3 > len(body):
            raise TLSParseError("truncated ServerHello cipher")
        cid = struct.unpack(">H", body[off: off + 2])[0]
        ciphers.append(TLS_CIPHERS.get(cid, f"0x{cid:04x}"))
        off += 3  # 2 cipher + 1 compression
    else:
        if off + 2 > len(body):
            raise TLSParseError("truncated ClientHello cipher list")
        clen = struct.unpack(">H", body[off: off + 2])[0]
        off += 2
        for pos in range(off, min(off + clen, len(body) - 1), 2):
            cid = struct.unpack(">H", body[pos: pos + 2])[0]
            ciphers.append(TLS_CIPHERS.get(cid, f"0x{cid:04x}"))
        off += clen
        if off >= len(body):
            raise TLSParseError("truncated compression methods")
        comp_len = body[off]
        off += 1 + comp_len

    ext_info = {"sni": None, "supported_groups": [], "key_share_groups": [], "supported_versions": []}
    if off + 2 <= len(body):
        elen = struct.unpack(">H", body[off: off + 2])[0]
        off += 2
        ext_info = _parse_extensions(body[off: off + elen], is_server=is_server)

    all_gids = {g for g, _ in ext_info["supported_groups"] + ext_info["key_share_groups"]}
    groups_named = [n for _, n in ext_info["supported_groups"]]
    key_shares_named = [n for _, n in ext_info["key_share_groups"]]
    versions = ext_info["supported_versions"] or [TLS_VERSIONS.get(legacy_ver, f"0x{legacy_ver:04x}")]
    tls_ver = "TLSv1.3" if "TLSv1.3" in versions else versions[0]

    has_pq = bool(all_gids & PQ_GROUP_IDS)
    has_draft = bool(all_gids & DRAFT_GROUP_IDS)
    status = "PQC_HYBRID" if has_pq else ("DEPRECATED_DRAFT" if has_draft else ("TLS12_LEGACY" if tls_ver != "TLSv1.3" else "CLASSICAL_HNDL"))

    return {
        "handshake_type": "ServerHello" if is_server else "ClientHello",
        "tls_version": tls_ver,
        "sni": ext_info["sni"],
        "ciphers": ciphers,
        "selected_cipher": ciphers[0] if is_server and ciphers else None,
        "supported_groups": groups_named,
        "key_share_groups": key_shares_named,
        "negotiated_group": key_shares_named[0] if is_server and key_shares_named else (key_shares_named[0] if key_shares_named else None),
        "pqc_status": status,
        "record_bytes": len(data),
    }


def build_tls_client_hello(sni: str, groups: list[int], ciphers: list[int] | None = None,
                           tls13: bool = True, key_share_group: int | None = None) -> bytes:
    """Build a valid RFC 8446 TLS ClientHello record (used for tests and sensor verification)."""
    ciphers = ciphers or [0x1302, 0x1301]
    exts = bytearray()
    if sni:
        sb = sni.encode("ascii")
        sni_body = struct.pack(">HBH", len(sb) + 3, 0, len(sb)) + sb
        exts += struct.pack(">HH", 0x0000, len(sni_body)) + sni_body
    if groups:
        gb = struct.pack(">H", len(groups) * 2) + b"".join(struct.pack(">H", g) for g in groups)
        exts += struct.pack(">HH", 0x000A, len(gb)) + gb
    if tls13:
        vb = bytes([2]) + struct.pack(">H", 0x0304)
        exts += struct.pack(">HH", 0x002B, len(vb)) + vb
    if key_share_group is not None:
        ks_payload = b"\x00" * 32
        entry = struct.pack(">HH", key_share_group, len(ks_payload)) + ks_payload
        ks_body = struct.pack(">H", len(entry)) + entry
        exts += struct.pack(">HH", 0x0033, len(ks_body)) + ks_body

    cipher_bytes = struct.pack(">H", len(ciphers) * 2) + b"".join(struct.pack(">H", c) for c in ciphers)
    body = (
        struct.pack(">H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + cipher_bytes
        + bytes([1, 0])
        + struct.pack(">H", len(exts))
        + bytes(exts)
    )
    hs = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x01]) + struct.pack(">H", len(hs)) + hs


def build_tls_server_hello(group: int | None, cipher: int = 0x1302, tls13: bool = True) -> bytes:
    """Build a valid RFC 8446 TLS ServerHello record."""
    exts = bytearray()
    if tls13:
        exts += struct.pack(">HHH", 0x002B, 2, 0x0304)
    if group is not None:
        ks_payload = b"\x22" * 32
        ks_body = struct.pack(">HH", group, len(ks_payload)) + ks_payload
        exts += struct.pack(">HH", 0x0033, len(ks_body)) + ks_body
    body = (
        struct.pack(">H", 0x0303)
        + b"\x22" * 32
        + b"\x00"
        + struct.pack(">H", cipher)
        + b"\x00"
        + struct.pack(">H", len(exts))
        + bytes(exts)
    )
    hs = bytes([0x02]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x03]) + struct.pack(">H", len(hs)) + hs


def classify_runtime_flow(tls_version: str, negotiated_group: str, cipher: str) -> tuple[str, bool]:
    """Return (pqc_status, symmetric_cnsa2_compliant) for an observed runtime network flow."""
    grp_u = (negotiated_group or "").upper()
    cip_u = (cipher or "").upper()
    cnsa_sym = ("AES_256" in cip_u or "AES256" in cip_u) and ("SHA384" in cip_u or "SHA512" in cip_u)
    if "MLKEM" in grp_u or "ML-KEM" in grp_u:
        return "PQC_HYBRID", cnsa_sym
    if "KYBER" in grp_u:
        return "DEPRECATED_DRAFT", cnsa_sym
    if tls_version and "1.3" not in tls_version and "SSH" not in tls_version.upper():
        return "TLS12_LEGACY", cnsa_sym
    return "CLASSICAL_HNDL", cnsa_sym


def correlate_shadow_status(dst_host: str, known_hosts: set[str]) -> bool:
    """True when live runtime traffic targets a host not present in scanned repos or monitored endpoints."""
    h = (dst_host or "").lower().split(":")[0].strip("[]").rstrip(".")
    return bool(h) and h not in known_hosts
