"""Live Passive Runtime Shadow-Crypto Collector (`AF_PACKET` + Envoy Socket Tap).

Zero external dependencies (pure Python stdlib + `src.runtime.shadow_sensor`):
  * `--mode af-packet` (Linux K8s DaemonSet with `NET_RAW`): passively reads raw Ethernet
    frames off a host interface, parses IPv4/IPv6 + TCP headers, extracts TLS 1.2/1.3
    ClientHello & ServerHello handshake headers (zero payload decryption, zero inline latency),
    deduplicates flows, and batches them to `POST /api/v1/runtime/flows`.
  * `--mode envoy-tap` (sidecar mesh, zero elevated capabilities): parses Envoy Socket Tap
    JSON/JSONL traces (`socket_buffered_trace.events`) and streams parsed TLS handshakes
    to `POST /api/v1/runtime/flows`.
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import socket
import struct
import sys
import time
import urllib.request
from pathlib import Path

from src.runtime.shadow_sensor import TLSParseError, parse_tls_handshake


def extract_tls_from_ethernet_frame(frame: bytes, *, node_label: str = "node") -> dict | None:
    """Parse an Ethernet (+ optional 802.1Q VLAN) -> IPv4/IPv6 -> TCP -> TLS Hello frame."""
    if len(frame) < 54:
        return None
    eth_type = struct.unpack(">H", frame[12:14])[0]
    off = 14
    if eth_type == 0x8100:  # 802.1Q VLAN tag
        if len(frame) < 58:
            return None
        eth_type = struct.unpack(">H", frame[16:18])[0]
        off = 18

    if eth_type == 0x0800:  # IPv4
        if len(frame) < off + 20:
            return None
        ihl = (frame[off] & 0x0F) * 4
        if ihl < 20 or len(frame) < off + ihl + 20:
            return None
        proto = frame[off + 9]
        if proto != 6:  # TCP only
            return None
        src_ip = str(ipaddress.IPv4Address(frame[off + 12: off + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[off + 16: off + 20]))
        tcp_off = off + ihl
    elif eth_type == 0x86DD:  # IPv6
        if len(frame) < off + 40 + 20:
            return None
        nxt = frame[off + 6]
        if nxt != 6:  # TCP next header
            return None
        src_ip = str(ipaddress.IPv6Address(frame[off + 8: off + 24]))
        dst_ip = str(ipaddress.IPv6Address(frame[off + 24: off + 40]))
        tcp_off = off + 40
    else:
        return None

    if len(frame) < tcp_off + 20:
        return None
    src_port, dst_port = struct.unpack(">HH", frame[tcp_off: tcp_off + 4])
    data_offset = ((frame[tcp_off + 12] >> 4) & 0x0F) * 4
    if data_offset < 20 or len(frame) < tcp_off + data_offset + 6:
        return None
    payload = frame[tcp_off + data_offset:]

    # Fast check: TLSPlaintext Handshake record (0x16 0x03 ..) with ClientHello (0x01) or ServerHello (0x02)
    if len(payload) < 10 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] not in (0x01, 0x02):
        return None

    try:
        parsed = parse_tls_handshake(payload)
    except TLSParseError:
        return None

    is_server = parsed["handshake_type"] == "ServerHello"
    # For ServerHello, the server is src_ip:src_port; for ClientHello, the server is dst_ip:dst_port
    server_host = parsed.get("sni") or (src_ip if is_server else dst_ip)
    server_port = src_port if is_server else dst_port
    client_ip = dst_ip if is_server else src_ip

    return {
        "src_workload": f"{node_label}/{client_ip}",
        "dst_host": server_host,
        "dst_port": server_port,
        "sni": parsed.get("sni") or server_host,
        "tls_version": parsed["tls_version"],
        "negotiated_group": parsed.get("negotiated_group") or (
            parsed["supported_groups"][0] if parsed.get("supported_groups") else "X25519"
        ),
        "cipher": parsed.get("selected_cipher") or (
            parsed["ciphers"][0] if parsed.get("ciphers") else "TLS_AES_128_GCM_SHA256"
        ),
        "handshake_hex": payload[: int(parsed["record_bytes"])].hex(),
        "record_bytes": parsed["record_bytes"],
    }


def parse_envoy_tap_record(record: dict, *, node_label: str = "envoy") -> list[dict]:
    """Parse an Envoy Socket Tap JSON object into Control Plane runtime flow dicts."""
    trace = record.get("socket_buffered_trace") or record
    conn = trace.get("connection") or {}
    local_addr = ((conn.get("local_address") or {}).get("socket_address") or {})
    remote_addr = ((conn.get("remote_address") or {}).get("socket_address") or {})
    src_ip = str(local_addr.get("address") or "envoy-pod")
    dst_ip = str(remote_addr.get("address") or "")
    dst_port = int(remote_addr.get("port_value") or 443)

    flows: list[dict] = []
    for ev in trace.get("events") or []:
        for direction in ("write", "read"):
            chunk = (ev.get(direction) or {}).get("data") or {}
            raw: bytes | None = None
            if "as_bytes" in chunk and isinstance(chunk["as_bytes"], str):
                try:
                    raw = base64.b64decode(chunk["as_bytes"])
                except Exception:  # noqa: BLE001
                    raw = None
            elif "as_hex" in chunk and isinstance(chunk["as_hex"], str):
                try:
                    raw = bytes.fromhex(chunk["as_hex"])
                except Exception:  # noqa: BLE001
                    raw = None
            if not raw or len(raw) < 10 or raw[0] != 0x16 or raw[5] not in (0x01, 0x02):
                continue
            try:
                parsed = parse_tls_handshake(raw)
            except TLSParseError:
                continue
            host = parsed.get("sni") or dst_ip
            if not host:
                continue
            flows.append({
                "src_workload": f"{node_label}/{src_ip}",
                "dst_host": host,
                "dst_port": dst_port,
                "sni": parsed.get("sni") or host,
                "tls_version": parsed["tls_version"],
                "negotiated_group": parsed.get("negotiated_group") or (
                    parsed["supported_groups"][0] if parsed.get("supported_groups") else "X25519"
                ),
                "cipher": parsed.get("selected_cipher") or (
                    parsed["ciphers"][0] if parsed.get("ciphers") else "TLS_AES_128_GCM_SHA256"
                ),
                "handshake_hex": raw[: int(parsed["record_bytes"])].hex(),
                "record_bytes": parsed["record_bytes"],
            })
    return flows


def post_flows(endpoint: str, flows: list[dict], *, api_key: str = "", node_label: str = "sensor") -> bool:
    if not flows:
        return True
    url = endpoint.rstrip("/") + "/api/v1/runtime/flows"
    body = json.dumps({"flows": flows}).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Actor-Type": "sensor",
        "X-Actor-Name": f"shadow-sensor/{node_label}",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return 200 <= getattr(resp, "status", 200) < 300
    except Exception as exc:  # noqa: BLE001
        print(f"[pqc-shadow-sensor] export failed ({url}): {exc}", file=sys.stderr, flush=True)
        return False


def run_envoy_tap_file(path: str, endpoint: str, *, api_key: str = "", node_label: str = "envoy") -> int:
    """Ingest a JSON or JSONL Envoy Socket Tap capture file and post parsed TLS flows."""
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    flows: list[dict] = []
    text = raw.strip()
    if not text:
        return 0
    if text.startswith("{") or text.startswith("["):
        try:
            loaded = json.loads(text)
            records = loaded if isinstance(loaded, list) else [loaded]
            for rec in records:
                flows.extend(parse_envoy_tap_record(rec, node_label=node_label))
        except json.JSONDecodeError:
            for line in text.splitlines():
                if line.strip():
                    flows.extend(parse_envoy_tap_record(json.loads(line), node_label=node_label))
    if flows:
        post_flows(endpoint, flows, api_key=api_key, node_label=node_label)
    return len(flows)


def run_af_packet_loop(
    endpoint: str,
    *,
    interface: str = "",
    api_key: str = "",
    node_label: str = "node",
    flush_seconds: float = 10.0,
) -> None:
    """Passively sniff live Ethernet frames on Linux (`AF_PACKET`, `ETH_P_ALL`) and batch TLS Hellos."""
    if not hasattr(socket, "AF_PACKET"):
        raise RuntimeError("AF_PACKET passive capture requires Linux (use --mode envoy-tap on macOS/Windows).")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    if interface:
        sock.bind((interface, 0))
    sock.settimeout(1.0)
    print(
        f"[pqc-shadow-sensor] live AF_PACKET capture active on node={node_label} "
        f"iface={interface or 'ALL'} -> {endpoint}",
        flush=True,
    )
    batch: dict[tuple, dict] = {}
    last_flush = time.monotonic()
    try:
        while True:
            try:
                frame, _addr = sock.recvfrom(65535)
                flow = extract_tls_from_ethernet_frame(frame, node_label=node_label)
                if flow:
                    dedup_key = (
                        flow["src_workload"], flow["dst_host"], flow["dst_port"],
                        flow["tls_version"], flow["negotiated_group"], flow["cipher"],
                    )
                    batch[dedup_key] = flow
            except TimeoutError:
                pass
            now = time.monotonic()
            if batch and (now - last_flush >= flush_seconds or len(batch) >= 50):
                post_flows(endpoint, list(batch.values()), api_key=api_key, node_label=node_label)
                batch.clear()
                last_flush = now
    finally:
        sock.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="PQC Passive Runtime Shadow-Crypto Collector")
    p.add_argument("--mode", choices=("af-packet", "envoy-tap"), default="af-packet")
    p.add_argument("--endpoint", default=os.environ.get("PQC_CONTROL_PLANE_URL", "http://pqc-control-plane:8080"))
    p.add_argument("--interface", default=os.environ.get("PQC_SENSOR_INTERFACE", ""))
    p.add_argument("--input", default="-", help="Envoy Tap JSON/JSONL file path or '-' for stdin")
    p.add_argument("--node", default=os.environ.get("NODE_NAME", socket.gethostname()))
    p.add_argument("--flush-seconds", type=float, default=10.0)
    args = p.parse_args(argv)
    api_key = os.environ.get("PQC_WEB_API_KEY", "").strip()

    if args.mode == "envoy-tap":
        n = run_envoy_tap_file(args.input, args.endpoint, api_key=api_key, node_label=args.node)
        print(f"[pqc-shadow-sensor] exported {n} TLS handshake flow(s) from Envoy Tap.", flush=True)
        return 0

    run_af_packet_loop(
        args.endpoint, interface=args.interface, api_key=api_key,
        node_label=args.node, flush_seconds=args.flush_seconds,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
