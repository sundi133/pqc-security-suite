#!/usr/bin/env bash
# Local hybrid post-quantum TLS 1.3 interop check.
# Spins up an OpenSSL s_server that only accepts X25519MLKEM768, connects with
# s_client, and FAILS unless the hybrid ML-KEM group was actually negotiated.
set -euo pipefail

PORT="${PQC_INTEROP_PORT:-4433}"
GROUP="${PQC_INTEROP_GROUP:-X25519MLKEM768}"
WORK="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "OpenSSL: $(openssl version)"

openssl req -x509 -newkey ed25519 -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
  -days 1 -nodes -subj "/CN=localhost" 2>/dev/null

# -www: answer with a status page instead of reading stdin. Without it, s_server
# sees EOF on stdin in non-interactive shells (Docker, CI) and exits immediately.
openssl s_server -cert "$WORK/cert.pem" -key "$WORK/key.pem" -accept "$PORT" \
  -groups "$GROUP" -tls1_3 -www </dev/null >"$WORK/server.log" 2>&1 &
SERVER_PID=$!

# Wait (up to ~5s) for the server to start listening instead of a blind sleep.
for _ in $(seq 1 50); do
  grep -q "ACCEPT" "$WORK/server.log" 2>/dev/null && break
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "FAIL: s_server exited early:" >&2
    cat "$WORK/server.log" >&2
    exit 1
  fi
  sleep 0.1
done

OUT="$(echo Q | timeout 10 openssl s_client -connect "127.0.0.1:$PORT" \
  -groups "$GROUP" -tls1_3 2>&1 || true)"

echo "$OUT" | grep -E "Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key|Cipher is|^Protocol" || true

if echo "$OUT" | grep -Eq "(Negotiated TLS1\.3 group|Temp Key):[[:space:]]*${GROUP}"; then
  echo "PASS: Hybrid TLS 1.3 handshake negotiated ${GROUP}."
else
  echo "FAIL: ${GROUP} was not negotiated. Full client output:" >&2
  echo "$OUT" >&2
  exit 1
fi
