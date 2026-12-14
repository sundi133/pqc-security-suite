"""Envelope encryption (`pqc-vault-v1`) for Managed Crypto-Agility Keyrings at Rest.

When `PQC_MASTER_KEY` is configured (recommended for all production / VPC deployments),
all ML-KEM & X25519 private keyrings are encrypted with AES-256-GCM using an HKDF-SHA256
derived Key Encryption Key (KEK) bound to the policy name as AAD before persisting to SQLite.

Supports optional external KMS key-wrapping (`PQC_KMS_BACKEND=aws` via boto3 KMS Encrypt/Decrypt)
with transparent fallback to local HKDF master-key wrapping, and reads legacy plaintext keyrings
cleanly so existing deployments upgrade with zero downtime.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VAULT_FORMAT = "pqc-vault-v1"


def _derive_kek(master_secret: str) -> tuple[bytes, str]:
    raw = master_secret.encode("utf-8")
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"pqc-security-suite-keyring-vault-v1",
        info=b"agility-keyring-aes256gcm-kek",
    ).derive(raw)
    kek_id = "kek-" + hashlib.sha256(kek).hexdigest()[:12]
    return kek, kek_id


def vault_enabled() -> bool:
    return bool(os.environ.get("PQC_MASTER_KEY", "").strip() or os.environ.get("PQC_KMS_KEY_ID", "").strip())


def seal_keyring(policy_name: str, keyring: dict) -> str:
    """Serialize (and envelope-encrypt when PQC_MASTER_KEY / KMS is configured) a policy keyring."""
    master = os.environ.get("PQC_MASTER_KEY", "").strip()
    kms_key_id = os.environ.get("PQC_KMS_KEY_ID", "").strip()
    plaintext = json.dumps(keyring, sort_keys=True).encode("utf-8")
    aad = f"{VAULT_FORMAT}:{policy_name}".encode("utf-8")

    if kms_key_id and os.environ.get("PQC_KMS_BACKEND", "").lower() == "aws":
        import boto3  # optional cloud dependency

        kms = boto3.client("kms")
        dek_resp = kms.generate_data_key(KeyId=kms_key_id, KeySpec="AES_256")
        nonce = os.urandom(12)
        ct = AESGCM(dek_resp["Plaintext"]).encrypt(nonce, plaintext, aad)
        envelope = {
            "format": VAULT_FORMAT,
            "backend": "aws-kms",
            "kek_id": kms_key_id,
            "wrapped_dek": base64.b64encode(dek_resp["CiphertextBlob"]).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ct).decode("ascii"),
            "key_ids": list(keyring.keys()),
        }
        return json.dumps(envelope, sort_keys=True)

    if master:
        kek, kek_id = _derive_kek(master)
        nonce = os.urandom(12)
        ct = AESGCM(kek).encrypt(nonce, plaintext, aad)
        envelope = {
            "format": VAULT_FORMAT,
            "backend": "local-master-key",
            "kek_id": kek_id,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ct).decode("ascii"),
            "key_ids": list(keyring.keys()),
        }
        return json.dumps(envelope, sort_keys=True)

    # Local dev / unconfigured fallback (marked unencrypted in policy metadata)
    return json.dumps(keyring)


def inspect_keyring_blob(blob_json: str) -> tuple[bool, list[str], str]:
    """Return (encrypted, key_ids, backend) without decrypting private keys."""
    try:
        obj = json.loads(blob_json or "{}")
    except Exception:  # noqa: BLE001
        return False, [], "invalid"
    if isinstance(obj, dict) and obj.get("format") == VAULT_FORMAT:
        return True, list(obj.get("key_ids") or []), str(obj.get("backend") or "local-master-key")
    if isinstance(obj, dict):
        return False, list(obj.keys()), "plaintext"
    return False, [], "plaintext"


def open_keyring(policy_name: str, blob_json: str) -> dict:
    """Decrypt a `pqc-vault-v1` keyring envelope (or transparently read legacy plaintext)."""
    obj = json.loads(blob_json or "{}")
    if not isinstance(obj, dict):
        raise ValueError("Corrupted keyring payload.")
    if obj.get("format") != VAULT_FORMAT:
        return obj

    aad = f"{VAULT_FORMAT}:{policy_name}".encode("utf-8")
    nonce = base64.b64decode(obj["nonce"])
    ct = base64.b64decode(obj["ct"])
    backend = obj.get("backend", "local-master-key")

    if backend == "aws-kms":
        import boto3

        kms = boto3.client("kms")
        dek = kms.decrypt(CiphertextBlob=base64.b64decode(obj["wrapped_dek"]))["Plaintext"]
        pt = AESGCM(dek).decrypt(nonce, ct, aad)
        return json.loads(pt.decode("utf-8"))

    master = os.environ.get("PQC_MASTER_KEY", "").strip()
    if not master:
        raise ValueError("Encrypted keyring requires PQC_MASTER_KEY environment variable to decrypt.")
    kek, _ = _derive_kek(master)
    pt = AESGCM(kek).decrypt(nonce, ct, aad)
    return json.loads(pt.decode("utf-8"))
