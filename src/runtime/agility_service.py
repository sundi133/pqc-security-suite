"""Managed Runtime Crypto-Agility Service & Zero-Downtime Re-Encryption Orchestrator.

Instead of hardcoding algorithms in application code, services reference a named
policy (e.g. 'pii-15y', 'payments-cnsa2'). Rotating keys or upgrading from
ML-KEM-768 -> ML-KEM-1024 is an atomic policy operation:
  * New writes immediately use the new active key_id & KEM parameter set.
  * Existing envelopes continue decrypting seamlessly via the versioned keyring.
  * Batch re-encryption upgrades only stale envelopes (v1 legacy RSA, older key_id,
    lower KEM parameter set, or hybrid-mode drift) with zero downtime.
"""
from __future__ import annotations

import base64
import json
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from src.agility.engine import CryptoAgileEngine
from src.agility.envelopes import VersionedEnvelopeManager


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _engine_for(kem_alg: str, hybrid_mode: bool, sig_alg: str = "ML-DSA-65") -> CryptoAgileEngine:
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
        tf.write(
            "crypto_policy:\n"
            f"  hybrid_mode: {str(bool(hybrid_mode)).lower()}\n"
            f'  kem_algorithm: "{kem_alg}"\n'
            f'  sig_algorithm: "{sig_alg}"\n'
            '  symmetric_cipher: "AES-256-GCM"\n'
        )
        path = tf.name
    try:
        return CryptoAgileEngine(path)
    finally:
        Path(path).unlink(missing_ok=True)


def _encode_keys(keys: dict) -> dict:
    return {
        k: (base64.b64encode(v).decode("ascii") if isinstance(v, (bytes, bytearray)) else v)
        for k, v in keys.items()
    }


def _decode_keys(raw: dict) -> dict:
    out = {}
    for k, v in raw.items():
        if k in ("pqc_pk", "pqc_sk", "x25519_pk", "x25519_sk") and isinstance(v, str):
            out[k] = base64.b64decode(v)
        else:
            out[k] = v
    return out


class ManagedAgilityService:
    """Policy-driven hybrid encryption, key rotation, and zero-downtime batch re-encryption."""

    DEFAULT_POLICIES = (
        ("pii-15y", "ML-KEM-768", True, "ML-DSA-65", 90, "Long-lived PII (hybrid X25519 + ML-KEM-768 + AES-256-GCM)"),
        ("payments-cnsa2", "ML-KEM-1024", True, "ML-DSA-87", 60, "CNSA 2.0 Level-5 payments & regulated records (ML-KEM-1024 + SHA-384)"),
    )

    def __init__(self, store):
        self.store = store
        self._seed_defaults()

    def _seed_defaults(self) -> None:
        existing = {p["name"] for p in self.store.list_agility_policies()}
        for name, kem, hybrid, sig, rot, desc in self.DEFAULT_POLICIES:
            if name not in existing:
                self.create_policy(name=name, kem_alg=kem, hybrid_mode=hybrid, sig_alg=sig,
                                   rotation_days=rot, description=desc)

    def create_policy(self, *, name: str, kem_alg: str = "ML-KEM-768", hybrid_mode: bool = True,
                      sig_alg: str = "ML-DSA-65", rotation_days: int = 90, description: str = "") -> dict:
        clean = name.strip().lower().replace(" ", "-")
        if not clean:
            raise ValueError("Policy name is required.")
        engine = _engine_for(kem_alg, hybrid_mode, sig_alg)
        key_id = f"{clean}-v1-{uuid.uuid4().hex[:6]}"
        keys = engine.generate_kem_keypair()
        keyring = {key_id: _encode_keys(keys)}
        return self.store.save_agility_policy(
            name=clean, kem_alg=kem_alg, hybrid_mode=hybrid_mode, sig_alg=sig_alg,
            active_key_id=key_id, rotation_days=int(rotation_days),
            description=description, keyring=keyring, version=1,
        )

    def _manager(self, policy_name: str) -> tuple[dict, VersionedEnvelopeManager]:
        pol = self.store.get_agility_policy(policy_name, include_keyring=True)
        if pol is None:
            raise ValueError(f"Unknown crypto-agility policy: {policy_name!r}")
        engine = _engine_for(pol["kem_alg"], pol["hybrid_mode"], pol["sig_alg"])
        decoded_ring = {kid: _decode_keys(kv) for kid, kv in pol["keyring"].items()}
        active_keys = decoded_ring[pol["active_key_id"]]
        mgr = VersionedEnvelopeManager(engine, pol["active_key_id"], active_keys, keyring=decoded_ring)
        return pol, mgr

    def rotate_policy(self, policy_name: str, *, new_kem_alg: str | None = None,
                      hybrid_mode: bool | None = None) -> dict:
        """Atomically rotate the active key_id (and optionally upgrade KEM algorithm) keeping old keys decryptable."""
        pol = self.store.get_agility_policy(policy_name, include_keyring=True)
        if pol is None:
            raise ValueError(f"Unknown crypto-agility policy: {policy_name!r}")
        kem = new_kem_alg or pol["kem_alg"]
        hyb = pol["hybrid_mode"] if hybrid_mode is None else bool(hybrid_mode)
        next_ver = int(pol["version"]) + 1
        engine = _engine_for(kem, hyb, pol["sig_alg"])
        new_key_id = f"{pol['name']}-v{next_ver}-{uuid.uuid4().hex[:6]}"
        new_keys = engine.generate_kem_keypair()
        ring = dict(pol["keyring"])
        ring[new_key_id] = _encode_keys(new_keys)
        return self.store.save_agility_policy(
            name=pol["name"], kem_alg=kem, hybrid_mode=hyb, sig_alg=pol["sig_alg"],
            active_key_id=new_key_id, rotation_days=pol["rotation_days"],
            description=pol["description"], keyring=ring, version=next_ver,
        )

    def encrypt(self, policy_name: str, plaintext: bytes) -> dict:
        pol, mgr = self._manager(policy_name)
        env_json = mgr.encrypt_v2(plaintext)
        return {
            "policy": pol["name"],
            "active_key_id": pol["active_key_id"],
            "kem_alg": pol["kem_alg"],
            "hybrid_mode": pol["hybrid_mode"],
            "envelope": json.loads(env_json),
            "envelope_json": env_json,
        }

    def decrypt(self, policy_name: str, envelope_json: str) -> dict:
        pol, mgr = self._manager(policy_name)
        pt = mgr.decrypt(envelope_json)
        needs = mgr.needs_reencryption(envelope_json)
        return {
            "policy": pol["name"],
            "plaintext_b64": base64.b64encode(pt).decode("ascii"),
            "plaintext_utf8": pt.decode("utf-8", errors="replace"),
            "needs_reencryption": needs,
        }

    def reencrypt_batch(self, policy_name: str, envelopes: list[str]) -> dict:
        """Zero-downtime background re-encryption of a batch of envelopes to the policy's active key/algorithm."""
        pol, mgr = self._manager(policy_name)
        out_envelopes: list[str] = []
        upgraded = 0
        already_current = 0
        failed = 0
        errors: list[dict] = []
        for idx, raw in enumerate(envelopes):
            env_str = raw if isinstance(raw, str) else json.dumps(raw)
            try:
                new_env, did_upgrade = mgr.reencrypt_if_needed(env_str)
                out_envelopes.append(new_env)
                if did_upgrade:
                    upgraded += 1
                else:
                    already_current += 1
            except Exception as exc:  # noqa: BLE001
                failed += 1
                out_envelopes.append(env_str)
                errors.append({"index": idx, "error": str(exc)})
        job = self.store.record_reencrypt_job(
            policy_name=pol["name"], target_key_id=pol["active_key_id"], target_alg=pol["kem_alg"],
            total=len(envelopes), upgraded=upgraded, already_current=already_current, failed=failed,
        )
        return {
            "job": job,
            "envelopes": [json.loads(e) for e in out_envelopes],
            "envelopes_json": out_envelopes,
            "errors": errors,
        }
