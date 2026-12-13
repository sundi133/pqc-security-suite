import base64
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from src.agility.engine import CryptoAgileEngine


class VersionedEnvelopeManager:
    """
    Backward-compatible ciphertext envelope manager for data-at-rest migrations.
    - v1 (legacy): RSA-OAEP-SHA256 (read-only / decrypt supported for existing rows/files)
    - v2 (current): Hybrid X25519 + ML-KEM + AES-256-GCM via CryptoAgileEngine with
      authenticated envelope headers (AAD) and multi-key rotation via `keyring`.
    """

    def __init__(
        self,
        engine: CryptoAgileEngine,
        active_key_id: str,
        pqc_keys: dict,
        legacy_rsa_sk=None,
        keyring: dict[str, dict] | None = None,
    ):
        self.engine = engine
        self.active_key_id = active_key_id
        self.pqc_keys = pqc_keys
        self.legacy_rsa_sk = legacy_rsa_sk
        self.keyring: dict[str, dict] = {**(keyring or {}), active_key_id: pqc_keys}

    @staticmethod
    def _header_aad(version: int, key_id: str, alg: str, hybrid: bool) -> bytes:
        return json.dumps(
            {"version": version, "key_id": key_id, "alg": alg, "hybrid": bool(hybrid)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def encrypt_v2(self, plaintext: bytes) -> str:
        aad = self._header_aad(2, self.active_key_id, self.engine.kem_alg, self.engine.hybrid)
        bundle = self.engine.hybrid_encrypt(self.pqc_keys, plaintext, aad=aad)
        envelope = {
            "version": 2,
            "key_id": self.active_key_id,
            "alg": bundle["alg"],
            "hybrid": bundle["hybrid"],
            "pqc_ct": base64.b64encode(bundle["pqc_ct"]).decode("ascii"),
            "ephemeral_x_pk": base64.b64encode(bundle["ephemeral_x_pk"]).decode("ascii"),
            "nonce": base64.b64encode(bundle["nonce"]).decode("ascii"),
            "ciphertext": base64.b64encode(bundle["ciphertext"]).decode("ascii"),
        }
        return json.dumps(envelope)

    def decrypt(self, envelope_json: str) -> bytes:
        env = json.loads(envelope_json)
        version = env.get("version")

        if version == 2:
            key_id = env.get("key_id", self.active_key_id)
            keys = self.keyring.get(key_id)
            if keys is None:
                raise ValueError(f"Unknown key_id in v2 envelope: {key_id!r}")
            bundle = {
                "alg": env["alg"],
                "hybrid": env["hybrid"],
                "pqc_ct": base64.b64decode(env["pqc_ct"]),
                "ephemeral_x_pk": base64.b64decode(env["ephemeral_x_pk"]),
                "nonce": base64.b64decode(env["nonce"]),
                "ciphertext": base64.b64decode(env["ciphertext"]),
            }
            aad = self._header_aad(2, key_id, env["alg"], env["hybrid"])
            return self.engine.hybrid_decrypt(keys, bundle, aad=aad)

        if version == 1:
            if self.legacy_rsa_sk is None:
                raise ValueError("Legacy RSA private key required to decrypt v1 envelope.")
            ct = base64.b64decode(env["ciphertext"])
            return self.legacy_rsa_sk.decrypt(
                ct,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

        raise ValueError(f"Unsupported envelope version: {version}")

    def needs_reencryption(self, envelope_json: str) -> bool:
        env = json.loads(envelope_json)
        return (
            env.get("version", 0) < 2
            or env.get("alg") != self.engine.kem_alg
            or bool(env.get("hybrid", False)) != bool(self.engine.hybrid)
            or env.get("key_id") != self.active_key_id
        )

    def reencrypt_if_needed(self, envelope_json: str) -> tuple[str, bool]:
        if not self.needs_reencryption(envelope_json):
            return envelope_json, False
        plaintext = self.decrypt(envelope_json)
        return self.encrypt_v2(plaintext), True
