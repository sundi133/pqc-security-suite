import hashlib
import json
import os
import yaml
import oqs
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_LEVEL5_KEMS = {"ML-KEM-1024"}
_HYBRID_SIG_DOMAIN = b"pqc-hybrid-sig-v1:"


def _oqs_sig_name(alg: str) -> str:
    """Map NIST FIPS 205 names (e.g. SLH-DSA-SHA2-128f) to liboqs mechanism names (SLH_DSA_PURE_SHA2_128F)."""
    u = alg.upper()
    if u.startswith("SLH-DSA-"):
        return "SLH_DSA_PURE_" + u.removeprefix("SLH-DSA-").replace("-", "_")
    return alg


class CryptoAgileEngine:
    def __init__(self, policy_path: str = "config/policy.yaml"):
        self.policy_path = policy_path
        self.reload_policy()

    def reload_policy(self):
        with open(self.policy_path, "r") as f:
            self.policy = yaml.safe_load(f)["crypto_policy"]
        self.kem_alg = self.policy["kem_algorithm"]
        self.sig_alg = self.policy["sig_algorithm"]
        self.hybrid = bool(self.policy.get("hybrid_mode", True))

    def _derive_aes_key(
        self,
        pqc_secret: bytes,
        classical_secret: bytes = b"",
        *,
        alg: str = "",
        hybrid: bool = False,
        pqc_ct: bytes = b"",
        ephemeral_x_pk: bytes = b"",
        recipient_x_pk: bytes = b"",
    ) -> bytes:
        """Bound hybrid KEM combiner (X-Wing / NIST SP 800-227 style).

        Binds the shared secrets together with the algorithm identifier, hybrid mode,
        classical public keys (ephemeral + recipient), and a digest of the PQC ciphertext.
        Uses SHA-384 for NIST Level 5 parameter sets (CNSA 2.0) and SHA-256 otherwise.
        """
        hash_alg = hashes.SHA384() if alg in _LEVEL5_KEMS else hashes.SHA256()
        ct_hash = hashlib.sha384(pqc_ct).digest() if alg in _LEVEL5_KEMS else hashlib.sha256(pqc_ct).digest()
        label = b"pqc-hybrid-kem-v2" if hybrid else b"pqc-pure-kem-v2"
        info = b"|".join([
            label,
            alg.encode("ascii"),
            b"1" if hybrid else b"0",
            ephemeral_x_pk,
            recipient_x_pk,
            ct_hash,
        ])
        combined = pqc_secret + classical_secret
        return HKDF(
            algorithm=hash_alg,
            length=32,
            salt=None,
            info=info,
        ).derive(combined)

    @staticmethod
    def _bundle_aad(alg: str, hybrid: bool, ephemeral_x_pk: bytes, extra_aad: bytes | None = None) -> bytes:
        header = json.dumps(
            {"alg": alg, "hybrid": hybrid, "eph_len": len(ephemeral_x_pk)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if extra_aad:
            return header + b"|" + extra_aad
        return header

    def generate_kem_keypair(self) -> dict:
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            pqc_pk = kem.generate_keypair()
            pqc_sk = kem.export_secret_key()

        keys = {"pqc_pk": pqc_pk, "pqc_sk": pqc_sk, "alg": self.kem_alg}
        if self.hybrid:
            x_sk = X25519PrivateKey.generate()
            keys["x25519_sk"] = x_sk.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            )
            keys["x25519_pk"] = x_sk.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        return keys

    def hybrid_encrypt(self, recipient_keys: dict, plaintext: bytes, *, aad: bytes | None = None) -> dict:
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            pqc_ct, pqc_ss = kem.encap_secret(recipient_keys["pqc_pk"])

        classical_ss = b""
        ephemeral_x_pk = b""
        recipient_x_pk = b""
        if self.hybrid:
            if "x25519_pk" not in recipient_keys:
                raise ValueError("Hybrid mode enabled by policy, but recipient keys lack x25519_pk.")
            eph_sk = X25519PrivateKey.generate()
            ephemeral_x_pk = eph_sk.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            recipient_x_pk = recipient_keys["x25519_pk"]
            peer_pk = X25519PublicKey.from_public_bytes(recipient_x_pk)
            classical_ss = eph_sk.exchange(peer_pk)

        aes_key = self._derive_aes_key(
            pqc_ss,
            classical_ss,
            alg=self.kem_alg,
            hybrid=self.hybrid,
            pqc_ct=pqc_ct,
            ephemeral_x_pk=ephemeral_x_pk,
            recipient_x_pk=recipient_x_pk,
        )
        nonce = os.urandom(12)
        full_aad = self._bundle_aad(self.kem_alg, self.hybrid, ephemeral_x_pk, aad)
        ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, full_aad)

        return {
            "alg": self.kem_alg,
            "hybrid": self.hybrid,
            "pqc_ct": pqc_ct,
            "ephemeral_x_pk": ephemeral_x_pk,
            "nonce": nonce,
            "ciphertext": ciphertext,
        }

    def hybrid_decrypt(self, recipient_keys: dict, bundle: dict, *, aad: bytes | None = None) -> bytes:
        bundle_hybrid = bool(bundle.get("hybrid", False))
        if self.hybrid and not bundle_hybrid:
            raise ValueError("Policy enforces hybrid_mode=true; refusing non-hybrid ciphertext downgrade.")

        alg = bundle["alg"]
        with oqs.KeyEncapsulation(alg, recipient_keys["pqc_sk"]) as kem:
            pqc_ss = kem.decap_secret(bundle["pqc_ct"])

        classical_ss = b""
        ephemeral_x_pk = bundle.get("ephemeral_x_pk", b"")
        recipient_x_pk = b""
        if bundle_hybrid:
            if not ephemeral_x_pk:
                raise ValueError("Hybrid ciphertext missing ephemeral_x_pk.")
            x_sk = X25519PrivateKey.from_private_bytes(recipient_keys["x25519_sk"])
            recipient_x_pk = recipient_keys.get("x25519_pk") or x_sk.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            eph_pk = X25519PublicKey.from_public_bytes(ephemeral_x_pk)
            classical_ss = x_sk.exchange(eph_pk)

        aes_key = self._derive_aes_key(
            pqc_ss,
            classical_ss,
            alg=alg,
            hybrid=bundle_hybrid,
            pqc_ct=bundle["pqc_ct"],
            ephemeral_x_pk=ephemeral_x_pk,
            recipient_x_pk=recipient_x_pk,
        )
        full_aad = self._bundle_aad(alg, bundle_hybrid, ephemeral_x_pk, aad)
        return AESGCM(aes_key).decrypt(bundle["nonce"], bundle["ciphertext"], full_aad)

    def generate_sig_keypair(self) -> tuple[bytes, bytes]:
        with oqs.Signature(_oqs_sig_name(self.sig_alg)) as sig:
            pk = sig.generate_keypair()
            sk = sig.export_secret_key()
            return pk, sk

    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        with oqs.Signature(_oqs_sig_name(self.sig_alg), secret_key) as sig:
            return sig.sign(message)

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        with oqs.Signature(_oqs_sig_name(self.sig_alg)) as sig:
            return sig.verify(message, signature, public_key)

    def generate_hybrid_sig_keypair(self) -> dict:
        """Generate a composite PQC + Ed25519 signing keypair for transition dual-signing."""
        pqc_pk, pqc_sk = self.generate_sig_keypair()
        ed_sk = Ed25519PrivateKey.generate()
        return {
            "alg": f"{self.sig_alg}+Ed25519",
            "pqc_alg": self.sig_alg,
            "pqc_pk": pqc_pk,
            "pqc_sk": pqc_sk,
            "ed25519_sk": ed_sk.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            ),
            "ed25519_pk": ed_sk.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
        }

    def hybrid_sign(self, message: bytes, keys: dict) -> dict:
        """Sign with both the configured PQC signature algorithm and Ed25519 over a domain-separated payload."""
        pqc_alg = keys.get("pqc_alg", self.sig_alg)
        domain_msg = _HYBRID_SIG_DOMAIN + pqc_alg.encode("ascii") + b":" + message
        with oqs.Signature(_oqs_sig_name(pqc_alg), keys["pqc_sk"]) as sig:
            pqc_sig = sig.sign(domain_msg)
        ed_sk = Ed25519PrivateKey.from_private_bytes(keys["ed25519_sk"])
        ed_sig = ed_sk.sign(domain_msg)
        return {"alg": f"{pqc_alg}+Ed25519", "pqc_alg": pqc_alg, "pqc_sig": pqc_sig, "ed25519_sig": ed_sig}

    def hybrid_verify(self, message: bytes, sig_bundle: dict, keys: dict) -> bool:
        """Both PQC and Ed25519 signatures must verify (composite AND semantics)."""
        pqc_alg = sig_bundle.get("pqc_alg", self.sig_alg)
        domain_msg = _HYBRID_SIG_DOMAIN + pqc_alg.encode("ascii") + b":" + message
        try:
            with oqs.Signature(_oqs_sig_name(pqc_alg)) as sig:
                if not sig.verify(domain_msg, sig_bundle["pqc_sig"], keys["pqc_pk"]):
                    return False
            Ed25519PublicKey.from_public_bytes(keys["ed25519_pk"]).verify(sig_bundle["ed25519_sig"], domain_msg)
            return True
        except Exception:  # noqa: BLE001
            return False
