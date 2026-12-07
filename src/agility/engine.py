import os
import yaml
import oqs
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoAgileEngine:
    def __init__(self, policy_path: str = "config/policy.yaml"):
        self.policy_path = policy_path
        self.reload_policy()

    def reload_policy(self):
        with open(self.policy_path, "r") as f:
            self.policy = yaml.safe_load(f)["crypto_policy"]
        self.kem_alg = self.policy["kem_algorithm"]
        self.sig_alg = self.policy["sig_algorithm"]
        self.hybrid = self.policy.get("hybrid_mode", True)

    def _derive_aes_key(self, pqc_secret: bytes, classical_secret: bytes = b"") -> bytes:
        combined = pqc_secret + classical_secret
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"pqc-hybrid-aes256-gcm",
        ).derive(combined)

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

    def hybrid_encrypt(self, recipient_keys: dict, plaintext: bytes) -> dict:
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            pqc_ct, pqc_ss = kem.encap_secret(recipient_keys["pqc_pk"])

        classical_ss = b""
        ephemeral_x_pk = b""
        if self.hybrid:
            eph_sk = X25519PrivateKey.generate()
            ephemeral_x_pk = eph_sk.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            peer_pk = X25519PublicKey.from_public_bytes(recipient_keys["x25519_pk"])
            classical_ss = eph_sk.exchange(peer_pk)

        aes_key = self._derive_aes_key(pqc_ss, classical_ss)
        nonce = os.urandom(12)
        ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)

        return {
            "alg": self.kem_alg,
            "hybrid": self.hybrid,
            "pqc_ct": pqc_ct,
            "ephemeral_x_pk": ephemeral_x_pk,
            "nonce": nonce,
            "ciphertext": ciphertext,
        }

    def hybrid_decrypt(self, recipient_keys: dict, bundle: dict) -> bytes:
        with oqs.KeyEncapsulation(bundle["alg"], recipient_keys["pqc_sk"]) as kem:
            pqc_ss = kem.decap_secret(bundle["pqc_ct"])

        classical_ss = b""
        if bundle["hybrid"]:
            x_sk = X25519PrivateKey.from_private_bytes(recipient_keys["x25519_sk"])
            eph_pk = X25519PublicKey.from_public_bytes(bundle["ephemeral_x_pk"])
            classical_ss = x_sk.exchange(eph_pk)

        aes_key = self._derive_aes_key(pqc_ss, classical_ss)
        return AESGCM(aes_key).decrypt(bundle["nonce"], bundle["ciphertext"], None)

    def generate_sig_keypair(self) -> tuple[bytes, bytes]:
        with oqs.Signature(self.sig_alg) as sig:
            pk = sig.generate_keypair()
            sk = sig.export_secret_key()
            return pk, sk

    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        with oqs.Signature(self.sig_alg, secret_key) as sig:
            return sig.sign(message)

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        with oqs.Signature(self.sig_alg) as sig:
            return sig.verify(message, signature, public_key)
