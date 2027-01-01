"""Test-only signer. Keys exist in memory for the duration of a test and are never written or printed."""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

RESPONSE_SCHEMA = "loquitur.produce.signature_response.v1"
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class TestSigner:
    __test__ = False

    def __init__(self, key_id: str = "test-key-1") -> None:
        self._key = ec.generate_private_key(ec.SECP256K1())
        self.key_id = key_id
        raw = self._key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        self.public_key_hex = raw.hex()

    def rs(self, digest_hex: str) -> tuple[int, int]:
        der = self._key.sign(bytes.fromhex(digest_hex), ec.ECDSA(asym_utils.Prehashed(hashes.SHA256())))
        return asym_utils.decode_dss_signature(der)

    def respond(
        self, request: dict[str, Any], *, form: str = "compact", high_s: bool = False, with_pub: bool = True
    ) -> dict[str, Any]:
        r, s = self.rs(request["digest_hex"])
        if high_s and s <= N // 2:
            s = N - s
        if not high_s and s > N // 2:
            s = N - s
        out: dict[str, Any] = {"response_schema": RESPONSE_SCHEMA, "key_id": self.key_id}
        if form == "compact":
            out["signature_hex"] = f"{r:064x}{s:064x}"
        else:
            out["signature_der_hex"] = asym_utils.encode_dss_signature(r, s).hex()
        if with_pub:
            out["public_key_hex"] = self.public_key_hex
        return out
