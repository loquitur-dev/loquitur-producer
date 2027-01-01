"""The external signing port: the request out, the response in.

The producer holds no private key. It builds the bytes an issuer signs and accepts a signature after
public-key checks only: format, range, low-S, and verification against the public key.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

from loquitur.schemas import (
    SIGNATURE_ALGORITHM,
    SIGNING_PAYLOAD_ID,
    SIGNING_PAYLOAD_VERSION,
    canonicalize_registry_entry_signing_payload,
)

from .entry import check_entry
from .errors import Refusal

REQUEST_SCHEMA = "loquitur.produce.signing_request.v1"
RESPONSE_SCHEMA = "loquitur.produce.signature_response.v1"
# The members a signature response may carry: the schema label and the key id, exactly one of the two signature
# forms, and optionally the digest the signer signed and the public key (README, "The signature response").
RESPONSE_MEMBERS = frozenset(
    {"response_schema", "key_id", "signature_hex", "signature_der_hex", "digest_hex", "public_key_hex"}
)
KEY_TYPE = "secp256k1"
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SIG_HEX = re.compile(r"[0-9a-f]{128}")
_PUB_HEX = re.compile(r"04[0-9a-f]{128}")
_PREVIEW = (
    "issuer_id",
    "registry_entry_id",
    "receipt_id",
    "asset_type",
    "workflow",
    "verdict",
    "reason_codes",
    "policy_id",
    "policy_version",
    "manifest_hash",
    "receipt_hash",
    "issued_at",
)


def signing_message(entry: Mapping[str, Any]) -> bytes:
    """``prefix || JCS(envelope)``, exactly as ``loquitur-schemas`` builds it."""

    return bytes(canonicalize_registry_entry_signing_payload(entry))


def build_request(entry: Mapping[str, Any]) -> dict[str, Any]:
    message = signing_message(entry)
    return {
        "request_schema": REQUEST_SCHEMA,
        "algorithm": SIGNATURE_ALGORITHM,
        "key_type": KEY_TYPE,
        "key_id": entry["issuer_key_id"],
        "message_hex": message.hex(),
        "digest_hex": hashlib.sha256(message).hexdigest(),
        "preview": {k: entry[k] for k in _PREVIEW},
        "notice": (
            "Signing publishes a commitment that cannot be withdrawn. The key must be authorized in a trust "
            "registry the verifier holds; the producer cannot check that."
        ),
    }


def _der_to_rs(der: bytes) -> tuple[int, int]:
    try:
        return asym_utils.decode_dss_signature(der)
    except ValueError as exc:
        raise Refusal("signature_der", f"the DER signature is malformed: {exc}") from exc


def accept_signature(
    entry: Mapping[str, Any],
    request: Mapping[str, Any],
    response: Mapping[str, Any],
    *,
    public_key_hex: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Return the signed entry and the notes made on the way, or refuse."""

    notes: list[str] = []
    if response.get("response_schema") != RESPONSE_SCHEMA:
        raise Refusal("signature_response_schema", f"the signature response must be labelled {RESPONSE_SCHEMA}")
    unknown = sorted(set(response) - RESPONSE_MEMBERS)
    if unknown:
        raise Refusal("signature_response_member", f"the signature response has members it may not carry: {unknown}")
    if response.get("key_id") != request["key_id"] or request["key_id"] != entry["issuer_key_id"]:
        raise Refusal("signature_key_id", "the response key_id must equal the entry's issuer_key_id")
    digest = hashlib.sha256(signing_message(entry)).digest()
    if request["digest_hex"] != digest.hex():
        raise Refusal("signature_request_stale", "the request does not match the unsigned entry")
    # Presence decides, not the value: a member written as null is present, and null is none of the values it may have.
    if "digest_hex" in response and response["digest_hex"] != digest.hex():
        raise Refusal("signature_digest", "the signer echoed another digest than the one requested")
    sig_hex, der_hex = response.get("signature_hex"), response.get("signature_der_hex")
    if ("signature_hex" in response) == ("signature_der_hex" in response):
        raise Refusal("signature_form", "exactly one of signature_hex and signature_der_hex is required")
    if "signature_der_hex" in response:
        if not isinstance(der_hex, str) or re.fullmatch(r"(?:[0-9a-f]{2})+", der_hex) is None:
            raise Refusal("signature_der", "signature_der_hex must be lowercase hexadecimal")
        r, s = _der_to_rs(bytes.fromhex(der_hex))
        notes.append("converted a DER signature to compact form")
    else:
        if not isinstance(sig_hex, str) or _SIG_HEX.fullmatch(sig_hex) is None:
            raise Refusal("signature_form", "signature_hex must be 128 lowercase hexadecimal characters")
        r, s = int(sig_hex[:64], 16), int(sig_hex[64:], 16)
    if not (1 <= r < N and 1 <= s < N):
        raise Refusal("signature_range", "r and s must be in [1, n-1]")
    if s > N // 2:
        s = N - s
        notes.append("normalized a high-S signature to low-S")
    compact = f"{r:064x}{s:064x}"
    carried = response.get("public_key_hex")
    if "public_key_hex" in response and carried is None:
        raise Refusal("public_key_form", "public_key_hex is null in the response: leave it out when there is no key")
    if carried is not None and public_key_hex is not None and carried != public_key_hex:
        raise Refusal("public_key_conflict", "the response carries another public key than the one given")
    pub = public_key_hex if public_key_hex is not None else carried
    if pub is None:
        raise Refusal("signature_unverifiable", "no public key is known, so the signature cannot be verified")
    _verify(digest, r, s, pub)
    notes.append("signature verified against the public key")
    signed = dict(entry)
    signed["signature"] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": entry["issuer_key_id"],
        "payload_id": SIGNING_PAYLOAD_ID,
        "payload_version": SIGNING_PAYLOAD_VERSION,
        "signature": compact,
    }
    check_entry(signed)
    return signed, notes


def _verify(digest: bytes, r: int, s: int, public_key_hex: object) -> None:
    if not isinstance(public_key_hex, str) or _PUB_HEX.fullmatch(public_key_hex) is None:
        raise Refusal("public_key_form", "the public key must be 04 and 128 lowercase hexadecimal characters")
    x, y = int(public_key_hex[2:66], 16), int(public_key_hex[66:], 16)
    if x >= P or y >= P:
        raise Refusal("public_key_range", "a coordinate is not below the field prime")
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(public_key_hex))
    except ValueError as exc:
        raise Refusal("public_key_point", "the public key is not a point on secp256k1") from exc
    try:
        key.verify(asym_utils.encode_dss_signature(r, s), digest, ec.ECDSA(asym_utils.Prehashed(hashes.SHA256())))
    except InvalidSignature as exc:
        raise Refusal(
            "signature_invalid", "the signature does not verify over the signing digest with this key"
        ) from exc
