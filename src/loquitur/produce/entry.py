"""The registry entry and the subject reference hash (registry-entry.md sections 3 and 4)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from loquitur.schemas import (
    STATUS_TO_REGISTRY_VERDICT,
    load_reason_codes_catalog,
    status_for_codes,
    validate_instance,
)
from loquitur.schemas.validator import calendar_instant_errors

from .errors import Refusal
from .jsonio import canonical, check_value, non_empty
from .pack import VOCABULARY, Pack
from .verdict import Verdict

SUBJECT_PREFIX = b"LOQUITUR\x00SUBJECT_REF\x00V1\x00"
DISCLOSURE_PROFILES = ("minimal_public", "issuer_controlled_bundle", "partner_authorized_bundle")
_ISSUER_ID = re.compile(r"issuer_[A-Za-z0-9_-]{3,128}")
_SALT = re.compile(r"[0-9a-f]{64}")


def subject_ref_hash(scheme: str, subject_id: str, salt_hex: str) -> str:
    """``sha256:`` + hex SHA-256(P || salt || JCS({"id", "scheme"})). The salt is 32 secret bytes."""

    if _SALT.fullmatch(salt_hex) is None:
        raise Refusal("bad_salt", "the salt must be 64 lowercase hexadecimal characters (32 bytes)")
    if len(set(bytes.fromhex(salt_hex))) == 1:
        raise Refusal("bad_salt", "the salt is one byte repeated: it cannot be 32 random bytes")
    body = canonical({"id": subject_id, "scheme": scheme}, what="subject")
    return "sha256:" + hashlib.sha256(SUBJECT_PREFIX + bytes.fromhex(salt_hex) + body).hexdigest()


def subject_opening(scheme: str, subject_id: str, salt_hex: str) -> dict[str, str]:
    return {"id": subject_id, "salt": salt_hex, "scheme": scheme}


def build_unsigned_entry(
    *,
    pack: Pack,
    workflow: str,
    issuer_id: str,
    issuer_key_id: str,
    disclosure_profile: str,
    registry_entry_id: str,
    receipt_id: str,
    subject_hash: str,
    manifest_digest: str,
    receipt_digest: str,
    verdict: Verdict,
    issued_at: str,
    effective_at: str | None = None,
) -> dict[str, Any]:
    if _ISSUER_ID.fullmatch(issuer_id) is None:
        raise Refusal("bad_issuer_id", "issuer_id must match issuer_ followed by 3 to 128 of A-Z a-z 0-9 _ -")
    if disclosure_profile not in DISCLOSURE_PROFILES:
        raise Refusal("bad_disclosure_profile", f"disclosure profile must be one of {list(DISCLOSURE_PROFILES)}")
    if not non_empty(issuer_key_id):
        raise Refusal("bad_issuer_key_id", "issuer_key_id must not be empty")
    entry: dict[str, Any] = {
        "object_type": "registry_entry",
        "schema_version": "v1",
        "registry_entry_id": registry_entry_id,
        "receipt_id": receipt_id,
        "issuer_id": issuer_id,
        "issuer_key_id": issuer_key_id,
        "asset_type": pack.asset_type,
        "workflow": workflow,
        "subject_ref_hash": subject_hash,
        "manifest_hash": manifest_digest,
        "receipt_hash": receipt_digest,
        "policy_id": pack.policy_id,
        "policy_version": pack.version,
        "reason_code_catalog_version": VOCABULARY,
        "verdict": verdict.verdict,
        "reason_codes": list(verdict.codes),
        "issued_at": issued_at,
        "privacy_classification": "public_commitment",
        "disclosure_profile": disclosure_profile,
    }
    if effective_at is not None:
        entry["effective_at"] = effective_at
    check_entry(entry)
    return entry


def _empty_strings(entry: dict[str, Any]) -> list[str]:
    """The free strings of the entry that hold no code point outside W (registry-link.md section 2)."""

    members = [("issuer_key_id", entry["issuer_key_id"]), ("policy_id", entry["policy_id"])]
    for name, keys in (("signature", ("key_id",)), ("anchor", ("system", "anchor_reference"))):
        block = entry.get(name)
        if block is not None:
            members += [(f"{name}.{key}", block[key]) for key in keys]
    return [name for name, value in members if not non_empty(value)]


def _verdict_follows(entry: dict[str, Any]) -> bool:
    """VG-3 and VG-4 on the entry: the verdict its codes derive, and an info code under a PASS."""

    status = status_for_codes(entry["reason_codes"])
    if status is None or entry["verdict"] != STATUS_TO_REGISTRY_VERDICT[status]:
        return False
    catalog = load_reason_codes_catalog()
    return status != "pass" or any(catalog.get(c).severity == "info" for c in entry["reason_codes"])


def check_entry(entry: dict[str, Any]) -> None:
    """Hold an entry to its whole contract (registry-link.md section 2): the schema, the calendar instants, the free
    strings that may not be empty, and the verdict its reason codes derive."""

    check_value(entry, what="registry entry")
    result = validate_instance("registry_entry", entry)
    if not result.ok or calendar_instant_errors("registry_entry", entry):
        raise Refusal("entry_invalid", "; ".join(f"{e.path}:{e.code}" for e in result.errors) or "calendar instant")
    empty = _empty_strings(entry)
    if empty:
        raise Refusal("entry_invalid", f"made only of whitespace: {', '.join(empty)}")
    if not _verdict_follows(entry):
        raise Refusal("entry_invalid", f"the verdict {entry['verdict']} is not the one the reason codes derive")
