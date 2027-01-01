"""The verification receipt (verification_receipt.schema.json, document-contracts.md section 8)."""

from __future__ import annotations

from typing import Any

from loquitur.schemas import validate_instance
from loquitur.schemas.validator import calendar_instant_errors

from .errors import Refusal
from .jsonio import check_value
from .pack import VOCABULARY, Pack
from .verdict import Verdict


def build_receipt(
    *, bundle_id: str, pack: Pack, verified_at: str, verdict: Verdict, manifest_digest: str, p1_digest: str
) -> dict[str, Any]:
    """Optional members are omitted, never ``null``; the receipt carries no anchor and no storage."""

    receipt = {
        "object_type": "verification_receipt",
        "schema_version": "v2",
        "bundle_id": bundle_id,
        "asset_type": pack.asset_type,
        "verification_mode": "offline",
        "verified_at": verified_at,
        "policy_id": pack.policy_id,
        "policy_version": pack.major,
        "policy_pack_sha256": pack.sha256,
        "status": verdict.status,
        "reason_codes": list(verdict.codes),
        "manifest_sha256": manifest_digest,
        "p1_sha256": p1_digest,
        "reason_code_vocabulary_version": VOCABULARY,
    }
    check_value(receipt, what="verification receipt")
    result = validate_instance("verification_receipt", receipt)
    if not result.ok or calendar_instant_errors("verification_receipt", receipt):
        raise Refusal("receipt_invalid", "; ".join(f"{e.path}:{e.code}" for e in result.errors) or "calendar instant")
    return receipt
