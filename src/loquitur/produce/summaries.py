"""The four summaries of a bundle, filled from an evaluation (profiles evidence model, section 7).

Values the producer cannot know stay ``null``: it keeps no state, so what a predecessor block does not
carry (its verdict, its documents) is not invented. Percentages are computed with ``decimal`` and rounded
to one place; a document name never appears in any summary.
"""

from __future__ import annotations

from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any

from loquitur.schemas import load_reason_codes_catalog

from .pack import VOCABULARY, Pack
from .rules import Evaluation

SCHEMA_VERSION = "v2"


def _pct(present: int, total: int) -> float:
    if total == 0:
        return 100.0
    return float((Decimal(present) * 100 / Decimal(total)).quantize(Decimal("0.1"), rounding=ROUND_HALF_EVEN))


def coverage_status(ev: Evaluation, codes: set[str]) -> str:
    catalog = load_reason_codes_catalog()
    severities = {catalog.get(c).severity for c in codes}
    missing_required = [c for c in ev.required_classes if c not in ev.present_classes]
    if missing_required or ev.missing_claims:
        return "incomplete"
    if "review" in severities:
        return "blocked"
    if "warn" in severities:
        return "ready_with_warnings"
    return "ready"


def build_coverage(ev: Evaluation, pack: Pack, bundle_id: str, status: str, codes: set[str]) -> dict[str, Any]:
    present = set(ev.present_classes)
    req, rec = ev.required_classes, ev.recommended_classes
    missing_req = [c for c in req if c not in present]
    missing_rec = [c for c in rec if c not in present]
    verify_ready = not missing_req and not ev.missing_claims
    posture = [
        {
            "document_class": c,
            "required": c in req,
            "recommended": c in rec,
            "present": c in present,
            "stale": c in ev.stale_classes,
            "conflicting": c in ev.conflicting_classes,
        }
        for c in [*req, *rec]
    ]
    return {
        "object_type": "coverage_summary",
        "schema_version": SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "asset_type": pack.asset_type,
        "coverage_status": coverage_status(ev, codes),
        "required_document_classes": req,
        "recommended_document_classes": rec,
        "present_document_classes": sorted(present),
        "missing_required_document_classes": missing_req,
        "missing_recommended_document_classes": missing_rec,
        "stale_document_classes": ev.stale_classes,
        "conflicting_document_classes": ev.conflicting_classes,
        "stale_documents": [],
        "conflicting_source_groups": ev.conflict_groups,
        "coverage": {
            "required_present": len(req) - len(missing_req),
            "required_total": len(req),
            "required_pct": _pct(len(req) - len(missing_req), len(req)),
            "recommended_present": len(rec) - len(missing_rec),
            "recommended_total": len(rec),
            "recommended_pct": _pct(len(rec) - len(missing_rec), len(rec)),
        },
        "readiness": {
            "status": status,
            "publish_ready": status == "pass",
            "verify_ready": verify_ready,
            "blocking_reasons": [],
            "warnings_detail": [],
            "blockers": ev.blockers,
            "warnings": ev.warnings,
        },
        "class_posture": posture,
        "document_classes": [],
    }


def build_lineage(ev: Evaluation, pack: Pack, bundle_id: str, ci: dict[str, Any]) -> dict[str, Any]:
    pred = ci["predecessor"]
    seq = 1 if pred is None else pred["snapshot_seq"] + 1
    return {
        "object_type": "lineage_summary",
        "schema_version": SCHEMA_VERSION,
        "asset_type": pack.asset_type,
        "history_count": seq,
        "latest_bundle_id": bundle_id,
        "latest_snapshot_seq": seq,
        "current_bundle_id": bundle_id,
        "current_snapshot_seq": seq,
        "previous_bundle_id": None if pred is None else pred["bundle_id"],
        "previous_snapshot_seq": None if pred is None else pred["snapshot_seq"],
        "supersedes": None if pred is None else pred["bundle_id"],
        "superseded_by": None,
        "latest_for_asset": True,
        "continuity_status": ev.lineage_status,
        "effective_date_current": ci["claims"].get(pack.data["roles"]["date_claim"], {}).get("value"),
        "effective_date_previous": None if pred is None else pred[pack.data["roles"]["date_claim"]],
    }


def build_change(ev: Evaluation, pack: Pack, bundle_id: str, ci: dict[str, Any], verdict: str) -> dict[str, Any] | None:
    pred = ci["predecessor"]
    if pred is None:
        return None
    return {
        "object_type": "change_summary",
        "schema_version": SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "asset_type": pack.asset_type,
        "current_bundle_id": bundle_id,
        "previous_bundle_id": pred["bundle_id"],
        "snapshot_seq_current": pred["snapshot_seq"] + 1,
        "snapshot_seq_previous": pred["snapshot_seq"],
        "supersedes_bundle_id": pred["bundle_id"],
        "mark_changed": ev.mark_changed,
        "mark_delta_k": None,
        "mark_delta_pct": ev.mark_delta_pct,
        "verdict_changed": None,
        "verdict_previous": None,
        "verdict_current": verdict,
        "evidence_added": [],
        "evidence_removed": [],
        "evidence_count_delta": None,
        "claims_coverage_delta": None,
        "freshness_changes": None,
        "fields_changed": ev.fields_changed,
        "material_change": ev.material_change,
        "materiality_basis": ev.materiality_basis,
        "materiality_threshold": ev.materiality_threshold,
    }


def build_verification(ev: Evaluation, pack: Pack, bundle_id: str, status: str, codes: list[str]) -> dict[str, Any]:
    levels = ev.claim_levels
    scale: list[str] = pack.data["support_levels"]
    by_level = {lv: sum(1 for v in levels.values() if v == lv) for lv in scale}
    conflicted = {g["claim_type"] for g in ev.conflict_groups}
    metrics = sorted(levels.items(), key=lambda kv: (-scale.index(kv[1]), kv[0]))
    total_required = len(ev.required_claims)
    cited_actionable = set(codes)
    contexts = [
        {k: v for k, v in c.__dict__.items() if v is not None} for c in ev.contexts if c.code in cited_actionable
    ]
    # Without a predecessor there is no change to detect (parameter_set_changed is null exactly then); with one, a
    # comparison that could not be made is null, as in the change summary, never "no change".
    material_change = False if ev.parameter_set_changed is None else ev.material_change
    out: dict[str, Any] = {
        "object_type": "verification_summary",
        "schema_version": SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "asset_type": pack.asset_type,
        "status": status,
        "reason_codes": codes,
        "policy_id": pack.policy_id,
        "policy_version": pack.major,
        "policy_pack_sha256": pack.sha256,
        "policy_checks": {
            "evaluation_clock_iso": ev.clock,
            "rules": [{"rule_id": r.rule_id, "name": r.name, "result": r.result, "codes": r.codes} for r in ev.rules],
        },
        "policy_surface": {
            "material_change_detected": material_change,
            "parameter_set": ev.parameter_set,
            "parameter_set_changed": ev.parameter_set_changed,
        },
        "freshness_posture": {
            "status": ev.freshness_status,
            "stale_document_classes": ev.stale_classes,
            "warning_document_classes": ev.warning_classes,
        },
        "required_claims_status": {
            "required_total": total_required,
            "missing_count": len(ev.missing_claims),
            "missing": ev.missing_claims,
        },
        "supported_vs_declared_summary": {
            "supported_count": sum(1 for v in levels.values() if v != "asserted"),
            "declared_only_count": by_level["asserted"],
            "conflicted_count": len(conflicted),
            "by_level": by_level,
        },
        "key_metrics": [{"claim_type": c, "support_status": lv} for c, lv in metrics],
        "warnings": ev.warnings,
        "reason_code_vocabulary_version": VOCABULARY,
        "key_checks": [
            {"check_id": "structure", "status": "pass"},
            {"check_id": "integrity", "status": "pass"},
        ],
    }
    if contexts:
        out["reason_context"] = contexts
    return out
