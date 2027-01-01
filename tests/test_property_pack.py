"""The released property pack run by the same engine (release 1.0.0-preview.2; synthetic inputs). The rules new in
this release are covered by the rule vectors (tests/test_rule_vectors.py); these tests cover the rules of format v1
as the property pack reads them."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from support import accept
from support.packs import write_pack
from support.signer import TestSigner
from test_acceptance import Produced, ts_dist  # noqa: F401
from test_pipeline import inputs, make_set

from loquitur.produce import pipeline, rules
from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import digest
from loquitur.produce.pack import load_pack

PROP = Path(__file__).parent / "fixtures" / "property"
RELEASE_PACK_DIGEST = "sha256:5ac52265a05cb2d6122231e6f46925b074d8c6b03cd68fdef441c57072188bed"


@pytest.fixture(scope="module")
def pack():  # type: ignore[no-untyped-def]
    return load_pack(PROP / "policy-pack.json")


def _load(name: str) -> dict[str, Any]:
    return json.loads((PROP / f"{name}.canonical_input.json").read_text(encoding="utf-8"))


def test_released_pack_digests_recompute(pack) -> None:  # type: ignore[no-untyped-def]
    assert pack.sha256 == RELEASE_PACK_DIGEST
    assert digest((PROP / "evidence-model.md").read_bytes()) == pack.data["evidence_model_sha256"]


def test_pre_listing_is_a_pass_with_the_expected_codes(pack) -> None:  # type: ignore[no-untyped-def]
    ev = rules.evaluate(_load("p1"), pack)
    assert ev.codes == {"REQUIRED_CLAIMS_PRESENT", "REQUIRED_EVIDENCE_PRESENT", "FRESHNESS_OK"}
    assert [r.rule_id for r in ev.rules] == [f"PR-{i:03d}" for i in range(1, 16)]
    assert ev.claim_levels["area_sqm"] == "consistent"  # an agreeing second source: 1200.50 and 1200.5
    assert ev.lineage_status == "first"


def test_review_with_an_old_rent_roll_is_a_freshness_warning(pack) -> None:  # type: ignore[no-untyped-def]
    ev = rules.evaluate(_load("p2"), pack)
    assert ev.codes == {"REQUIRED_CLAIMS_PRESENT", "REQUIRED_EVIDENCE_PRESENT", "FRESHNESS_WARNING"}
    assert ev.lineage_status == "linked" and ev.material_change is False
    assert ev.materiality_basis is None and ev.materiality_threshold is None  # present only when material


def test_value_move_and_structural_change_are_material(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p2")
    ci["predecessor"]["claims"]["appraised_value"] = "800000.00"  # 1,000,000.00 is +2500 bps over it
    ev = rules.evaluate(ci, pack)
    assert "MATERIAL_CHANGE_DETECTED" in ev.codes
    assert ev.materiality_basis == {"claim_type": "appraised_value", "delta_bps": 2500}
    assert ev.materiality_threshold is not None and ev.materiality_threshold["threshold"] == 500

    ci = _load("p2")
    ci["claims"]["property_use_class"]["value"] = "mixed"
    ci["claims"]["property_use_class"]["support"][0]["found"] = "mixed"
    assert rules.evaluate(ci, pack).materiality_basis == {"claim_type": "property_use_class"}


def _occupancy(before: str, now: str) -> dict[str, Any]:
    ci = _load("p2")
    ci["predecessor"]["claims"]["occupancy_bps"] = before
    ci["claims"]["occupancy_bps"]["value"] = now
    ci["claims"]["occupancy_bps"]["support"][0]["found"] = now
    return ci


@pytest.mark.parametrize(
    ("before", "now", "basis"),
    [
        ("5000", "4400", None),  # 600 points of occupancy against 1000: not material (12% of the predecessor)
        ("5000", "4000", {"claim_type": "occupancy_bps", "delta_points": 1000}),
        ("0", "999", None),  # a property not let: the move is measured like any other
        ("0", "1000", {"claim_type": "occupancy_bps", "delta_points": 1000}),
        ("9200", "0", {"claim_type": "occupancy_bps", "delta_points": 9200}),
    ],
)
def test_occupancy_moves_in_points_of_occupancy(pack, before: str, now: str, basis: Any) -> None:  # type: ignore[no-untyped-def]
    moves = {m["claim"]: m.get("measure") for m in pack.data["material_change"]["moves"]}
    assert moves == {"appraised_value": "bps_of_predecessor", "occupancy_bps": "difference", "ltv_bps": "difference"}
    ev = rules.evaluate(_occupancy(before, now), pack)
    assert ev.materiality_basis == basis
    assert ("MATERIAL_CHANGE_DETECTED" in ev.codes) is (basis is not None)


def test_a_value_move_from_zero_is_material_with_no_ratio(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p2")
    ci["predecessor"]["claims"]["appraised_value"] = "0.00"
    ev = rules.evaluate(ci, pack)
    assert ev.materiality_basis == {"claim_type": "appraised_value", "delta_bps": 0}


def test_an_unknown_move_measure_is_refused(tmp_path: Path) -> None:
    data = json.loads((PROP / "policy-pack.json").read_text(encoding="utf-8"))
    data["material_change"]["moves"][1]["measure"] = "ratio"
    path = write_pack(tmp_path / "pack" / "policy-pack.json", data, asset="property")
    with pytest.raises(Refusal, match="measure"):
        load_pack(path)


def test_area_is_compared_beyond_agreement_not_as_text(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p2")
    ci["predecessor"]["claims"]["area_sqm"] = "1200.5"  # agrees with 1200.50: not a structural change
    assert rules.evaluate(ci, pack).material_change is False
    ci["predecessor"]["claims"]["area_sqm"] = "1100.50"
    assert rules.evaluate(ci, pack).materiality_basis == {"claim_type": "area_sqm"}


def test_occupancy_is_an_integer_string(pack) -> None:  # type: ignore[no-untyped-def]
    for bad in ("92.5", "-5", "9 200", "0920", "00", "10001"):
        ci = _load("p1")
        ci["claims"]["occupancy_bps"]["value"] = bad
        with pytest.raises(Refusal, match="input_value_type"):
            rules.evaluate(ci, pack)


def test_decimal_accepts_leading_zeros_but_integer_string_refuses_them(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p1")
    ci["claims"]["area_sqm"]["value"] = "007.50"
    ci["claims"]["area_sqm"]["support"][0]["found"] = "007.50"
    assert "REQUIRED_CLAIMS_PRESENT" in rules.evaluate(ci, pack).codes


def test_zero_and_the_range_ends_are_accepted(pack) -> None:  # type: ignore[no-untyped-def]
    for good in ("0", "9200", "10000"):
        ci = _load("p1")
        ci["claims"]["occupancy_bps"]["value"] = good
        ci["claims"]["occupancy_bps"]["support"][0]["found"] = good
        assert "REQUIRED_CLAIMS_PRESENT" in rules.evaluate(ci, pack).codes


def test_material_threshold_has_only_the_members_the_pack_lists(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p2")
    ci["predecessor"]["claims"]["appraised_value"] = "800000.00"
    assert set(rules.evaluate(ci, pack).materiality_threshold or {}) == {"metric", "threshold", "unit"}


def test_missing_required_class_example_p3(pack) -> None:  # type: ignore[no-untyped-def]
    ev = rules.evaluate(_load("p3"), pack)
    assert "NEEDS_REVIEW" in ev.codes and "REQUIRED_EVIDENCE_PRESENT" not in ev.codes


def test_predecessor_belongs_to_the_review_workflow_only(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p1")
    ci["predecessor"] = copy.deepcopy(_load("p2")["predecessor"])
    with pytest.raises(Refusal, match="input_shape"):
        rules.evaluate(ci, pack)
    ci = _load("p2")
    ci["predecessor"] = None
    ev = rules.evaluate(ci, pack)
    assert "MISSING_REQUIRED_INPUTS" in ev.codes and "REQUIRED_CLAIMS_PRESENT" not in ev.codes


def test_classes_without_bands_and_the_none_rule_do_not_disturb_freshness(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p1")
    ci["documents"]["documents/compliance.pdf"] = {"class": "compliance_certificate", "as_of": "not a date"}
    ev = rules.evaluate(ci, pack)
    assert "MARK_ASOF_UNPARSEABLE" not in ev.codes and "FRESHNESS_OK" in ev.codes


def _build(tmp_path: Path, name: str, signer: TestSigner | None = None) -> pipeline.BuildResult:
    root = make_set(tmp_path, name, fixtures=PROP)
    return pipeline.build(inputs(root, signer, pack_path=PROP / "policy-pack.json"))


def test_property_bundle_builds_with_the_property_vocabulary(tmp_path: Path) -> None:
    res = _build(tmp_path, "p1")
    assert res.verdict.verdict == "PASS"
    assert res.unsigned_entry["policy_id"] == "loquitur.policy.property"
    assert res.unsigned_entry["asset_type"] == "property" and res.unsigned_entry["workflow"] == "property_pre_listing"
    assert json.loads(res.files["verification_receipt.json"])["policy_pack_sha256"] == RELEASE_PACK_DIGEST


@pytest.mark.acceptance
@pytest.mark.parametrize(
    "name,status,code", [("p1", "OFFLINE_OK", 0), ("p2", "OFFLINE_REVIEW", 2), ("p3", "OFFLINE_REVIEW", 2)]
)
def test_both_verifiers_agree_on_property(tmp_path: Path, ts_dist: Path, name: str, status: str, code: int) -> None:  # noqa: F811
    issuer, root = TestSigner("issuer-key-1"), TestSigner("root-key-1")
    res = _build(tmp_path / "b", name, issuer)
    out = tmp_path / "out"
    pipeline.write_output(res, out)
    request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
    signed, _ = pipeline.accept_signature(res.unsigned_entry, request, issuer.respond(request))
    entry_path = tmp_path / "entry.json"
    entry_path.write_bytes(pipeline.canonical(signed))
    registry, roots = accept.make_trust(issuer, root, signed)
    registry_path, roots_path = tmp_path / "registry.json", tmp_path / "roots.json"
    registry_path.write_text(json.dumps(registry), encoding="utf-8")
    roots_path.write_text(json.dumps(roots), encoding="utf-8")
    args = (out / "bundle", entry_path, registry_path, roots_path)
    py, ts = accept.run_python(*args), accept.run_ts(ts_dist, *args)
    assert py.surface() == ts.surface()
    assert (py.status, py.exit_code) == (status, code), py.raw


@pytest.mark.parametrize("claim", ["property_ref", "reporting_date"])
def test_the_property_lineage_raises_no_code_for_a_claim_reported_missing(pack, claim: str) -> None:  # type: ignore[no-untyped-def]
    # The property model has the fund_nav rule: no rule raises a code for a claim the first rule reported missing,
    # and `broken` is another property or a later predecessor, not a missing value. The lineage date of property is
    # the reporting date; a missing valuation date leaves the lineage to the reporting dates, and cites nothing.
    ci = _load("p2")
    del ci["claims"][claim]  # a missing claim is an absent member
    ev = rules.evaluate(ci, pack)
    results = {r.rule_id: r for r in ev.rules}
    assert results["PR-001"].result == "review"
    assert results["PR-009"].result == "not_applicable" and results["PR-009"].codes == []
    assert ev.lineage_status is None


def test_a_missing_valuation_date_leaves_the_lineage_to_the_reporting_dates(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p2")
    del ci["claims"]["valuation_date"]
    results = {r.rule_id: r for r in rules.evaluate(ci, pack).rules}
    assert results["PR-001"].result == "review"
    assert results["PR-009"].codes == []


def test_the_property_date_rule_reads_the_documents_when_the_valuation_date_is_missing(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("p2")
    del ci["claims"]["valuation_date"]
    ci["documents"]["documents/title_extract.pdf"]["as_of"] = "2099-01-01"
    ev = rules.evaluate(ci, pack)
    pr002 = next(r for r in ev.rules if r.rule_id == "PR-002")
    assert pr002.result == "review" and pr002.codes == ["NEEDS_REVIEW"]
