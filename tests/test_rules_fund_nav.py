"""The fund_nav rules against the worked examples of the profiles (synthetic data) and mutations."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from support.packs import write_pack

from loquitur.produce import rules
from loquitur.produce.errors import Refusal
from loquitur.produce.pack import load_pack
from loquitur.schemas import STATUS_TO_REGISTRY_VERDICT, status_for_codes

FIX = Path(__file__).parent / "fixtures" / "fund_nav"


@pytest.fixture(scope="module")
def pack():  # type: ignore[no-untyped-def]
    return load_pack(FIX / "policy-pack.json")


def _load(name: str) -> dict[str, Any]:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def _status(codes: set[str]) -> str:
    codes = codes | {"INTEGRITY_OK"}  # the producer adds it after its own recomputation
    return str(status_for_codes(codes))


def test_e1_initial_pass(pack) -> None:  # type: ignore[no-untyped-def]
    ev = rules.evaluate(_load("e1.canonical_input.json"), pack)
    assert ev.codes == {"REQUIRED_CLAIMS_PRESENT", "REQUIRED_EVIDENCE_PRESENT", "FRESHNESS_OK"}
    assert _status(ev.codes) == "pass"
    levels = ev.claim_levels
    assert {c for c, lv in levels.items() if lv == "consistent"} == {
        "nav_per_unit",
        "units_outstanding",
        "net_assets_total",
        "valuation_date",
    }
    assert sum(1 for lv in levels.values() if lv == "located") == 6
    assert [r.rule_id for r in ev.rules] == [f"FN-{i:03d}" for i in range(1, 12)]
    assert {r.rule_id: r.result for r in ev.rules}["FN-010"] == "not_applicable"
    assert ev.lineage_status == "first"
    assert ev.contexts == []


def test_e2_material_change_is_a_warning(pack) -> None:  # type: ignore[no-untyped-def]
    ev = rules.evaluate(_load("e2.canonical_input.json"), pack)
    assert "MATERIAL_CHANGE_DETECTED" in ev.codes
    assert _status(ev.codes) == "warning"
    assert ev.lineage_status == "linked"
    assert ev.materiality_basis == {"claim_type": "nav_per_unit", "delta_bps": 611}
    assert ev.mark_delta_pct == 0.0611
    assert ev.fields_changed == ["nav_per_unit", "net_assets_total"]
    assert STATUS_TO_REGISTRY_VERDICT[_status(ev.codes)] == "WARN"


def test_e3_stale_required_statement_needs_review(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e2.canonical_input.json")
    ci["claims"]["valuation_date"]["value"] = "2026-06-30"
    ci["claims"]["valuation_date"]["support"][0]["found"] = "2026-06-30"
    ci["documents"]["documents/nav_statement_2026_09.pdf"]["as_of"] = "2026-06-30"
    ci["predecessor"]["valuation_date"] = "2026-05-31"
    ev = rules.evaluate(ci, pack)
    assert {"MARK_STALE", "NEEDS_REVIEW"} <= ev.codes
    assert "FRESHNESS_OK" not in ev.codes
    assert _status(ev.codes) == "review"
    assert any(c.code == "NEEDS_REVIEW" for c in ev.contexts)


def test_e4_conflicting_units(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e2.canonical_input.json")
    ci["documents"]["documents/unit_register_2026_09.pdf"] = {"class": "unit_register_extract", "as_of": "2026-09-30"}
    ci["claims"]["units_outstanding"]["support"].append(
        {"document": "documents/unit_register_2026_09.pdf", "locator": "p.1", "found": "990000.0000"}
    )
    ev = rules.evaluate(ci, pack)
    assert "CONFLICTING_EVIDENCE_DETECTED" in ev.codes
    assert ev.claim_levels["units_outstanding"] != "consistent"
    assert _status(ev.codes) == "review"


def test_missing_claim_raises_missing_inputs_and_no_cascade(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e1.canonical_input.json")
    del ci["claims"]["nav_per_unit"]
    ev = rules.evaluate(ci, pack)
    assert {"MISSING_REQUIRED_INPUTS", "MISSING_MARK_FIELDS"} <= ev.codes
    assert "REQUIRED_CLAIMS_PRESENT" not in ev.codes
    assert ev.missing_claims == ["nav_per_unit"]
    assert all(r.rule_id != "FN-007" or r.result == "not_applicable" for r in ev.rules)


def test_missing_required_document_class(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e1.canonical_input.json")
    del ci["documents"]["documents/valuation_policy.pdf"]
    ev = rules.evaluate(ci, pack)
    assert "NEEDS_REVIEW" in ev.codes and "REQUIRED_EVIDENCE_PRESENT" not in ev.codes


def test_reconciliation_failure(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e1.canonical_input.json")
    ci["claims"]["net_assets_total"]["value"] = "9000000.00"
    ci["claims"]["net_assets_total"]["support"][0]["found"] = "9000000.00"
    ev = rules.evaluate(ci, pack)
    assert "NEEDS_REVIEW" in ev.codes


def test_no_authorization_or_integrity_code_from_the_rules(pack) -> None:  # type: ignore[no-untyped-def]
    ev = rules.evaluate(_load("e1.canonical_input.json"), pack)
    assert not any(c.startswith(("AUTHORIZATION_", "INTEGRITY_", "OFFLINE_")) for c in ev.codes)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda ci: ci.update(workflow="other"),
        lambda ci: ci.update(evaluation_clock="2026-02-30T00:00:00Z"),
        lambda ci: ci["claims"].update(surprise={"value": "x"}),
        lambda ci: ci["claims"]["nav_per_unit"].update(value=9.645),
        lambda ci: ci["documents"]["documents/valuation_policy.pdf"].update(**{"class": "nonsense"}),
        lambda ci: ci["subject"].update(scheme="other"),
        lambda ci: ci.pop("predecessor"),
        lambda ci: ci.update(predecessor={"bundle_id": "x"}),
    ],
)
def test_shape_refusals(pack, mutate) -> None:  # type: ignore[no-untyped-def]
    ci = copy.deepcopy(_load("e1.canonical_input.json"))
    mutate(ci)
    with pytest.raises(Refusal):
        rules.evaluate(ci, pack)


def test_agree_uses_the_coarser_place() -> None:
    assert rules.agree("9.6450", "9.645")
    assert rules.agree("9.6450", "9.6451") is False
    assert rules.agree("10.0", "10.04")
    assert rules.agree("abc", "abc") and not rules.agree("abc", "abd")


def test_required_when_makes_the_independent_report_required(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e1.canonical_input.json")
    ci["claims"]["valuation_method_basis"]["value"] = "mark_to_model"
    ci["claims"]["valuation_method_basis"]["support"][0]["found"] = "mark_to_model"
    ev = rules.evaluate(ci, pack)
    assert "independent_valuation_report" in ev.required_classes
    assert "NEEDS_REVIEW" in ev.codes and "REQUIRED_EVIDENCE_PRESENT" not in ev.codes


def test_unparseable_as_of_in_a_required_class_counts_as_stale(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e1.canonical_input.json")
    ci["documents"]["documents/nav_statement_2026_08.pdf"]["as_of"] = "31/08/2026"
    ev = rules.evaluate(ci, pack)
    assert {"MARK_ASOF_UNPARSEABLE", "MARK_STALE", "NEEDS_REVIEW"} <= ev.codes
    assert "FRESHNESS_OK" not in ev.codes


def test_malformed_values_are_refused_but_an_unlisted_method_is_a_finding(pack) -> None:  # type: ignore[no-untyped-def]
    for claim, value in (("nav_per_unit", "9,645"), ("reporting_currency", "eur"), ("valuation_date", "2026-13-01")):
        ci = _load("e1.canonical_input.json")
        ci["claims"][claim]["value"] = value
        with pytest.raises(Refusal, match="input_value_type"):
            rules.evaluate(ci, pack)
    ci = _load("e1.canonical_input.json")
    ci["claims"]["valuation_method_basis"]["value"] = "invented_method"
    ci["claims"]["valuation_method_basis"]["support"][0]["found"] = "invented_method"
    assert "METHOD_BINDING_MISSING" in rules.evaluate(ci, pack).codes


def test_predecessor_on_an_initial_workflow_is_refused(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e1.canonical_input.json")
    ci["predecessor"] = _load("e2.canonical_input.json")["predecessor"]
    with pytest.raises(Refusal, match="input_shape"):
        rules.evaluate(ci, pack)


@pytest.mark.parametrize("claim", ["share_class_id", "valuation_date"])
def test_lineage_raises_no_code_for_a_claim_the_first_rule_reported_missing(pack, claim: str) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e2.canonical_input.json")
    del ci["claims"][claim]  # a missing claim is an absent member
    ev = rules.evaluate(ci, pack)
    by_id = {r.rule_id: r for r in ev.rules}
    assert claim in ev.missing_claims and by_id["FN-001"].result == "review"
    assert (by_id["FN-010"].result, by_id["FN-010"].codes) == ("not_applicable", [])
    assert ev.lineage_status is None


def test_date_coherence_reads_the_documents_when_the_valuation_date_is_missing(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e1.canonical_input.json")
    del ci["claims"]["valuation_date"]
    first = next(iter(ci["documents"]))
    ci["documents"][first]["as_of"] = "2099-01-01"
    ev = rules.evaluate(ci, pack)
    by_id = {r.rule_id: r for r in ev.rules}
    assert (by_id["FN-002"].result, by_id["FN-002"].codes) == ("review", ["NEEDS_REVIEW"])
    # with every document dated before the clock, the rule passes and cites nothing for the missing claim
    ci["documents"][first]["as_of"] = "2026-08-31"
    by_id = {r.rule_id: r for r in rules.evaluate(ci, pack).rules}
    assert (by_id["FN-002"].result, by_id["FN-002"].codes) == ("pass", [])


def test_lineage_states(pack) -> None:  # type: ignore[no-untyped-def]
    def run(mutate: Any) -> str:
        ci = _load("e2.canonical_input.json")
        mutate(ci)
        return rules.evaluate(ci, pack).lineage_status

    assert run(lambda ci: None) == "linked"
    assert run(lambda ci: ci["predecessor"].update(valuation_date="2026-06-30")) == "gap"
    assert run(lambda ci: ci["predecessor"].update(valuation_date="2026-09-30")) == "restated"
    assert run(lambda ci: ci["predecessor"].update(valuation_date="2026-10-31")) == "broken"
    assert run(lambda ci: ci["predecessor"]["claims"].update(share_class_id="other")) == "broken"
    # snapshot_seq is not a lineage condition (removed from the pack's "broken" on 2026-10-20)
    assert run(lambda ci: ci["predecessor"].update(snapshot_seq=7)) == "linked"


RENAMED = {
    "valuation_method_basis": "method_basis",
    "nav_per_unit": "price_per_unit",
    "nav_frequency": "pricing_cadence",
}


def _rename(value: Any) -> Any:
    """Every key and string equal to a claim id of RENAMED, under its new name."""

    if isinstance(value, dict):
        return {RENAMED.get(k, k): _rename(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_rename(v) for v in value]
    return RENAMED.get(value, value) if isinstance(value, str) else value


@pytest.mark.parametrize("name", ["e1.canonical_input.json", "e2.canonical_input.json"])
def test_the_rules_read_the_claims_the_pack_names_by_role(tmp_path: Path, name: str) -> None:
    # A pack that names its method, price and frequency claims otherwise is applied by the same rules: the engine
    # reads `roles`, `reconciliation` and `input_refusal`, not fund_nav names of its own.
    def rename_schema(schema: dict[str, Any]) -> None:
        renamed = _rename(schema)
        schema.clear()
        schema.update(renamed)

    renamed_pack = write_pack(
        tmp_path / "pack" / "policy-pack.json", _rename(_load("policy-pack.json")), edit_schema=rename_schema
    )
    assert load_pack(renamed_pack).data["roles"]["method_claim"] == "method_basis"
    original = rules.evaluate(_load(name), load_pack(FIX / "policy-pack.json"))
    ev = rules.evaluate(_rename(_load(name)), load_pack(renamed_pack))
    assert [(r.rule_id, r.result, r.codes) for r in ev.rules] == [
        (r.rule_id, r.result, r.codes) for r in original.rules
    ]
    assert ev.frequency == original.frequency is not None
    assert ev.claim_levels == {RENAMED.get(c, c): lv for c, lv in original.claim_levels.items()}
    assert ev.materiality_basis == _rename(original.materiality_basis)


@pytest.mark.parametrize(
    "member,value",
    [
        (
            "roles",
            {
                "date_claim": "valuation_date",
                "method_claim": "no_such_claim",
                "frequency_claim": None,
                "lineage_date_claims": ["valuation_date"],
            },
        ),
        (
            "roles",
            {
                "date_claim": "valuation_date",
                "method_claim": "valuation_method_basis",
                "frequency_claim": None,
                "lineage_date_claims": [],
            },
        ),
        ("predecessor_workflows", ["fund_nav_initial"]),
        ("reconciliation", None),
        ("input_refusal", {"code": "input_value_type", "exception_claim": "nav_per_unit", "exception_finding": "x"}),
    ],
)
def test_a_pack_whose_roles_the_rules_cannot_follow_is_refused(tmp_path: Path, member: str, value: Any) -> None:
    data = _load("policy-pack.json")
    data[member] = value
    path = write_pack(tmp_path / "pack" / "policy-pack.json", data)
    with pytest.raises(Refusal, match="pack_malformed"):
        load_pack(path)


@pytest.mark.parametrize("current,previous", [("10234.5", "0.000000000001"), ("9" * 18, "0.0000001")])
def test_a_mark_ratio_the_summary_cannot_state_is_an_input_refusal(pack, current: str, previous: str) -> None:  # type: ignore[no-untyped-def]
    # Legal decimals whose ratio is 2^53 or more: an input the change summary cannot state, not a malformed pack.
    ci = _load("e2.canonical_input.json")
    ci["claims"]["nav_per_unit"]["value"] = current
    for entry in ci["claims"]["nav_per_unit"]["support"]:
        entry["found"] = current
    ci["predecessor"]["claims"]["nav_per_unit"] = previous
    with pytest.raises(Refusal, match="input_value_range"):
        rules.evaluate(ci, pack)


@pytest.mark.parametrize("previous", ["0." + "0" * 27 + "1", "0.00000000000000001", "0." + "0" * 400 + "1"])
def test_a_previous_mark_with_too_many_decimals_is_not_measured(pack, previous: str) -> None:  # type: ignore[no-untyped-def]
    # Not decimals of section 10.1: the move is not evaluable, so no ratio is computed from them.
    ci = _load("e2.canonical_input.json")
    ci["predecessor"]["claims"]["nav_per_unit"] = previous
    ev = rules.evaluate(ci, pack)
    assert ev.mark_delta_pct is None
    assert next(r.result for r in ev.rules if r.rule_id == "FN-011") == "review"


def test_a_large_mark_ratio_below_2_53_is_measured(pack) -> None:  # type: ignore[no-untyped-def]
    ci = _load("e2.canonical_input.json")
    ci["predecessor"]["claims"]["nav_per_unit"] = "0.000000001"
    ev = rules.evaluate(ci, pack)
    assert ev.mark_delta_pct is not None and 1e9 < ev.mark_delta_pct < 2**53
