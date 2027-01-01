"""How the values of a claim agree, how sources are compared and how the predecessor is compared (profile format,
sections 10.4, 11.5 and 11.13). Synthetic inputs, mutated from the fixtures."""

from __future__ import annotations

import copy
import json
import random
from pathlib import Path
from typing import Any

import pytest

from loquitur.produce import rules
from loquitur.produce.errors import Refusal
from loquitur.produce.pack import Pack, load_pack
from loquitur.produce.summaries import build_verification

FIX = Path(__file__).parent / "fixtures"
VR, TE = "documents/valuation_report.pdf", "documents/title_extract.pdf"


@pytest.fixture(scope="module")
def fund() -> Pack:
    return load_pack(FIX / "fund_nav" / "policy-pack.json")


@pytest.fixture(scope="module")
def prop() -> Pack:
    return load_pack(FIX / "property" / "policy-pack.json")


def _load(asset: str, name: str) -> dict[str, Any]:
    return json.loads((FIX / asset / f"{name}.canonical_input.json").read_text(encoding="utf-8"))


def _set(ci: dict[str, Any], claim: str, value: str) -> None:
    ci["claims"][claim]["value"] = value
    for entry in ci["claims"][claim]["support"]:
        entry["found"] = value


def _rule(ev: rules.Evaluation, rule_id: str) -> tuple[str, list[str]]:
    return next((r.result, r.codes) for r in ev.rules if r.rule_id == rule_id)


# --- agreement follows the declared value type ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "value_type,a,b,agree",
    [
        ("decimal", "12.10", "12.1", True),
        ("decimal", "1200.5", "1200.55", True),
        ("decimal", "1200.5", "1200.56", False),
        ("string", "12.10", "12.1", False),
        ("string", "0012345", "12345", False),
        ("string", "12345", "12345", True),
        ("integer_string", "7500", "7500.4", False),
        ("integer_string", "7500", "7500.0", False),
        ("enum", "yes", "yes", True),
        ("date", "2026-09-30", "2026-09-30", True),
        ("currency", "EUR", "eur", False),
    ],
)
def test_values_agree_by_their_declared_type(value_type: str, a: str, b: str, agree: bool) -> None:
    assert rules.values_agree({"value_type": value_type}, a, b) is agree
    assert rules.values_agree({"value_type": value_type}, b, a) is agree
    assert rules.differs({"value_type": value_type}, a, b) is not agree


@pytest.mark.parametrize("found", ["12.1", "12.100", "12.10 "])
def test_a_numeric_looking_reference_is_compared_by_bytes(prop: Pack, found: str) -> None:
    ci = _load("property", "p1")
    _set(ci, "property_ref", "12.10")
    assert rules.evaluate(copy.deepcopy(ci), prop).claim_levels["property_ref"] == "consistent"
    ci["claims"]["property_ref"]["support"][0]["found"] = found
    ev = rules.evaluate(ci, prop)
    assert ev.claim_levels["property_ref"] == "located"
    assert [g["claim_type"] for g in ev.conflict_groups] == ["property_ref"]


def test_an_identifier_with_leading_zeros_is_another_identifier(fund: Pack) -> None:
    ci = _load("fund_nav", "e1")
    _set(ci, "share_class_id", "0012345")
    ci["claims"]["share_class_id"]["support"][0]["found"] = "12345"
    ev = rules.evaluate(ci, fund)
    assert ev.claim_levels["share_class_id"] == "asserted"
    assert "UNSUPPORTED_KEY_CLAIM" in ev.codes


def test_an_integer_string_is_not_supported_by_a_decimal_that_rounds_to_it(prop: Pack) -> None:
    ci = _load("property", "p1")
    for entry in ci["claims"]["occupancy_bps"]["support"]:
        entry["found"] = entry["found"] + ".4"
    assert rules.evaluate(ci, prop).claim_levels["occupancy_bps"] == "asserted"


# --- sources are compared in pairs, whatever their order ---------------------------------------------------------


def _outcome(ev: rules.Evaluation) -> Any:
    return (
        [(r.rule_id, r.result, r.codes) for r in ev.rules],
        ev.claim_levels,
        ev.conflict_groups,
        sorted(ev.codes),
    )


@pytest.mark.parametrize(
    "entries,conflict",
    [
        ([(VR, "1200.50"), (VR, "900.00"), (TE, "1200.50")], True),
        ([(VR, "1200.50"), (VR, "1200.5"), (TE, "1200.50")], False),
        ([(VR, "1200.50"), (VR, "900.00")], False),  # two values in one document: not sources in different documents
        ([(VR, "1200.50"), (TE, "1200.50"), (TE, "1200.55"), (VR, "1200.6")], True),
    ],
)
def test_source_conflicts_do_not_depend_on_the_order_of_the_entries(
    prop: Pack, entries: list[tuple[str, str]], conflict: bool
) -> None:
    rng = random.Random(7)
    seen = []
    for _ in range(12):
        order = list(entries)
        rng.shuffle(order)
        ci = _load("property", "p1")
        ci["claims"]["area_sqm"]["support"] = [
            {"document": d, "locator": f"p.{i + 1}", "found": f} for i, (d, f) in enumerate(order)
        ]
        ev = rules.evaluate(ci, prop)
        assert ("area_sqm" in {g["claim_type"] for g in ev.conflict_groups}) is conflict
        seen.append(_outcome(ev))
    assert all(s == seen[0] for s in seen)


def test_shuffling_every_support_list_changes_nothing(prop: Pack, fund: Pack) -> None:
    rng = random.Random(11)
    for asset, name, pack in (("property", "p1", prop), ("property", "p2", prop), ("fund_nav", "e2", fund)):
        base = _load(asset, name)
        want = _outcome(rules.evaluate(copy.deepcopy(base), pack))
        for _ in range(8):
            ci = copy.deepcopy(base)
            for claim in ci["claims"].values():
                rng.shuffle(claim["support"])
            assert _outcome(rules.evaluate(ci, pack)) == want, (asset, name)


# --- a reconciliation that fails keeps its claims from consistent -------------------------------------------------


def test_a_failed_reconciliation_puts_its_claims_in_the_conflicts(fund: Pack) -> None:
    ci = _load("fund_nav", "e1")
    register = "documents/unit_register.pdf"
    ci["documents"][register] = {"class": "unit_register_extract", "as_of": "2026-08-31"}
    ci["claims"]["units_outstanding"]["support"].append(
        {"document": register, "locator": "p.1, total", "found": ci["claims"]["units_outstanding"]["value"]}
    )
    agreeing = rules.evaluate(copy.deepcopy(ci), fund)
    assert _rule(agreeing, "FN-007") == ("pass", [])
    assert agreeing.claim_levels["units_outstanding"] == "consistent"
    _set(ci, "net_assets_total", "9999999.00")
    ev = rules.evaluate(ci, fund)
    assert _rule(ev, "FN-007") == ("review", ["NEEDS_REVIEW"])
    assert _rule(ev, "FN-006")[0] == "pass"  # the two sources of the units still agree
    for claim in ("nav_per_unit", "units_outstanding", "net_assets_total"):
        assert ev.claim_levels[claim] == "located", claim


# --- comparisons with the predecessor: changed, unchanged or not evaluable --------------------------------------


def _contexts(ev: rules.Evaluation, code: str) -> list[str]:
    return [c.subject for c in ev.contexts if c.code == code]


@pytest.mark.parametrize("value", [None, "", "   ", "n/a", "9,6450"])
def test_a_predecessor_nav_that_is_missing_or_unreadable_is_not_evaluable(fund: Pack, value: str | None) -> None:
    ci = _load("fund_nav", "e2")
    if value is None:
        del ci["predecessor"]["claims"]["nav_per_unit"]
    else:
        ci["predecessor"]["claims"]["nav_per_unit"] = value
    ev = rules.evaluate(ci, fund)
    result, codes = _rule(ev, "FN-011")
    assert result == "review" and "NEEDS_REVIEW" in codes
    assert ev.material_change is not False
    assert any("nav_per_unit" in s for s in _contexts(ev, "NEEDS_REVIEW"))
    assert "nav_per_unit" not in ev.fields_changed


@pytest.mark.parametrize(
    "asset,name,rule,claim",
    [
        ("fund_nav", "e2", "FN-011", "nav_per_unit"),
        ("fund_nav", "e2", "FN-011", "units_outstanding"),
        ("property", "p2", "PR-010", "appraised_value"),
    ],
)
def test_a_predecessor_decimal_is_read_only_in_the_form_of_section_10_1(
    fund: Pack, prop: Pack, asset: str, name: str, rule: str, claim: str
) -> None:
    """The input schema does not bound the predecessor's values: 18 integer digits and 12 decimals are read, one more
    of either is not evaluable, also when the number is the current one, and so is a sign the claim does not take."""

    pack = fund if asset == "fund_nav" else prop
    base = _load(asset, name)
    base["predecessor"]["claims"] = {c: v["value"] for c, v in base["claims"].items()}
    for header in ("valuation_date", "reporting_date"):  # the claims state the dates of the predecessor's own header
        base["predecessor"]["claims"].pop(header, None)
    whole, _, frac = base["claims"][claim]["value"].partition(".")

    def outcome(value: str) -> tuple[str, bool | None, list[str]]:
        ci = copy.deepcopy(base)
        ci["predecessor"]["claims"][claim] = value
        ev = rules.evaluate(ci, pack)
        result, codes = _rule(ev, rule)
        assert (result == "review") == ("NEEDS_REVIEW" in codes)
        if result == "review":
            assert any(claim in s for s in _contexts(ev, "NEEDS_REVIEW"))
        return result, ev.material_change, ev.fields_changed

    for value in (f"{whole}.{frac:0<12}", f"{whole:0>18}.{frac:0<12}"):
        assert outcome(value) == ("pass", False, []), value
    for value in (
        f"{whole}.{frac:0<13}",
        f"{whole}.{frac:0<12}1",
        f"{whole:0>19}.{frac:0<12}",
        f"+{whole}.{frac:0<12}",
        f"{whole}.{frac:0<12}\n",
        *([f"-{whole}.{frac:0<12}"] if _nonnegative(pack, claim) else []),
    ):
        assert outcome(value) == ("review", None, []), value


def _nonnegative(pack: Pack, claim: str) -> bool:
    return next(c for c in pack.data["claims"] if c["id"] == claim).get("nonnegative") is True


def test_a_structural_decimal_of_the_predecessor_is_read_in_the_same_form() -> None:
    definition = {"value_type": "decimal"}
    assert rules.parse_predecessor_decimal(definition, "-1." + "0" * 12) == (-(10**12), 12)
    assert rules.parse_predecessor_decimal(definition, "1." + "0" * 13) is None
    assert rules.parse_predecessor_decimal(definition, "1" * 19) is None
    assert rules.parse_predecessor_decimal({**definition, "nonnegative": True}, "-1") is None


def test_a_predecessor_with_only_its_identity_is_never_unchanged(fund: Pack, prop: Pack) -> None:
    for asset, name, pack, identity in (
        ("fund_nav", "e2", fund, "share_class_id"),
        ("property", "p2", prop, "property_ref"),
    ):
        ci = _load(asset, name)
        ci["predecessor"]["claims"] = {identity: ci["claims"][identity]["value"]}
        ev = rules.evaluate(ci, pack)
        material = next(r for r in ev.rules if r.rule_id in ("FN-011", "PR-010"))
        assert (material.result, material.codes) == ("review", ["NEEDS_REVIEW"]), asset
        assert ev.material_change is None and ev.materiality_basis is None
        assert ev.fields_changed == []


def test_the_verification_summary_never_states_an_unknown_change_as_no_change(fund: Pack) -> None:
    def stated(name: str, edit: Any = None) -> Any:
        ci = _load("fund_nav", name)
        if edit is not None:
            edit(ci["predecessor"]["claims"])
        ev = rules.evaluate(ci, fund)
        surface = build_verification(ev, fund, "b", "pass", [])["policy_surface"]
        return surface["material_change_detected"]

    def same(prev: dict[str, Any]) -> None:
        now = _load("fund_nav", "e2")["claims"]
        prev.update({c: now[c]["value"] for c in ("nav_per_unit", "units_outstanding")})

    assert stated("e1") is False  # no predecessor, so no change to detect
    assert stated("e2") is True
    assert stated("e2", same) is False
    assert stated("e2", lambda prev: (same(prev), prev.pop("nav_per_unit"))) is None


def test_a_material_move_and_an_unknown_one_are_both_cited(fund: Pack) -> None:
    ci = _load("fund_nav", "e2")
    ci["predecessor"]["claims"]["nav_per_unit"] = "8.0000"
    del ci["predecessor"]["claims"]["units_outstanding"]
    ev = rules.evaluate(ci, fund)
    result, codes = _rule(ev, "FN-011")
    assert result == "review" and set(codes) == {"MATERIAL_CHANGE_DETECTED", "NEEDS_REVIEW"}
    assert ev.material_change is True and ev.materiality_basis == {
        "claim_type": "nav_per_unit",
        "delta_bps": ev.materiality_basis["delta_bps"],
    }


def test_claims_the_run_before_did_not_require_are_not_compared(prop: Pack) -> None:
    ci = _load("property", "p2")
    prev = ci["predecessor"]["claims"]
    assert ci["claims"]["debt_present"]["value"] == "yes"
    prev["debt_present"] = "no"
    for claim in ("outstanding_debt", "ltv_bps", "debt_as_of"):
        prev.pop(claim, None)
    ev = rules.evaluate(ci, prop)
    assert _rule(ev, "PR-010") == ("warn", ["MATERIAL_CHANGE_DETECTED"])
    assert ev.materiality_basis == {"claim_type": "debt_present"}
    # without the declaration of the run before, the debt claims count as required then: fail closed
    del prev["debt_present"]
    ev = rules.evaluate(ci, prop)
    assert _rule(ev, "PR-010") == ("review", ["NEEDS_REVIEW"])


@pytest.mark.parametrize(
    "asset,name,claim", [("fund_nav", "e2", "valuation_date"), ("property", "p2", "reporting_date")]
)
def test_a_predecessor_that_contradicts_its_own_header_is_refused(
    fund: Pack, prop: Pack, asset: str, name: str, claim: str
) -> None:
    ci = _load(asset, name)
    pack = fund if asset == "fund_nav" else prop
    ci["predecessor"]["claims"][claim] = ci["predecessor"][claim]
    rules.evaluate(copy.deepcopy(ci), pack)  # the same value in both places is accepted
    ci["predecessor"]["claims"][claim] = "2026-01-01"
    with pytest.raises(Refusal, match="input_shape"):
        rules.evaluate(ci, pack)


def test_an_unreadable_valuation_date_that_is_not_the_lineage_date_does_not_break_the_lineage(prop: Pack) -> None:
    ci = _load("property", "p2")
    ci["predecessor"]["valuation_date"] = "2026-02-30"
    ev = rules.evaluate(ci, prop)
    assert ev.lineage_status == "linked"
    assert _rule(ev, "PR-009") == ("review", ["NEEDS_REVIEW"])
    assert any("valuation_date" in s for s in _contexts(ev, "NEEDS_REVIEW"))


def test_an_unreadable_lineage_date_is_broken(fund: Pack) -> None:
    ci = _load("fund_nav", "e2")
    ci["predecessor"]["valuation_date"] = "2026-02-30"
    ev = rules.evaluate(ci, fund)
    assert ev.lineage_status == "broken"
    assert _rule(ev, "FN-010") == ("review", ["NEEDS_REVIEW"])
