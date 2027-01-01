"""A pack that is not of the shape the rules read is refused with a stable code, never a crash.

The first four cases come from fuzzing (tests/test_fuzz.py): each must end in a refusal, not in an uncaught
TypeError, ValueError, KeyError or AttributeError.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from support.packs import write_pack

from loquitur.produce.errors import Refusal
from loquitur.produce.pack import load_pack

FIX = Path(__file__).parent / "fixtures" / "fund_nav" / "policy-pack.json"


def _write(tmp_path: Path, data: Any) -> Path:
    return write_pack(tmp_path / "pack" / "pack.json", data)


def _base() -> dict[str, Any]:
    return json.loads(FIX.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "path,value",
    [
        (("inventory_exempt", 5), {"a": 1}),
        (("support_levels", 2), None),
        (("material_change", "moves", 1, "parameter"), 0),
        (("document_classes", 1, "freshness", "bands"), -1),
        (("claims",), "x"),
        (("rules", 0, "cites"), []),
        (("parameters", "units_move_bps"), True),
        (("rules", 3, "workflows"), "fund_nav_initial"),
        (("document_classes", 0, "date_rules"), "sometimes"),
        (("document_classes", 0, "date_rules", 0, "op"), "sometimes"),
        (("parameter_sets", 0, "values", "units_move_bps", "value"), -1),
        (("parameter_sets", 0, "id"), "Equity"),
        (("rules", 6, "kind"), "expression"),
        (("claims", 0, "value_type"), "float"),
        (("identity_claim",), "no_such_claim"),
        (("support_levels",), ["asserted", "located"]),
    ],
)
def test_a_malformed_pack_is_refused_not_a_crash(tmp_path: Path, path: tuple[Any, ...], value: object) -> None:
    data = _base()
    node: Any = data
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    with pytest.raises(Refusal) as info:
        load_pack(_write(tmp_path, data))
    assert info.value.code.startswith("pack_")


@pytest.mark.parametrize(
    "member",
    [
        "claims",
        "rules",
        "document_classes",
        "parameters",
        "parameter_sets",
        "verdict_horizon",
        "input_contract",
        "material_change",
        "summaries",
        "evidence_model_sha256",
        "roles",
        "input_refusal",
        "predecessor_workflows",
        "reconciliation",
    ],
)
def test_a_deleted_required_member_is_refused(tmp_path: Path, member: str) -> None:
    data = _base()
    del data[member]
    with pytest.raises(Refusal):
        load_pack(_write(tmp_path, data))


PROPERTY = Path(__file__).parent / "fixtures" / "property" / "policy-pack.json"


DELETE = object()


def _edited(data: dict[str, Any], path: tuple[Any, ...], value: object) -> dict[str, Any]:
    node: Any = data
    for key in path[:-1]:
        node = node[key]
    if value is DELETE:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return data


@pytest.mark.parametrize(
    "path,value",
    [
        (("agreement",), DELETE),
        (("agreement", "decimal"), "exact_equality"),
        (("agreement", "applies_to"), ["source_conflicts"]),
        (("class_precedence",), DELETE),
        (("class_precedence",), "recommended_over_required"),
        (("freshness_rules",), DELETE),
        (("freshness_rules", "ok_requires_banded_document"), False),
        (("freshness_rules", "ok_requires_banded_document"), 1),
        (("value_types",), DELETE),
        (("value_types", "decimal", "leading_zeros"), "refused"),
        (("value_types", "text"), {"pattern": ".*"}),
        (("input_contract", "limits"), DELETE),
        (("input_contract", "limits", "documents"), 0),
        (("input_contract", "limits", "documents"), True),
        (("input_contract", "limits", "pages"), 10),
    ],
)
def test_a_pack_that_states_another_fixed_member_is_refused(
    tmp_path: Path, path: tuple[Any, ...], value: object
) -> None:
    # The format fixes these members and the rules apply only its meaning, so a pack, pinned or not, that states
    # another one is refused instead of being embedded in a bundle under a rule that was not applied.
    with pytest.raises(Refusal) as info:
        load_pack(_write(tmp_path, _edited(_base(), path, value)))
    assert info.value.code == "pack_malformed"


@pytest.mark.parametrize(
    "claim,edit",
    [
        ("occupancy_bps", lambda c: c.pop("range")),
        ("occupancy_bps", lambda c: c.update(range=[10, 5])),
        ("area_sqm", lambda c: c.update(range=[0, None])),
        ("occupancy_bps", lambda c: c.update(nonnegative=True)),
    ],
)
def test_a_claim_with_a_range_or_sign_of_another_type_is_refused(tmp_path: Path, claim: str, edit: Any) -> None:
    data = json.loads(PROPERTY.read_text(encoding="utf-8"))
    edit(next(c for c in data["claims"] if c["id"] == claim))
    with pytest.raises(Refusal) as info:
        load_pack(write_pack(tmp_path / "pack" / "pack.json", data, asset="property"))
    assert info.value.code == "pack_malformed"


def test_the_released_packs_state_the_fixed_members_of_the_format(tmp_path: Path) -> None:
    for asset, source in (("fund_nav", FIX), ("property", PROPERTY)):
        data = json.loads(source.read_text(encoding="utf-8"))
        assert load_pack(write_pack(tmp_path / asset / "pack.json", data, asset=asset)).asset_type == asset
