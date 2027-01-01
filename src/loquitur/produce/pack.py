"""Reading a policy pack: strict JSON, identity, digest, the closed list of codes it may name, and the input schema
it pins.

A pack is data. The producer implements each rule kind once; a pack never carries code or expressions.
The digest is the SHA-256 of the RFC 8785 canonical bytes of the parsed pack, written with the
``sha256:`` label (profiles format, section 4). The pack is of format ``loquitur.policy_pack.v2``: every number of
its rules is in a parameter set, and the canonical input names the set it is evaluated under.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from loquitur.schemas import load_reason_codes_catalog

from .errors import Refusal
from .inputschema import check_subset
from .jsonio import canonical, digest, load_strict, read_bounded

PACK_SCHEMA_VERSION = "loquitur.policy_pack.v2"
VOCABULARY = "loquitur.reason_codes.v1"
_POLICY_ID = re.compile(r"loquitur\.policy\.[a-z0-9][a-z0-9_]{0,63}")
# MAJOR.MINOR.PATCH, or MAJOR.MINOR.PATCH-preview.N: the only label a release of the profiles carries (profiles
# format, section 3). A receipt cites MAJOR, an integer of at least 1.
_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-preview\.([1-9][0-9]*))?")
_SET_ID = re.compile(r"[a-z][a-z0-9_]{0,47}")
# Codes a pack never raises: the verifier layers and the producer's own integrity ground.
_FORBIDDEN_PREFIXES = ("AUTHORIZATION_", "OFFLINE_", "COMPLETENESS_OFFLINE_", "INTEGRITY_", "VOCABULARY_")
_FORBIDDEN_CODES = frozenset({"BUNDLE_EXTRA_FILES"})


# Packs of the superseded releases of the profiles that this producer knows of, by digest, with the release each
# belongs to: such a pack is never applied, with or without a release index. Each profile has one release, which
# is current (fund_nav 1.0.0-preview.3, property 1.0.0-preview.2), so none is listed; a release superseded later is
# refused through its index.
SUPERSEDED_PACKS: dict[str, str] = {}

# The retired labels of the profiles (`profiles/retired.json` of `loquitur-profiles`): draft content that was never
# published. A pack with one of these digests is never applied, pinned or not.
RETIRED_PACKS: dict[str, str] = {
    "sha256:3884fb9b7f60166b3a94674dbcb85aea8a2926d01ddcd4e72baa7b1b65501d96": "fund_nav draft 1.0.0",
    "sha256:09c4da5e4c685ca1bc3f8b12205acd178aeabbc999269c8feefe3c24f1870c00": "property draft 1.0.0",
    "sha256:5a110dbb53e39dfb30b3d01f078cd8ca03b06d78112ffd0eac1774c9c7204f41": "fund_nav preview 1.0.0-preview.1",
    "sha256:6ef99e56aaa35476a5ca3a495c635276751fca17cc3e98fa43a4c739fdce222e": "property preview 1.0.0-preview.1",
    "sha256:84a9c619cf75cd57e2ef08cbb10415fa14b4942bfe4c783e3dc981a5bd81b20e": "fund_nav preview 1.0.0-preview.2",
}

# The retired preview labels, by policy id and version: such a label is not given to another release of the profile
# (profiles format, section 16), so a pack that carries one is never applied, whatever its digest, pinned or not. The
# bare 1.0.0 of the retired drafts is not here: it is reserved for the release that passes validation.
RETIRED_LABELS: frozenset[tuple[str, str]] = frozenset(
    {
        ("loquitur.policy.fund_nav", "1.0.0-preview.1"),
        ("loquitur.policy.property", "1.0.0-preview.1"),
        ("loquitur.policy.fund_nav", "1.0.0-preview.2"),
    }
)

# How a material change move is measured (`material_change.moves[].measure`): in basis points of the predecessor
# value, or as the absolute difference of two values that are already in basis points (a move in points).
MOVE_MEASURES = ("bps_of_predecessor", "difference")

# Every release of the profiles, by policy id and version, with the digest of its pack, as the release indexes
# of `loquitur-profiles` list them (`profiles/<asset_type>/index.json`). A pack that names one of these versions
# is applied only with that digest; any other version is applied only when the caller pins it.
RELEASED_PACKS: dict[tuple[str, str], str] = {
    (
        "loquitur.policy.fund_nav",
        "1.0.0-preview.3",
    ): "sha256:a379c92ce507ad7fd428b61b477c28db893ee20b1c1d24af3978f25c984f7afc",
    (
        "loquitur.policy.property",
        "1.0.0-preview.2",
    ): "sha256:5ac52265a05cb2d6122231e6f46925b074d8c6b03cd68fdef441c57072188bed",
}


@dataclass(frozen=True)
class Pack:
    data: dict[str, Any]
    sha256: str
    policy_id: str
    version: str  # MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-preview.N
    major: int
    asset_type: str
    workflows: tuple[str, ...]
    input_schema: dict[str, Any]


def _no_floats(value: Any, path: str = "$") -> None:
    if isinstance(value, float):
        raise Refusal("pack_has_float", f"the pack holds a floating-point number at {path}")
    if isinstance(value, dict):
        for key, child in value.items():
            _no_floats(child, f"{path}.{key}")
    elif isinstance(value, list):
        for i, child in enumerate(value):
            _no_floats(child, f"{path}[{i}]")


def _collect_codes(value: Any) -> set[str]:
    out: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "cites" and isinstance(child, dict):
                for codes in child.values():
                    if isinstance(codes, list):
                        out.update(c for c in codes if isinstance(c, str))
            out |= _collect_codes(child)
    elif isinstance(value, list):
        for child in value:
            out |= _collect_codes(child)
    return out


# The members of the canonical input that the rules and the summaries read: a pack whose input contract names other
# members describes an input this producer cannot read. The predecessor's members depend on the pack's roles.
INPUT_MEMBERS = (
    "schema_version",
    "workflow",
    "evaluation_clock",
    "parameter_set",
    "subject",
    "claims",
    "documents",
    "predecessor",
)
PREDECESSOR_BASE = frozenset({"bundle_id", "snapshot_seq", "parameter_set", "manifest_sha256", "claims"})
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

_VALUE_TYPES = frozenset({"string", "date", "currency", "decimal", "integer_string", "enum"})
_DATE_OPS = {
    "not_after_clock": set(),
    "equals_claim": {"claim"},
    "not_after_claim": {"claim"},
    "not_before_claim": {"claim"},
    "within_days_before_claim": {"claim", "parameter"},
}
_KIND_DATA = {
    "date_coherence": ("date_claims",),
    "lineage": ("gap_parameter",),
    "part_of_whole": ("constraints",),
    "ratio_consistency": ("declared", "scale", "select_by", "cases", "same_currency", "applies_when"),
    "conditional_exclusion": ("condition", "excluded_claims", "excluded_classes"),
    "claim_conflict": ("combinations",),
}
PRECISIONS = ("as_written", "exact")

# The members whose content the profiles format fixes (section 4.4 and `tools/profilecheck.py` of loquitur-profiles):
# the rules apply exactly these meanings and read none of them from the pack. A pack that states other ones would be
# embedded in a bundle with a rule that was not the one applied, so it is refused.
FORMAT_VALUE_TYPES: dict[str, Any] = {
    "string": {"length": "limits.text_length", "not_only_whitespace": True},
    "date": {"pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$", "calendar_date": True},
    "currency": {"pattern": "^[A-Z]{3}$"},
    "decimal": {
        "pattern": "^-?[0-9]{1,18}(\\.[0-9]{1,12})?$",
        "pattern_nonnegative": "^[0-9]{1,18}(\\.[0-9]{1,12})?$",
        "leading_zeros": "accepted",
    },
    "integer_string": {"pattern": "^(0|[1-9][0-9]{0,8})$", "leading_zeros": "refused", "range": "claim"},
    "enum": {"member_of": "values"},
}
FORMAT_FIXED: tuple[tuple[str, Any], ...] = (
    ("value_types", FORMAT_VALUE_TYPES),
    ("class_precedence", "required_over_recommended"),
    ("freshness_rules", {"ok_requires_banded_document": True, "missing_band_key": "no_band"}),
    (
        "agreement",
        {
            "decimal": "half_unit_in_last_place_of_coarser",
            "other": "equal",
            "applies_to": ["source_conflicts", "material_change", "fields_changed"],
        },
    ),
)
# The technical limits of the input contract: exactly these names, each a positive integer.
LIMIT_NAMES = frozenset(
    {
        "documents",
        "support_entries",
        "predecessor_claims",
        "text_length",
        "as_of_length",
        "document_name_length",
        "subject_id_length",
    }
)


def _same_json(a: Any, b: Any) -> bool:
    """Equal as JSON values: a boolean is not a number, and the order of members does not count."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def _bad(path: str, why: str) -> Refusal:
    return Refusal("pack_malformed", f"{path}: {why}")


def _typed(doc: Any, path: str, key: str, kind: type | tuple[type, ...]) -> Any:
    if not isinstance(doc, dict) or key not in doc:
        raise _bad(path, f"member {key!r} is missing")
    value = doc[key]
    wants_int = kind is int or (isinstance(kind, tuple) and int in kind)
    if isinstance(value, bool) and kind is not bool and wants_int:
        raise _bad(f"{path}.{key}", "a boolean is not a number")
    if not isinstance(value, kind):
        raise _bad(f"{path}.{key}", "wrong type")
    return value


def _strings(doc: Any, path: str, key: str) -> list[str]:
    value = _typed(doc, path, key, list)
    if not all(isinstance(v, str) for v in value):
        raise _bad(f"{path}.{key}", "must be a list of strings")
    return list(value)


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _conditions(value: Any, path: str, enums: dict[str, list[str]], *, only_in: bool = False) -> None:
    """A list of conditions `{claim, in}` or `{claim, not_in}` on enum claims (profiles format, section 11.2)."""

    if not (isinstance(value, list) and value):
        raise _bad(path, "must be a non-empty list of conditions")
    for i, cond in enumerate(value):
        at = f"{path}[{i}]"
        lists = [k for k in ("in", "not_in") if isinstance(cond, dict) and k in cond]
        if not isinstance(cond, dict) or set(cond) != {"claim", *lists} or len(lists) != 1:
            raise _bad(at, "a condition is a claim and exactly one of in or not_in")
        if only_in and lists != ["in"]:
            raise _bad(at, "this condition takes in")
        if cond["claim"] not in enums:
            raise _bad(f"{at}.claim", "not an enum claim")
        values = cond[lists[0]]
        if not (isinstance(values, list) and values and set(values) <= set(enums[cond["claim"]])):
            raise _bad(f"{at}.{lists[0]}", "values outside the claim's values")


def _operand(value: Any, path: str, numeric: set[str]) -> None:
    if not (isinstance(value, dict) and set(value) == {"claim", "precision"}):
        raise _bad(path, "an operand is {claim, precision}")
    if value["claim"] not in numeric:
        raise _bad(f"{path}.claim", "not a numeric claim")
    if value["precision"] not in PRECISIONS:
        raise _bad(f"{path}.precision", f"not one of {list(PRECISIONS)}")


def _check_parameters(data: dict[str, Any], enums: dict[str, list[str]]) -> dict[str, dict[str, Any]]:
    params = _typed(data, "$", "parameters", dict)
    for name, p in params.items():
        at = f"$.parameters.{name}"
        if not (isinstance(p, dict) and set(p) == {"unit", "keyed_by", "meaning"}):
            raise _bad(at, "a parameter is {unit, keyed_by, meaning}")
        if p["unit"] not in ("days", "bps", "points") or not name.endswith("_" + p["unit"]):
            raise _bad(f"{at}.unit", "unknown unit, or one the name does not end with")
        if p["keyed_by"] is not None and p["keyed_by"] not in enums:
            raise _bad(f"{at}.keyed_by", "must be null or an enum claim")
    sets = _typed(data, "$", "parameter_sets", list)
    if not sets:
        raise _bad("$.parameter_sets", "the pack has no parameter set")
    ids = []
    for i, s in enumerate(sets):
        at = f"$.parameter_sets[{i}]"
        if not (isinstance(s, dict) and isinstance(s.get("id"), str) and _SET_ID.fullmatch(s["id"])):
            raise _bad(at, "a parameter set has an id of the set grammar")
        ids.append(s["id"])
        values = _typed(s, at, "values", dict)
        if set(values) != set(params):
            raise _bad(f"{at}.values", "a set gives exactly the parameters of the pack")
        for name, entry in values.items():
            keyed = params[name]["keyed_by"]
            leaves = {"": entry} if keyed is None else (entry.get("by_key") if isinstance(entry, dict) else None)
            if not isinstance(leaves, dict) or (keyed is not None and set(leaves) != set(enums[keyed])):
                raise _bad(f"{at}.values.{name}", "not keyed by every value of its claim")
            for leaf in leaves.values():
                v = leaf.get("value") if isinstance(leaf, dict) else None
                if not (isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 100000):
                    raise _bad(f"{at}.values.{name}", "a value is an integer from 0 to 100000 with its basis")
                if not isinstance(leaf.get("basis"), dict):
                    raise _bad(f"{at}.values.{name}", "a value is an integer from 0 to 100000 with its basis")
    if len(set(ids)) != len(ids):
        raise _bad("$.parameter_sets", "two sets share an id")
    return dict(params)


def check_structure(data: dict[str, Any]) -> None:
    """Refuse a pack that lacks a member the rules read, or holds one of the wrong type.

    The shape is the producer's reading of the released packs; anything else is not a pack this producer
    can apply, and is refused rather than guessed at.
    """

    contract = _typed(data, "$", "input_contract", dict)
    _typed(contract, "$.input_contract", "input_schema_version", str)
    schema_digest = _typed(contract, "$.input_contract", "input_schema_sha256", str)
    if _DIGEST.fullmatch(schema_digest) is None:
        raise _bad("$.input_contract.input_schema_sha256", "must be sha256: and 64 lowercase hexadecimal characters")
    for key in ("members", "predecessor_members", "support_entry_members", "subject_schemes"):
        _strings(contract, "$.input_contract", key)
    if tuple(contract["members"]) != INPUT_MEMBERS:
        raise _bad("$.input_contract.members", f"the producer reads exactly the members {list(INPUT_MEMBERS)}")
    model = _typed(data, "$", "evidence_model_sha256", str)
    if _DIGEST.fullmatch(model) is None:
        raise _bad("$.evidence_model_sha256", "must be sha256: and 64 lowercase hexadecimal characters")
    levels = _strings(data, "$", "support_levels")
    if levels != ["asserted", "document_supported", "located", "consistent"]:
        raise _bad(
            "$.support_levels", "the producer applies the scale asserted, document_supported, located, consistent"
        )
    if _typed(data, "$", "required_support_level", str) not in levels:
        raise _bad("$.required_support_level", "not one of support_levels")
    for key, fixed in FORMAT_FIXED:
        if key not in data:
            raise _bad("$", f"member {key!r} is missing")
        if not _same_json(data[key], fixed):
            raise _bad(f"$.{key}", "is not the one the profiles format fixes, which is the one the rules apply")
    limits = _typed(contract, "$.input_contract", "limits", dict)
    if set(limits) != LIMIT_NAMES or not all(_int(v) and v > 0 for v in limits.values()):
        raise _bad("$.input_contract.limits", "must name exactly the technical limits, each a positive integer")
    _strings(data, "$", "inventory_exempt")
    _strings(data, "$", "method_bound_by")
    ids: list[str] = []
    types: dict[str, str] = {}
    enums: dict[str, list[str]] = {}
    claims = _typed(data, "$", "claims", list)
    for i, claim in enumerate(claims):
        at = f"$.claims[{i}]"
        cid = _typed(claim, at, "id", str)
        ids.append(cid)
        if _typed(claim, at, "value_type", str) not in _VALUE_TYPES:
            raise _bad(at, "unknown value_type")
        types[cid] = claim["value_type"]
        _typed(claim, at, "key", bool)
        _typed(claim, at, "mark_field", bool)
        _strings(claim, at, "supported_by")
        if claim["value_type"] == "enum":
            enums[cid] = _strings(claim, at, "values")
        if claim["value_type"] == "integer_string" and "range" not in claim:
            raise _bad(at, "an integer_string claim needs a range")
        if "range" in claim:
            if claim["value_type"] != "integer_string":
                raise _bad(f"{at}.range", "a range belongs to an integer_string claim")
            rng = _typed(claim, at, "range", list)
            if len(rng) != 2 or not _int(rng[0]) or not (rng[1] is None or (_int(rng[1]) and rng[0] <= rng[1])):
                raise _bad(f"{at}.range", "must be an integer and an integer not below it, or null")
        if "nonnegative" in claim and (claim["nonnegative"] is not True or claim["value_type"] != "decimal"):
            raise _bad(f"{at}.nonnegative", "belongs to a decimal claim, as true")
    if len(set(ids)) != len(ids):
        raise _bad("$.claims", "duplicate claim id")
    for i, claim in enumerate(claims):
        if "required_when" in claim:
            _conditions(claim["required_when"], f"$.claims[{i}].required_when", enums)
    numeric = {c for c, t in types.items() if t in ("decimal", "integer_string")}
    for key in ("identity_claim", "mark_claim"):
        if _typed(data, "$", key, str) not in ids:
            raise _bad(f"$.{key}", "not a claim id")
    params = _check_parameters(data, enums)
    days = {n for n, p in params.items() if p["unit"] == "days"}
    class_ids: list[str] = []
    for i, cls in enumerate(_typed(data, "$", "document_classes", list)):
        at = f"$.document_classes[{i}]"
        class_ids.append(_typed(cls, at, "id", str))
        _strings(cls, at, "required_in")
        _strings(cls, at, "recommended_in")
        for j, rule in enumerate(_typed(cls, at, "date_rules", list)):
            rat = f"{at}.date_rules[{j}]"
            op = rule.get("op") if isinstance(rule, dict) else None
            if op not in _DATE_OPS:
                raise _bad(rat, "unknown date rule")
            if not _DATE_OPS[op] <= set(rule) <= _DATE_OPS[op] | {"op", "workflows"}:
                raise _bad(rat, "the members of the date rule")
            if "claim" in rule and types.get(rule["claim"]) != "date":
                raise _bad(f"{rat}.claim", "not a date claim")
            if "parameter" in rule and rule["parameter"] not in days:
                raise _bad(f"{rat}.parameter", "not a parameter in days")
            if "workflows" in rule:
                _strings(rule, rat, "workflows")
        if "freshness" not in cls:
            raise _bad(at, "member 'freshness' is missing")
        fresh = cls["freshness"]
        if fresh is not None and not (
            isinstance(fresh, dict) and set(fresh) == {"fresh", "stale"} and set(fresh.values()) <= days
        ):
            raise _bad(f"{at}.freshness", "must be null or {fresh, stale} naming parameters in days")
        if "required_when" in cls:
            _conditions(cls["required_when"], f"{at}.required_when", enums)
    if len(set(class_ids)) != len(class_ids):
        raise _bad("$.document_classes", "duplicate class id")
    material = _typed(data, "$", "material_change", dict)
    for i, move in enumerate(_typed(material, "$.material_change", "moves", list)):
        at = f"$.material_change.moves[{i}]"
        if _typed(move, at, "claim", str) not in numeric:
            raise _bad(f"{at}.claim", "not a numeric claim")
        if _typed(move, at, "parameter", str) not in params:
            raise _bad(f"{at}.parameter", "not a parameter")
        if _typed(move, at, "measure", str) not in MOVE_MEASURES:
            raise _bad(f"{at}.measure", f"not one of {list(MOVE_MEASURES)}")
    if not set(_strings(material, "$.material_change", "structural")) <= set(ids):
        raise _bad("$.material_change.structural", "not claim ids")
    horizon = _typed(data, "$", "verdict_horizon", dict)
    if horizon.get("parameter") not in days:
        raise _bad("$.verdict_horizon", "must name a parameter in days")
    summaries = _typed(data, "$", "summaries", dict)
    change = _typed(summaries, "$.summaries", "change_summary", dict)
    _strings(change, "$.summaries.change_summary", "materiality_threshold")
    rule_ids: list[str] = []
    for i, rule in enumerate(_typed(data, "$", "rules", list)):
        at = f"$.rules[{i}]"
        rule_ids.append(_typed(rule, at, "id", str))
        _typed(rule, at, "name", str)
        kind = _typed(rule, at, "kind", str)
        _strings(rule, at, "workflows")
        for outcome, codes in _typed(rule, at, "cites", dict).items():
            if not isinstance(codes, list) or not all(isinstance(c, str) for c in codes):
                raise _bad(f"{at}.cites.{outcome}", "must be a list of codes")
        for member in _KIND_DATA.get(kind, ()):
            if member not in rule:
                raise _bad(at, f"member {member!r} of a {kind} rule is missing")
        _check_rule_data(rule, at, kind, ids, types, enums, numeric, days, class_ids)
    if len(set(rule_ids)) != len(rule_ids):
        raise _bad("$.rules", "duplicate rule id")
    _check_roles(data, ids, types)


def _check_rule_data(
    rule: dict[str, Any],
    at: str,
    kind: str,
    ids: list[str],
    types: dict[str, str],
    enums: dict[str, list[str]],
    numeric: set[str],
    days: set[str],
    class_ids: list[str],
) -> None:
    if kind == "date_coherence":
        if not all(types.get(c) == "date" for c in _strings(rule, at, "date_claims")):
            raise _bad(f"{at}.date_claims", "not date claims")
    elif kind == "lineage":
        if rule["gap_parameter"] not in days:
            raise _bad(f"{at}.gap_parameter", "not a parameter in days")
    elif kind == "part_of_whole":
        constraints = _typed(rule, at, "constraints", list)
        for j, c in enumerate(constraints):
            if not (isinstance(c, dict) and set(c) == {"part", "whole"}):
                raise _bad(f"{at}.constraints[{j}]", "a constraint is {part, whole}")
            _operand(c["part"], f"{at}.constraints[{j}].part", numeric)
            _operand(c["whole"], f"{at}.constraints[{j}].whole", numeric)
    elif kind == "ratio_consistency":
        _operand(rule["declared"], f"{at}.declared", numeric)
        if rule["scale"] != 10000 or not _int(rule["scale"]):
            raise _bad(f"{at}.scale", "the scale of a ratio in basis points is 10000")
        select = rule["select_by"]
        cases = _typed(rule, at, "cases", dict)
        want = {"all"} if select is None else set(enums.get(select, ()))
        if (select is not None and select not in enums) or set(cases) != want:
            raise _bad(f"{at}.cases", "one case per value of select_by, or the one case all")
        for name, case in cases.items():
            if case is None:
                continue
            if not (isinstance(case, dict) and set(case) == {"numerator", "denominator"}):
                raise _bad(f"{at}.cases.{name}", "a case is null or {numerator, denominator}")
            _operand(case["numerator"], f"{at}.cases.{name}.numerator", numeric)
            _operand(case["denominator"], f"{at}.cases.{name}.denominator", numeric)
        if not all(types.get(c) == "currency" for c in _strings(rule, at, "same_currency")):
            raise _bad(f"{at}.same_currency", "not currency claims")
        if rule["applies_when"] is not None:
            _conditions(rule["applies_when"], f"{at}.applies_when", enums)
    elif kind == "conditional_exclusion":
        _conditions([rule["condition"]], f"{at}.condition", enums, only_in=True)
        if not set(_strings(rule, at, "excluded_claims")) <= set(ids):
            raise _bad(f"{at}.excluded_claims", "not claim ids")
        if not set(_strings(rule, at, "excluded_classes")) <= set(class_ids):
            raise _bad(f"{at}.excluded_classes", "not class ids")
    elif kind == "claim_conflict":
        combos = _typed(rule, at, "combinations", list)
        for j, combo in enumerate(combos):
            if not (isinstance(combo, list) and len(combo) >= 2):
                raise _bad(f"{at}.combinations[{j}]", "a combination has at least two claims")
            for item in combo:
                if not (
                    isinstance(item, dict)
                    and set(item) == {"claim", "equals"}
                    and item["equals"] in enums.get(item["claim"], ())
                ):
                    raise _bad(f"{at}.combinations[{j}]", "an item is {claim, equals} with a value of an enum claim")


def _claim_or_null(doc: Any, path: str, key: str, ids: list[str]) -> str | None:
    if not isinstance(doc, dict) or key not in doc:
        raise _bad(path, f"member {key!r} is missing")
    value = doc[key]
    if value is not None and value not in ids:
        raise _bad(f"{path}.{key}", "must be null or a claim id")
    return value if isinstance(value, str) else None


def _check_roles(data: dict[str, Any], ids: list[str], types: dict[str, str]) -> None:
    """The members that tell the rules which claim plays which part; the engine names no claim of its own."""

    roles = _typed(data, "$", "roles", dict)
    for key in ("date_claim", "method_claim"):
        if _typed(roles, "$.roles", key, str) not in ids:
            raise _bad(f"$.roles.{key}", "not a claim id")
    _claim_or_null(roles, "$.roles", "frequency_claim", ids)
    lineage_dates = _strings(roles, "$.roles", "lineage_date_claims")
    if not lineage_dates or not all(types.get(c) == "date" for c in lineage_dates):
        raise _bad("$.roles.lineage_date_claims", "must be a non-empty list of date claims")
    contract = data["input_contract"]
    wanted = PREDECESSOR_BASE | {roles["date_claim"], *lineage_dates}
    if set(contract["predecessor_members"]) != wanted or len(contract["predecessor_members"]) != len(wanted):
        raise _bad("$.input_contract.predecessor_members", f"the producer reads exactly {sorted(wanted)}")
    refusal = _typed(data, "$", "input_refusal", dict)
    if _typed(refusal, "$.input_refusal", "code", str) != "input_value_type":
        raise _bad("$.input_refusal.code", "the producer refuses a value of the wrong type as input_value_type")
    if _claim_or_null(refusal, "$.input_refusal", "exception_claim", ids) is not None:
        if _typed(refusal, "$.input_refusal", "exception_finding", str) != "method_binding":
            raise _bad("$.input_refusal.exception_finding", "the producer implements the method_binding exception only")
        if refusal["exception_claim"] != roles["method_claim"]:
            raise _bad("$.input_refusal.exception_claim", "the exception is the method claim of $.roles")
    rules = data["rules"]
    lineage = {wf for r in rules if r["kind"] == "lineage" for wf in r["workflows"]}
    if set(_strings(data, "$", "predecessor_workflows")) != lineage:
        raise _bad("$.predecessor_workflows", "must be the workflows of the pack's lineage rule")
    recon_rules = [r["id"] for r in rules if r["kind"] == "reconciliation"]
    if "reconciliation" not in data:
        raise _bad("$", "member 'reconciliation' is missing")
    recon = data["reconciliation"]
    if recon is None:
        if recon_rules:
            raise _bad("$.reconciliation", "the pack has a reconciliation rule, so it must say what it reconciles")
        return
    if not isinstance(recon, dict):
        raise _bad("$.reconciliation", "wrong type")
    if recon_rules != [_typed(recon, "$.reconciliation", "rule", str)]:
        raise _bad("$.reconciliation.rule", "must name the pack's one reconciliation rule")
    for key in ("price_claim", "quantity_claim", "total_claim"):
        if _typed(recon, "$.reconciliation", key, str) not in ids:
            raise _bad(f"$.reconciliation.{key}", "not a claim id")
    when = _typed(recon, "$.reconciliation", "applies_when", dict)
    if _typed(when, "$.reconciliation.applies_when", "claim", str) not in ids:
        raise _bad("$.reconciliation.applies_when.claim", "not a claim id")
    _typed(when, "$.reconciliation.applies_when", "equals", str)


def check_provenance(pack: Pack, *, pinned: bool) -> None:
    """Refuse a pack that is not a released one, unless the caller pinned it.

    A pack whose policy id and version name a release in `RELEASED_PACKS` must carry that release's digest,
    pinned or not. A pack of any other version is refused unless ``pinned`` says that the caller holds it to a
    digest (`--pack-sha256`) or to a release index (`--release-index`).
    """

    released = RELEASED_PACKS.get((pack.policy_id, pack.version))
    if released is not None and pack.sha256 != released:
        raise Refusal(
            "pack_not_released",
            f"{pack.policy_id} {pack.version} is released with digest {released}, but this pack has {pack.sha256}",
        )
    if released is None and not pinned:
        raise Refusal(
            "pack_unpinned",
            f"{pack.policy_id} {pack.version} is not a known release: pin it with --pack-sha256 or --release-index",
        )


def check_release(pack: Pack, index_path: Path, model_path: Path | None = None) -> str:
    """Hold a pack to its release index: it must be listed, current, and agree with the index on both digests.

    A pack of a superseded release, or one the index does not list, is refused. With ``model_path`` the
    raw bytes of the evidence model must also hash to the digest the pack and the index carry.
    """

    index = load_strict(index_path, what="release index")
    if not isinstance(index, dict) or index.get("schema_version") != "loquitur.profile_index.v1":
        raise Refusal("release_index", "the release index must be a loquitur.profile_index.v1 document")
    if index.get("policy_id") != pack.policy_id:
        raise Refusal("release_index", "the release index is for another policy id")
    releases = index.get("releases")
    if not isinstance(releases, list):
        raise Refusal("release_index", "the release index lists no releases")
    matches = [r for r in releases if isinstance(r, dict) and r.get("policy_pack_sha256") == pack.sha256]
    if len(matches) != 1:
        raise Refusal("pack_unlisted", f"the pack digest {pack.sha256} is not in the release index exactly once")
    release = matches[0]
    if release.get("version") != pack.version:
        raise Refusal("release_index", "the index lists this digest under another version")
    if release.get("evidence_model_sha256") != pack.data.get("evidence_model_sha256"):
        raise Refusal("release_index", "the index and the pack disagree on the evidence model digest")
    if release.get("status") != "current":
        raise Refusal("pack_superseded", f"release {pack.version} is {release.get('status')!r}, not current")
    if model_path is not None:
        try:
            raw = read_bounded(model_path, what="evidence model")
        except OSError as exc:
            raise Refusal("evidence_model", f"cannot read the evidence model: {exc}") from exc
        if digest(raw) != pack.data["evidence_model_sha256"]:
            raise Refusal("evidence_model_digest", "the evidence model does not hash to the digest the pack pins")
    return str(release["status"])


def load_input_schema(data: dict[str, Any], path: Path) -> dict[str, Any]:
    """The input schema the pack pins: JCS digest equal to `input_contract.input_schema_sha256`, closed subset."""

    if not path.is_file():
        raise Refusal("pack_input_schema", f"the input schema the pack pins is not at {path}")
    schema = load_strict(path, what="input schema")
    if not isinstance(schema, dict):
        raise Refusal("pack_input_schema", "the input schema is not a JSON object")
    want = data["input_contract"]["input_schema_sha256"]
    got = digest(canonical(schema, what="input schema"))
    if got != want:
        raise Refusal("pack_input_schema", f"the input schema has digest {got}, the pack pins {want}")
    check_subset(schema)
    if schema.get("$id") != data["input_contract"]["input_schema_version"]:
        raise Refusal("pack_input_schema", "the input schema is not of the pack's input_schema_version")
    return schema


def load_pack(path: Path, *, expected_sha256: str | None = None, input_schema: Path | None = None) -> Pack:
    """Read and check a pack, and the input schema it pins (by default `input.schema.json` beside the pack)."""

    data = load_strict(path, what="policy pack")
    if not isinstance(data, dict):
        raise Refusal("pack_not_object", "the policy pack must be a JSON object")
    if data.get("schema_version") != PACK_SCHEMA_VERSION:
        raise Refusal("pack_format_unsupported", f"pack schema_version must be {PACK_SCHEMA_VERSION!r}")
    _no_floats(data)
    sha = digest(canonical(data, what="policy pack"))
    if sha in RETIRED_PACKS:
        raise Refusal("pack_retired", f"{RETIRED_PACKS[sha]} is a retired draft and is never applied")
    if sha in SUPERSEDED_PACKS:
        raise Refusal("pack_superseded", f"{SUPERSEDED_PACKS[sha]} is superseded and is not applied")
    try:
        check_structure(data)
    except (TypeError, KeyError, AttributeError, ValueError, IndexError) as exc:
        # A member of the wrong type where the check compares it (a list where a name is due, for one): the pack is
        # not of the shape the rules read, whichever comparison found it first.
        raise Refusal("pack_malformed", f"the pack is not of the shape the rules read ({type(exc).__name__})") from exc
    policy_id = data.get("policy_id")
    version = data.get("version")
    asset_type = data.get("asset_type")
    workflows = data.get("workflows")
    if not isinstance(policy_id, str) or _POLICY_ID.fullmatch(policy_id) is None:
        raise Refusal("pack_policy_id", "policy_id must match loquitur.policy.<asset_type>")
    match = _VERSION.fullmatch(version) if isinstance(version, str) else None
    if match is None or int(match[1]) < 1:
        raise Refusal(
            "pack_version",
            "version must be MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-preview.N, with MAJOR and N at least 1 and no "
            "leading zero",
        )
    if (policy_id, version) in RETIRED_LABELS:
        raise Refusal("pack_retired", f"{policy_id} {version} is a retired label and is never applied")
    if not isinstance(asset_type, str) or policy_id != f"loquitur.policy.{asset_type}":
        raise Refusal("pack_asset_type", "the policy id must end with the pack's asset type")
    if not (isinstance(workflows, list) and workflows and all(isinstance(w, str) for w in workflows)):
        raise Refusal("pack_workflows", "workflows must be a non-empty list of identifiers")
    if data.get("reason_code_vocabulary_version") != VOCABULARY:
        raise Refusal("pack_vocabulary", f"the pack must pin {VOCABULARY}")
    catalog = load_reason_codes_catalog()
    if data.get("reason_code_catalog_version") != catalog.catalog_version:
        raise Refusal("pack_catalog_version", f"the pack targets catalog {data.get('reason_code_catalog_version')!r}")
    for code in sorted(_collect_codes(data)):
        if code not in catalog.entries:
            raise Refusal("pack_code_unknown", f"{code} is not in the reason-code catalog")
        if code in _FORBIDDEN_CODES or code.startswith(_FORBIDDEN_PREFIXES):
            raise Refusal("pack_code_forbidden", f"a pack never raises {code}")
    if expected_sha256 is not None and sha != expected_sha256:
        raise Refusal("pack_digest_mismatch", f"the pack digest is {sha}, not the pinned {expected_sha256}")
    schema = load_input_schema(data, input_schema if input_schema is not None else path.parent / "input.schema.json")
    return Pack(
        data=data,
        sha256=sha,
        policy_id=policy_id,
        version=str(version),
        major=int(match[1]),
        asset_type=asset_type,
        workflows=tuple(workflows),
        input_schema=schema,
    )
