"""The input schema a release pins, the producer's own validator of its keyword subset, and the labels and retired
digests of the packs (profiles format, sections 3, 12 and 16)."""

from __future__ import annotations

import copy
import json
import os
import random
import re
from pathlib import Path
from typing import Any

import pytest
from support.packs import write_pack

from loquitur.produce import pack as pack_module
from loquitur.produce.errors import Refusal
from loquitur.produce.inputschema import check_subset, refusal, violations
from loquitur.produce.pack import RETIRED_LABELS, RETIRED_PACKS, load_pack

FIX = Path(__file__).parent / "fixtures"
VECTORS = sorted((Path(__file__).parent / "rule-vectors").glob("*/*.json"))


def _schema(asset: str) -> dict[str, Any]:
    return json.loads((FIX / asset / "input.schema.json").read_text(encoding="utf-8"))


def _inputs() -> list[tuple[str, Any]]:
    out = []
    for p in VECTORS:
        v = json.loads(p.read_text(encoding="utf-8"))
        if "canonical_input" in v:
            out.append((v["profile"]["policy_id"].rsplit(".", 1)[1], v["canonical_input"]))
    return out


def _reference(schema: dict[str, Any], instance: Any) -> str | None:
    """The refusal code by `jsonschema`, with the pattern semantics of the format (the whole string), and the mapping
    of section 12.3: an implementation apart from the producer's."""

    jsonschema = pytest.importorskip("jsonschema")

    def pattern(validator: Any, patrn: str, inst: Any, sch: Any) -> Any:
        if validator.is_type(inst, "string") and not re.fullmatch(patrn[1:-1], inst):
            yield jsonschema.ValidationError("pattern")

    cls = jsonschema.validators.extend(jsonschema.Draft202012Validator, {"pattern": pattern})

    def token(x: Any) -> str:  # RFC 6901
        return str(x).replace("~", "~0").replace("/", "~1")

    errors = [("".join("/" + token(x) for x in e.absolute_path), e.validator, e.instance)
              for e in cls(schema).iter_errors(instance)]  # fmt: skip
    if not errors:
        return None
    pointer, keyword, value = min(errors, key=lambda x: (x[0], x[1]))
    parts = pointer.split("/")
    if len(parts) >= 4 and parts[1] == "claims" and parts[3] == "value":
        return "input_value_type"
    if keyword == "enum" and isinstance(value, str):
        if len(parts) == 4 and parts[1] == "documents" and parts[3] == "class":
            return "document_class_unknown"
        if pointer == "/parameter_set":
            return "parameter_set_unknown"
    return "input_shape"


def _code(schema: dict[str, Any], instance: Any) -> str | None:
    found = refusal(schema, instance)
    return None if found is None else found[0]


def test_the_released_schemas_are_in_the_subset() -> None:
    for asset in ("fund_nav", "property"):
        check_subset(_schema(asset))


@pytest.mark.parametrize(
    "edit",
    [
        lambda s: s["properties"]["evaluation_clock"].__setitem__("format", "date-time"),
        lambda s: s.__setitem__("if", {"type": "object"}),
        lambda s: s["properties"].__setitem__("x", {"$ref": "#/properties/workflow"}),
        lambda s: s["properties"]["workflow"].__setitem__("type", ["string", "null"]),
        lambda s: s["properties"]["evaluation_clock"].__setitem__("pattern", "^\\d+$"),
        lambda s: s["properties"]["evaluation_clock"].__setitem__("pattern", "[0-9]+"),
        lambda s: s["properties"]["evaluation_clock"].__setitem__("pattern", "^(?!x)[0-9]+$"),
        lambda s: s.__setitem__("additionalProperties", True),
        lambda s: s["properties"].__setitem__("workflow", {"oneOf": [{"type": "string"}, {"type": "integer"}]}),
        lambda s: s.__setitem__("$schema", "http://json-schema.org/draft-07/schema#"),
    ],
)
def test_a_form_outside_the_subset_is_refused(edit: Any) -> None:
    schema = _schema("property")
    edit(schema)
    with pytest.raises(Refusal, match="input_schema_subset"):
        check_subset(schema)


def test_the_validator_agrees_with_jsonschema_on_every_vector() -> None:
    for asset, ci in _inputs():
        schema = _schema(asset)
        assert _code(schema, ci) == _reference(schema, ci)


def _mutants(ci: Any, rng: random.Random, n: int) -> list[Any]:
    """Inputs with one node replaced by a value of another kind, or one member removed or added."""

    paths: list[tuple[Any, ...]] = []

    def walk(node: Any, path: tuple[Any, ...]) -> None:
        paths.append(path)
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, (*path, k))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, (*path, i))

    walk(ci, ())
    values: list[Any] = [None, True, 0, 1.5, "", " ", "x", "7500\n", "2026-02-30", "EUR", [], {}, ["a"], {"a": 1},
                         "７", "0" * 600, "quarterly_reporting", "valuation_report"]  # fmt: skip
    out = []
    for _ in range(n):
        m = copy.deepcopy(ci)
        path = rng.choice(paths[1:])
        parent: Any = m
        for key in path[:-1]:
            parent = parent[key]
        action = rng.random()
        if action < 0.2 and isinstance(parent, dict):
            del parent[path[-1]]
        elif action < 0.3 and isinstance(parent, dict):
            parent["extra_" + str(rng.randrange(9))] = rng.choice(values)
        else:
            parent[path[-1]] = rng.choice(values)
        out.append(m)
    return out


def test_the_validator_agrees_with_jsonschema_on_mutated_inputs() -> None:
    rng = random.Random(20261123)
    inputs = _inputs()
    checked = 0
    for asset, ci in inputs[:: max(1, len(inputs) // 12)]:
        schema = _schema(asset)
        for m in _mutants(ci, rng, 60):
            assert _code(schema, m) == _reference(schema, m), json.dumps(m)[:300]
            checked += 1
    assert checked >= 600


def test_a_pattern_matches_the_whole_string_and_ascii_digits_only() -> None:
    schema = {"type": "string", "pattern": "^(0|[1-9][0-9]{0,8})$"}
    assert violations(schema, "7500") == []
    for bad in ("7500\n", "７５００", "07500", " 7500", "7500 "):
        assert violations(schema, bad), repr(bad)


def test_a_wrong_branch_names_the_member_at_fault() -> None:
    schema = _schema("property")
    ci = copy.deepcopy(_inputs()[0][1])
    ci["workflow"] = "property_review"
    ci["predecessor"] = {"bundle_id": "", "snapshot_seq": 1, "valuation_date": "2026-06-30", "reporting_date": None,
                         "parameter_set": "quarterly_reporting", "manifest_sha256": "sha256:" + "1" * 64, "claims": {}}  # fmt: skip
    found = refusal(schema, ci)
    assert found is not None and found[0] == "input_shape" and "/predecessor/bundle_id" in found[1]


def test_the_schema_beside_the_pack_must_be_the_one_it_pins(tmp_path: Path) -> None:
    data = json.loads((FIX / "fund_nav" / "policy-pack.json").read_text(encoding="utf-8"))
    path = write_pack(tmp_path / "a" / "policy-pack.json", copy.deepcopy(data))
    assert load_pack(path).input_schema == _schema("fund_nav")
    (path.parent / "input.schema.json").unlink()
    with pytest.raises(Refusal, match="pack_input_schema"):
        load_pack(path)
    write_pack(tmp_path / "b" / "policy-pack.json", copy.deepcopy(data))
    schema = _schema("fund_nav")
    schema["properties"]["claims"]["additionalProperties"] = {"type": "object"}  # looser, digest not pinned
    (tmp_path / "b" / "input.schema.json").write_text(json.dumps(schema), encoding="utf-8")
    with pytest.raises(Refusal, match="pack_input_schema"):
        load_pack(tmp_path / "b" / "policy-pack.json")


@pytest.mark.parametrize("version", ["1.0.0-draft.1", "1.0.0-preview.0", "1.0.0-preview", "0.2.0", "1.0.0-rc.1"])
def test_only_the_preview_label_is_a_version(tmp_path: Path, version: str) -> None:
    data = json.loads((FIX / "fund_nav" / "policy-pack.json").read_text(encoding="utf-8"))
    data["version"] = version
    with pytest.raises(Refusal, match="pack_version"):
        load_pack(write_pack(tmp_path / "p" / "policy-pack.json", data))


def test_a_preview_pack_has_major_one() -> None:
    for asset, version in (("fund_nav", "1.0.0-preview.3"), ("property", "1.0.0-preview.2")):
        p = load_pack(FIX / asset / "policy-pack.json")
        assert (p.version, p.major) == (version, 1)


def test_a_retired_digest_is_refused_pinned_or_not(monkeypatch: pytest.MonkeyPatch) -> None:
    path = FIX / "fund_nav" / "policy-pack.json"
    sha = load_pack(path).sha256
    monkeypatch.setitem(pack_module.RETIRED_PACKS, sha, "fund_nav draft")
    with pytest.raises(Refusal, match="pack_retired"):
        load_pack(path)
    with pytest.raises(Refusal, match="pack_retired"):
        load_pack(path, expected_sha256=sha)


@pytest.mark.parametrize("asset,label", sorted((p.rsplit(".", 1)[1], v) for p, v in RETIRED_LABELS))
def test_a_retired_preview_label_is_refused_under_another_digest(tmp_path: Path, asset: str, label: str) -> None:
    data = json.loads((FIX / asset / "policy-pack.json").read_text(encoding="utf-8"))
    data["version"] = label
    path = tmp_path / "policy-pack.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    (tmp_path / "input.schema.json").write_bytes((FIX / asset / "input.schema.json").read_bytes())
    sha = pack_module.digest(pack_module.canonical(data, what="policy pack"))
    assert sha not in RETIRED_PACKS
    for expected in (None, sha):
        with pytest.raises(Refusal, match="pack_retired"):
            load_pack(path, expected_sha256=expected)
    data["version"] = "1.0.0"  # the bare label is reserved for the validated release, not refused as retired
    path.write_text(json.dumps(data), encoding="utf-8")
    assert load_pack(path).version == "1.0.0"


def test_the_retired_digests_are_those_of_the_profiles_repository() -> None:
    value = os.environ.get("LOQUITUR_PROFILES_DIR")
    if not value:
        pytest.skip("LOQUITUR_PROFILES_DIR is not set (a git archive copy of the profiles release)")
    doc = json.loads((Path(value) / "profiles" / "retired.json").read_text(encoding="utf-8"))
    assert {x["policy_pack_sha256"] for x in doc["retired"]} == set(RETIRED_PACKS)
    assert {(x["policy_id"], x["label"]) for x in doc["retired"] if "-preview." in x["label"]} == RETIRED_LABELS
