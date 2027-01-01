"""The rule vectors of `loquitur-profiles` (`tests/rule-vectors/`), evaluated by the producer.

The vectors are copied byte for byte into `tests/rule-vectors/` from the profiles commit the CI pins; with
LOQUITUR_PROFILES_DIR set, the copies are compared with that checkout. Each vector is a complete canonical input and
the outcomes written by hand from the specification (`docs/design/01-profile-format.md` of the profiles); a
difference is a defect of the producer or of the vector, never something to regenerate.

The vectors of the verdict horizon are for a reader of the relying party; the producer does not compute the horizon,
so they are only checked for their shape here.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from loquitur.produce.errors import Refusal
from loquitur.produce.pack import Pack, load_pack
from loquitur.produce.rules import evaluate
from loquitur.produce.verdict import finalize

FIX = Path(__file__).parent / "fixtures"
VECTORS = sorted((Path(__file__).parent / "rule-vectors").glob("*/*.json"))
PACKS: dict[str, Pack] = {}


def _pack(asset: str) -> Pack:
    if asset not in PACKS:
        PACKS[asset] = load_pack(FIX / asset / "policy-pack.json")
    return PACKS[asset]


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _rule_vectors() -> list[Path]:
    return [p for p in VECTORS if _load(p)["vector_format"] == "loquitur.profile_rule_vector.v1"]


def test_the_corpus_is_there_and_covers_every_category() -> None:
    assert len(VECTORS) >= 90
    by_kind: dict[str, set[str]] = {}
    for p in VECTORS:
        v = _load(p)
        by_kind.setdefault(v["kind"], set()).add(v["category"])
    for kind, categories in by_kind.items():
        if kind not in ("required_when_regression", "material_change_regression", "end_to_end"):
            assert categories >= {"pass", "boundary", "just_outside", "missing", "malformed", "adversarial"}, kind


def run_vector(v: dict[str, Any]) -> dict[str, Any]:
    """What the producer gives for a vector, in the vector's own terms."""

    asset = v["profile"]["policy_id"].rsplit(".", 1)[1]
    pack = _pack(asset)
    assert pack.sha256 == v["profile"]["policy_pack_sha256"], "the vector names another pack"
    try:
        ev = evaluate(v["canonical_input"], pack, v["members"])
    except Refusal as exc:
        return {"refusal": exc.code}
    verdict = finalize(ev.codes, integrity_ok=True)
    return {
        "refusal": None,
        "rules": {r.rule_id: (r.result, sorted(r.codes)) for r in ev.rules},
        "trace": [r.rule_id for r in ev.rules],
        "claim_levels": ev.claim_levels,
        "codes": sorted(ev.codes),
        "status": verdict.status,
        "continuity_status": ev.lineage_status,
        "parameter_set_changed": ev.parameter_set_changed,
    }


@pytest.mark.parametrize("path", _rule_vectors(), ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_rule_vector(path: Path) -> None:
    v = _load(path)
    want = v["expected"]
    got = run_vector(v)
    assert got["refusal"] == want["refusal"], got
    if want["refusal"] is not None:
        return
    for r in want["rules"]:
        assert got["rules"][r["rule_id"]] == (r["result"], r["codes"]), r["rule_id"]
    if want["rules_exhaustive"]:
        assert got["trace"] == [r["rule_id"] for r in want["rules"]]
        assert {k: v for k, v in got["rules"].items()} == {
            r["rule_id"]: (r["result"], r["codes"]) for r in want["rules"]
        }
    for claim, level in want["claim_levels"].items():
        assert got["claim_levels"].get(claim) == level, claim
    assert got["codes"] == want["codes"]
    # the producer adds INTEGRITY_OK, of severity info, which never changes the status of the policy codes
    assert got["status"] == want["status"]
    if "continuity_status" in want:
        assert got["continuity_status"] == want["continuity_status"]
    if "parameter_set_changed" in want:
        assert got["parameter_set_changed"] is want["parameter_set_changed"]


def test_the_copies_are_those_of_the_profiles_checkout() -> None:
    value = os.environ.get("LOQUITUR_PROFILES_DIR")
    if not value:
        pytest.skip("LOQUITUR_PROFILES_DIR is not set (a git archive copy of the profiles release)")
    source = Path(value) / "tests" / "rule-vectors"
    theirs = sorted(p.relative_to(source).as_posix() for p in source.glob("*/*.json"))
    ours = sorted(p.relative_to(Path(__file__).parent / "rule-vectors").as_posix() for p in VECTORS)
    assert theirs == ours
    for name in ours:
        assert (source / name).read_bytes() == (Path(__file__).parent / "rule-vectors" / name).read_bytes(), name
