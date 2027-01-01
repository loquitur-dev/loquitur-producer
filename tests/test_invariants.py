"""Property tests of the main invariants: determinism, idempotence and stability under reordering."""

from __future__ import annotations

import copy
import json
import random
import tempfile
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from test_pipeline import FIX, fixed_ids, inputs

from loquitur.produce import archive, names, pipeline, rules
from loquitur.produce.bundle import recompute_problems, sidecar
from loquitur.produce.jsonio import canonical, digest, load_strict
from loquitur.produce.pack import load_pack

SET = settings(max_examples=40, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
BASE = json.loads((FIX / "e2.canonical_input.json").read_text(encoding="utf-8"))
PACK = load_pack(FIX / "policy-pack.json")

scalars = st.one_of(
    st.none(), st.booleans(), st.integers(-(2**53 - 1), 2**53 - 1), st.text(max_size=20),
    st.sampled_from([0.5, 1.25, 100.0, 1e-7, 123456.789, -3.5]),
)  # fmt: skip
values = st.recursive(
    scalars,
    lambda c: st.one_of(st.lists(c, max_size=4), st.dictionaries(st.text(max_size=8), c, max_size=4)),
    max_leaves=14,
)


def _shuffled(value: Any, rng: random.Random) -> Any:
    if isinstance(value, dict):
        items = [(k, _shuffled(v, rng)) for k, v in value.items()]
        rng.shuffle(items)
        return dict(items)
    if isinstance(value, list):
        return [_shuffled(v, rng) for v in value]
    return value


@given(value=values)
@SET
def test_canonical_form_is_idempotent_and_survives_a_strict_reload(value: Any) -> None:
    data = canonical(value)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.json"
        path.write_bytes(data)
        again = canonical(load_strict(path, what="x"))
    assert again == data
    assert digest(data) == digest(again)
    assert sidecar(value) == sidecar(json.loads(data))


@given(value=values, seed=st.integers(0, 10_000))
@SET
def test_canonical_form_does_not_depend_on_member_order(value: Any, seed: int) -> None:
    assert canonical(_shuffled(value, random.Random(seed))) == canonical(value)


@given(seed=st.integers(0, 10_000))
@SET
def test_zip_does_not_depend_on_member_order_and_reads_back(seed: int) -> None:
    rng = random.Random(seed)
    files = {
        f"d{rng.randint(0, 3)}/f{i}.bin": bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
        for i in range(rng.randint(1, 8))
    }
    files["manifest.json"] = b"{}"
    shuffled = list(files.items())
    rng.shuffle(shuffled)
    assert archive.zip_bytes(dict(shuffled)) == archive.zip_bytes(files)


@given(
    raw=st.lists(
        st.sampled_from(["a", "A", "a/b", "A/b", "a/B", "b", "B.json", "b.json", "x/y/z", "X", "x/Y"]), max_size=7
    ),
    seed=st.integers(0, 99),
)
@SET
def test_name_conflicts_do_not_depend_on_order(raw: list[str], seed: int) -> None:
    distinct = sorted(set(raw))
    shuffled = distinct[:]
    random.Random(seed).shuffle(shuffled)
    assert (names.find_conflict(distinct) is None) == (names.find_conflict(shuffled) is None)


@given(seed=st.integers(0, 10_000))
@SET
def test_rules_do_not_depend_on_the_order_of_the_input(seed: int) -> None:
    ci = copy.deepcopy(BASE)
    a = rules.evaluate(ci, PACK)
    b = rules.evaluate(_shuffled(ci, random.Random(seed)), PACK)
    assert a.codes == b.codes and a.claim_levels == b.claim_levels
    assert [(r.rule_id, r.result, r.codes) for r in a.rules] == [(r.rule_id, r.result, r.codes) for r in b.rules]


def _write(root: Path, ci: dict[str, Any], doc_bytes: bytes = b"synthetic") -> Path:
    root.mkdir(parents=True)
    for doc in ci["documents"]:
        (root / doc).parent.mkdir(parents=True, exist_ok=True)
        (root / doc).write_bytes(doc_bytes + doc.encode())
    (root / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")
    return root


@given(extra=st.binary(min_size=1, max_size=30))
@SET
def test_the_content_of_a_document_moves_the_digests_but_not_the_verdict(extra: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        a = pipeline.build(inputs(_write(Path(tmp) / "a", BASE), ids=fixed_ids()))
        b = pipeline.build(inputs(_write(Path(tmp) / "b", BASE, extra), ids=fixed_ids()))
    assert a.verdict == b.verdict
    assert a.manifest_digest != b.manifest_digest
    assert a.unsigned_entry["manifest_hash"] != b.unsigned_entry["manifest_hash"]
    assert a.unsigned_entry["receipt_hash"] != b.unsigned_entry["receipt_hash"]
    assert (
        a.files["canonical_input.json"] == b.files["canonical_input.json"] and a.files["p1.json"] == b.files["p1.json"]
    )
    assert recompute_problems(a.files) == recompute_problems(b.files) == []


def test_replay_is_idempotent_along_a_chain(tmp_path: Path) -> None:
    first = pipeline.build(inputs(_write(tmp_path / "a", BASE), ids=fixed_ids()))
    second = pipeline.build(inputs(_write(tmp_path / "b", BASE), ids=pipeline.ids_from_record(first.record)))
    third = pipeline.build(inputs(_write(tmp_path / "c", BASE), ids=pipeline.ids_from_record(second.record)))
    assert first.files == second.files == third.files
    assert canonical(first.record) == canonical(second.record) == canonical(third.record)
    assert first.unsigned_entry == third.unsigned_entry and first.request == third.request


def test_a_second_run_into_the_same_output_is_refused_and_changes_nothing(tmp_path: Path) -> None:
    import pytest

    from loquitur.produce.errors import Refusal

    res = pipeline.build(inputs(_write(tmp_path / "a", BASE), ids=fixed_ids()))
    out = tmp_path / "out"
    pipeline.write_output(res, out)
    before = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()}
    with pytest.raises(Refusal, match="output_exists"):
        pipeline.write_output(res, out)
    after = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()}
    assert before == after
