"""Property tests: determinism, totality, grounds, names, nonce."""

from __future__ import annotations

import copy
import importlib.util
import json
import random
import re
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st
from support import accept
from test_pipeline import FIX, fixed_ids, inputs

from loquitur.produce import names, pipeline
from loquitur.produce.bundle import recompute_problems
from loquitur.produce.entropy import generate_run_ids
from loquitur.produce.errors import Refusal
from loquitur.schemas import STATUS_TO_REGISTRY_VERDICT, load_reason_codes_catalog, status_for_codes

BASE = {n: json.loads((FIX / f"{n}.canonical_input.json").read_text(encoding="utf-8")) for n in ("e1", "e2")}
SETTINGS = settings(max_examples=25, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


def _write_set(root: Path, ci: dict[str, Any], rng: random.Random | None = None) -> Path:
    root.mkdir(parents=True)
    docs = list(ci["documents"])
    if rng:
        rng.shuffle(docs)
    for doc in docs:
        target = root / doc
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(f"synthetic document {doc}".encode())
    (root / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")
    return root


def _shuffled(value: Any, rng: random.Random) -> Any:
    if isinstance(value, dict):
        items = [(k, _shuffled(v, rng)) for k, v in value.items()]
        rng.shuffle(items)
        return dict(items)
    if isinstance(value, list):
        return [_shuffled(v, rng) for v in value]
    return value


@given(seed=st.integers(0, 10_000), which=st.sampled_from(["e1", "e2"]))
@SETTINGS
def test_determinism_under_ordering(seed: int, which: str) -> None:
    rng = random.Random(seed)
    ids = fixed_ids()
    with tempfile.TemporaryDirectory() as tmp:
        a = pipeline.build(inputs(_write_set(Path(tmp) / "a", BASE[which]), ids=ids))
        b = pipeline.build(inputs(_write_set(Path(tmp) / "b", _shuffled(BASE[which], rng), rng), ids=ids))
    assert a.files == b.files
    assert a.unsigned_entry == b.unsigned_entry and a.request == b.request


def _mutations() -> st.SearchStrategy[Any]:
    junk = st.sampled_from(["", " ", "abc", "10.2345", "-1", "1e3", "é", "9.99999999999999999999", "0.0000"])
    dates = st.dates(
        min_value=__import__("datetime").date(2025, 1, 1), max_value=__import__("datetime").date(2027, 12, 31)
    )
    claim = st.sampled_from(sorted(BASE["e1"]["claims"]))

    def delete_claim(c: str) -> Any:
        return lambda ci: ci["claims"].pop(c, None)

    def set_value(c: str, v: str) -> Any:
        return lambda ci: ci["claims"].setdefault(c, {"support": []}).update(value=v)

    def set_found(c: str, v: str) -> Any:
        return lambda ci: [e.update(found=v) for e in ci["claims"].get(c, {}).get("support", [])]

    def set_as_of(v: str) -> Any:
        return lambda ci: [m.update(as_of=v) for m in ci["documents"].values()]

    def drop_doc(i: int) -> Any:
        def f(ci: dict[str, Any]) -> None:
            keys = sorted(ci["documents"])
            if keys:
                ci["documents"].pop(keys[i % len(keys)])

        return f

    def clock(d: Any) -> Any:
        return lambda ci: ci.update(evaluation_clock=f"{d.isoformat()}T09:00:00Z")

    return st.one_of(
        st.builds(delete_claim, claim),
        st.builds(set_value, claim, junk),
        st.builds(set_found, claim, junk),
        st.builds(set_as_of, st.one_of(junk, dates.map(lambda d: d.isoformat()))),
        st.builds(drop_doc, st.integers(0, 5)),
        st.builds(clock, dates),
    )


# The last step runs the reference Python verifier, installed only where the acceptance job installs it.
_VERIFIER = importlib.util.find_spec("loquitur.verify") is not None


@pytest.mark.skipif(not _VERIFIER, reason="loquitur-verify is not installed: this property runs in the acceptance job")
@given(which=st.sampled_from(["e1", "e2"]), mutations=st.lists(_mutations(), max_size=3))
@SETTINGS
def test_totality_refuse_or_produce_a_bundle_the_verifier_accepts(which: str, mutations: list[Any]) -> None:
    ci = copy.deepcopy(BASE[which])
    for m in mutations:
        m(ci)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            res = pipeline.build(inputs(_write_set(Path(tmp) / "set", ci)))
        except Refusal as exc:
            event(f"refused:{exc.code}")
            return
        event("built")
        assert recompute_problems(res.files) == []
        # grounds: codes distinct and sorted, status equals the implied status, verdict mapped
        codes = list(res.verdict.codes)
        assert codes == sorted(set(codes)) and codes
        assert res.verdict.status == status_for_codes(codes)
        assert res.verdict.verdict == STATUS_TO_REGISTRY_VERDICT[res.verdict.status]
        assert res.verdict.status != "pass" or any(load_reason_codes_catalog().get(c).severity == "info" for c in codes)
        receipt = json.loads(res.files["verification_receipt.json"])
        assert receipt["reason_codes"] == codes == res.unsigned_entry["reason_codes"]
        assert not any(c.startswith("AUTHORIZATION_") for c in codes)
        # names
        for name in res.files:
            if name not in names.STRUCTURAL:
                assert names.is_portable_member_name(name) and not names.is_reserved(name)
        assert names.find_conflict(res.files) is None
        # the reference verifier establishes structure and integrity
        out = Path(tmp) / "out"
        pipeline.write_output(res, out)
        report = accept.run_python(out / "bundle", None, None, None)
        assert report.status == "OFFLINE_OK", report.raw
        assert report.raw["checks_established"] == ["structure", "integrity"]


def test_nonce_and_ids_are_fresh_and_independent() -> None:
    seen_nonce: set[str] = set()
    for _ in range(300):
        ids = generate_run_ids()
        assert re.fullmatch(r"[0-9a-f]{64}", ids.nonce)
        assert ids.nonce not in seen_nonce
        seen_nonce.add(ids.nonce)
        assert re.fullmatch(r"bundle_[0-9a-f]{32}", ids.bundle_id)
        assert re.fullmatch(r"reg_[0-9a-f]{32}", ids.registry_entry_id)
        assert re.fullmatch(r"vr_[0-9a-f]{32}", ids.receipt_id)
        tail = lambda s: s.split("_", 1)[1]  # noqa: E731
        assert len({tail(ids.bundle_id), tail(ids.registry_entry_id), tail(ids.receipt_id)}) == 3
        assert tail(ids.bundle_id) not in ids.nonce


@pytest.mark.parametrize("which", ["e1", "e2"])
def test_canonical_idempotence_of_every_json_member(which: str) -> None:
    from loquitur.produce.jsonio import canonical

    with tempfile.TemporaryDirectory() as tmp:
        res = pipeline.build(inputs(_write_set(Path(tmp) / "set", BASE[which])))
    for name, data in res.files.items():
        if name.endswith(".json"):
            assert canonical(json.loads(data)) == data, name
