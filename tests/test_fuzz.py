"""Fuzzing at every boundary the producer reads. The one property: a run ends on purpose with a
`Refusal` (or a result) and in no other way; no other exception, no traceback, whatever the bytes."""

from __future__ import annotations

import copy
import json
import tempfile
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st
from support.packs import write_pack
from support.signer import TestSigner
from test_pipeline import FIX, SALT, fixed_ids, inputs

from loquitur.produce import cli, pipeline
from loquitur.produce.bundle import recompute_problems
from loquitur.produce.errors import Refusal
from loquitur.produce.signing import RESPONSE_SCHEMA, accept_signature, build_request
from loquitur.schemas import STATUS_TO_REGISTRY_VERDICT, status_for_codes

FUZZ = settings(max_examples=60, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
BASE = json.loads((FIX / "e2.canonical_input.json").read_text(encoding="utf-8"))
PACK = json.loads((FIX / "policy-pack.json").read_text(encoding="utf-8"))

json_scalars = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-(2**70), 2**70),
    st.floats(allow_nan=False, allow_infinity=True),
    st.text(max_size=40),
    st.sampled_from(["", " ", "\ufeff", "\u0000", "9,645", "2026-02-30", "EUR", "monthly", "0", "00", "1e3", "-0"]),
)
json_values = st.recursive(
    json_scalars,
    lambda c: st.one_of(st.lists(c, max_size=4), st.dictionaries(st.text(max_size=12), c, max_size=4)),
    max_leaves=12,
)


def _leaves(node: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    out = [path]
    if isinstance(node, dict):
        for k, v in node.items():
            out += _leaves(v, (*path, k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += _leaves(v, (*path, i))
    return out


def _replace(doc: Any, path: tuple[Any, ...], value: Any) -> Any:
    if not path:
        return value
    node = doc
    for key in path[:-1]:
        node = node[key]
    if value is DELETE:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return doc


DELETE = object()


def _write_set(root: Path, ci_text: str | bytes, docs: bool = True) -> Path:
    root.mkdir(parents=True)
    if docs:
        for doc in BASE["documents"]:
            (root / doc).parent.mkdir(parents=True, exist_ok=True)
            (root / doc).write_bytes(b"synthetic")
    (root / "canonical_input.json").write_bytes(
        ci_text if isinstance(ci_text, bytes) else ci_text.encode("utf-8", "surrogatepass")
    )
    return root


def _build(root: Path) -> pipeline.BuildResult | None:
    try:
        return pipeline.build(inputs(root, ids=fixed_ids()))
    except Refusal as exc:
        event(f"refused:{exc.code}")
        return None


@given(data=st.binary(max_size=600))
@FUZZ
def test_arbitrary_bytes_as_the_canonical_input(data: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        assert _build(_write_set(Path(tmp) / "s", data)) is None  # random bytes are never a valid input


@given(
    which=st.integers(0, 10_000),
    value=st.one_of(json_values, st.just(DELETE)),
)
@FUZZ
def test_one_node_of_a_valid_input_replaced_or_deleted(which: int, value: Any) -> None:
    ci = copy.deepcopy(BASE)
    paths = [p for p in _leaves(ci) if p]
    path = paths[which % len(paths)]
    ci = _replace(ci, path, value)
    try:
        text = json.dumps(ci, allow_nan=True)
    except (TypeError, ValueError):
        return
    with tempfile.TemporaryDirectory() as tmp:
        res = _build(_write_set(Path(tmp) / "s", text))
        if res is not None:
            event("built")
            from loquitur.produce.bundle import recompute_problems

            assert recompute_problems(res.files) == []


POOL = [
    "monthly",
    "weekly",
    "daily",
    "quarterly",
    "share_class",
    "fund",
    "EUR",
    "USD",
    "2026-09-30",
    "2026-08-31",
    "2027-01-01",
    "2026-02-28",
    "10.2345",
    "9.6450",
    "0",
    "1000000.0000",
    "10234500.00",
    "administrator_calculated",
    "mark_to_model",
    "third_party_valuation",
    "administrator",
    "manager",
    "other_disclosed",
    "administrator_nav_statement",
    "fund_valuation_policy",
    "unit_register_extract",
    "independent_valuation_report",
    "documents/valuation_policy.pdf",
    "p.1",
    "",
]


@given(picks=st.lists(st.tuples(st.integers(0, 10_000), st.sampled_from(POOL)), min_size=1, max_size=4))
@FUZZ
def test_plausible_value_swaps_reach_the_rules(picks: list[tuple[int, str]]) -> None:
    """Replace string leaves by other plausible strings, so that the rules (not the shape check) decide."""

    ci = copy.deepcopy(BASE)
    for which, value in picks:
        strings = [p for p in _leaves(ci) if p and isinstance(_get(ci, p), str)]
        ci = _replace(ci, strings[which % len(strings)], value)
    with tempfile.TemporaryDirectory() as tmp:
        res = _build(_write_set(Path(tmp) / "s", json.dumps(ci)))
        if res is not None:
            event("built:" + res.verdict.verdict)
            _assert_one_verdict(res)


def _assert_one_verdict(res: pipeline.BuildResult) -> None:
    """A bundle that was built recomputes, and every object of it states the one verdict its codes give."""

    assert recompute_problems(res.files) == []
    codes = list(res.verdict.codes)
    assert res.verdict.status == status_for_codes(codes)
    assert res.verdict.verdict == STATUS_TO_REGISTRY_VERDICT[res.verdict.status]
    summary = json.loads(res.files["verification_summary.json"])
    receipt = json.loads(res.files["verification_receipt.json"])
    assert summary["status"] == res.verdict.status and summary["reason_codes"] == codes
    assert receipt["status"] == res.verdict.status and receipt["reason_codes"] == codes
    assert res.unsigned_entry["verdict"] == res.verdict.verdict and res.unsigned_entry["reason_codes"] == codes
    assert set(codes) == res.evaluation.codes | {"INTEGRITY_OK"}


def _get(doc: Any, path: tuple[Any, ...]) -> Any:
    for key in path:
        doc = doc[key]
    return doc


@given(text=st.text(max_size=300))
@FUZZ
def test_arbitrary_text_as_the_canonical_input(text: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        assert _build(_write_set(Path(tmp) / "s", text)) is None


@given(which=st.integers(0, 10_000), value=st.one_of(json_values, st.just(DELETE)))
@FUZZ
def test_one_node_of_the_pack_replaced_or_deleted(which: int, value: Any) -> None:
    pack = copy.deepcopy(PACK)
    paths = [p for p in _leaves(pack) if p]
    pack = _replace(pack, paths[which % len(paths)], value)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            pack_path = write_pack(Path(tmp) / "pack" / "pack.json", pack)
        except (TypeError, ValueError):
            return
        root = _write_set(Path(tmp) / "s", json.dumps(BASE))
        base = inputs(root, ids=fixed_ids())
        try:
            pipeline.build(pipeline.BuildInputs(**{**base.__dict__, "pack_path": pack_path}))
            event("built")
        except Refusal as exc:
            event(f"refused:{exc.code}")


@given(
    response=st.dictionaries(
        st.sampled_from(["key_id", "signature_hex", "signature_der_hex", "public_key_hex", "digest_hex", "extra"]),
        json_values,
        max_size=6,
    )
)
@FUZZ
def test_arbitrary_signature_responses(response: dict[str, Any]) -> None:
    signer = TestSigner()
    with tempfile.TemporaryDirectory() as tmp:
        res = pipeline.build(inputs(_write_set(Path(tmp) / "s", json.dumps(BASE)), signer, ids=fixed_ids()))
    response = {**response}
    response.setdefault("key_id", signer.key_id)
    response.setdefault("response_schema", RESPONSE_SCHEMA)
    try:
        signed, _ = accept_signature(res.unsigned_entry, build_request(res.unsigned_entry), response)
    except Refusal:
        return
    # accepted only with a well-formed low-S signature that verifies under a key it carried
    value = signed["signature"]["signature"]
    assert (
        len(value) == 128 and int(value[64:], 16) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
    )


@given(
    args=st.lists(
        st.sampled_from(
            [
                "build",
                "finish",
                "pack-digest",
                "--evidence",
                "--pack",
                "--out",
                "--salt-file",
                "--issuer-id",
                "--issuer-key-id",
                "--issued-at",
                "--zip",
                "--replay",
                "--fail-on",
                "WARN",
                "--json",
                "--signature",
                "--public-key-hex",
                "",
                " ",
                "x",
                "-",
                "--",
            ]
        )
        | st.text(max_size=12),
        max_size=14,
    )
)
@FUZZ
def test_arbitrary_command_lines_end_in_a_defined_exit_code(args: list[str]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        import os

        old = os.getcwd()
        os.chdir(tmp)
        try:
            code = cli.main(args)
        finally:
            os.chdir(old)
    assert code in (0, 1, 5, 64)


@given(salt=st.text(max_size=100))
@FUZZ
def test_arbitrary_salt_files(salt: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "salt.txt"
        path.write_bytes(salt.encode("utf-8", "surrogatepass"))
        try:
            got = cli._read_salt(path)
        except Refusal:
            return
        assert got == salt.rstrip("\r\n") and len(got) == 64 and got == got.lower()
    assert SALT  # keep the import used
