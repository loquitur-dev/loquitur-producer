"""Negative controls, systematically: every member and every entry field, changed or removed, must
stop the run from reaching OFFLINE_OK in both reference verifiers, and the two must agree.

A harness that cannot fail proves nothing. The first test of the module shows the unmodified bundle
does reach OFFLINE_OK, so each control below changes a verdict that was otherwise good.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from support import accept
from support.signer import TestSigner
from test_acceptance import Produced, ts_dist  # noqa: F401

pytestmark = pytest.mark.acceptance

STRUCTURAL = {"manifest.json", "manifest.sha256", "verification_receipt.json", "envelope_env1.json", "envelope.sha256"}


@pytest.fixture(scope="module")
def good(tmp_path_factory: pytest.TempPathFactory, ref_dir: Path) -> Produced:  # noqa: ARG001
    return Produced(tmp_path_factory.mktemp("controls"), "e1")


def _copy(good: Produced, tmp_path: Path) -> Path:
    target = tmp_path / "bundle"
    shutil.copytree(good.bundle, target)
    return target


def _run(good: Produced, bundle: Path, ts_dist: Path, entry: Path | None = None) -> tuple[accept.Report, accept.Report]:
    args = (bundle, entry or good.entry_path, good.registry_path, good.roots_path)
    py, ts = accept.run_python(*args), accept.run_ts(ts_dist, *args)
    assert py.surface() == ts.surface(), (py.raw, ts.raw)
    return py, ts


def test_the_unmodified_bundle_is_ok(good: Produced, ts_dist: Path, tmp_path: Path) -> None:  # noqa: F811
    py, _ = _run(good, good.bundle, ts_dist)
    assert py.status == "OFFLINE_OK"


def _members(good: Produced) -> list[str]:
    return sorted(p.relative_to(good.bundle).as_posix() for p in good.bundle.rglob("*") if p.is_file())


@pytest.mark.parametrize("how", ["delete", "append", "flip_first_byte", "truncate", "empty"])
def test_every_member_changed_or_removed_blocks_ok(good: Produced, ts_dist: Path, tmp_path: Path, how: str) -> None:  # noqa: F811
    members = _members(good)
    assert len(members) >= 14
    for member in members:
        bundle = _copy(good, tmp_path / member.replace("/", "_") / how)
        target = bundle / member
        data = target.read_bytes()
        if how == "delete":
            target.unlink()
        elif how == "append":
            target.write_bytes(data + b"x")
        elif how == "flip_first_byte":
            target.write_bytes(bytes([data[0] ^ 0x01]) + data[1:])
        elif how == "truncate":
            target.write_bytes(data[: max(1, len(data) // 2)])
        else:
            target.write_bytes(b"")
        py, _ = _run(good, bundle, ts_dist)
        assert py.status != "OFFLINE_OK", (member, how)
        if member not in STRUCTURAL:  # a declared member that changed fails the manifest layer
            assert py.status == "OFFLINE_FAIL", (member, how)


def test_whitespace_around_a_canonical_digest_member_is_not_a_change(
    good: Produced, ts_dist: Path, tmp_path: Path
) -> None:  # noqa: F811
    """The manifest, the receipt and the envelope are committed by the digest of their canonical form, so
    a trailing newline changes no value. Both verifiers agree that it is not a change; declared members
    (digest of raw bytes) are different: see the test above."""

    for member in ("manifest.json", "verification_receipt.json", "envelope_env1.json"):
        bundle = _copy(good, tmp_path / member)
        (bundle / member).write_bytes((bundle / member).read_bytes() + b"\n")
        py, _ = _run(good, bundle, ts_dist)
        assert py.status == "OFFLINE_OK", member


def test_an_added_member_blocks_ok_and_a_reserved_one_is_reported(
    good: Produced, ts_dist: Path, tmp_path: Path
) -> None:  # noqa: F811
    for name in ("extra.txt", "attestations/a.json", "document_index.json", "envelope.json", "bundle_meta.json"):
        bundle = _copy(good, tmp_path / name.replace("/", "_"))
        (bundle / name).parent.mkdir(parents=True, exist_ok=True)
        (bundle / name).write_bytes(b"{}")
        py, _ = _run(good, bundle, ts_dist)
        assert py.status == "OFFLINE_REVIEW", name


def test_every_entry_field_changed_blocks_ok(good: Produced, ts_dist: Path, tmp_path: Path) -> None:  # noqa: F811
    entry = json.loads(good.entry_path.read_text(encoding="utf-8"))
    assert len(entry) >= 18
    for field, value in entry.items():
        mutated: dict[str, Any] = dict(entry)
        if field == "signature":
            sig = dict(value)
            sig["signature"] = ("0" if sig["signature"][0] != "0" else "1") + sig["signature"][1:]
            mutated[field] = sig
        elif isinstance(value, list):
            mutated[field] = [*value, "INTEGRITY_OK"] if "INTEGRITY_OK" not in value else value[:-1] + ["NEEDS_REVIEW"]
        elif isinstance(value, str):
            mutated[field] = value + "x"
        else:
            mutated[field] = None
        path = tmp_path / f"{field}.json"
        path.write_text(json.dumps(mutated), encoding="utf-8")
        py, _ = _run(good, good.bundle, ts_dist, path)
        assert py.status != "OFFLINE_OK", field


def test_the_entry_without_its_signature_or_with_another_algorithm_blocks_ok(
    good: Produced, ts_dist: Path, tmp_path: Path
) -> None:  # noqa: F811
    entry = json.loads(good.entry_path.read_text(encoding="utf-8"))
    unsigned = {k: v for k, v in entry.items() if k != "signature"}
    other_alg = {**entry, "signature": {**entry["signature"], "algorithm": "ed25519"}}
    for name, doc in (("unsigned", unsigned), ("ed25519", other_alg)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        py, _ = _run(good, good.bundle, ts_dist, path)
        assert py.status != "OFFLINE_OK", name


def test_trust_material_controls(good: Produced, ts_dist: Path, tmp_path: Path) -> None:  # noqa: F811
    registry = json.loads(good.registry_path.read_text(encoding="utf-8"))
    roots = json.loads(good.roots_path.read_text(encoding="utf-8"))
    cases: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    revoked = json.loads(json.dumps(registry))
    revoked["entries"][0]["status"] = "revoked"
    cases["entry key revoked (registry altered after signing)"] = (revoked, roots)
    other_root = TestSigner("root-key-1")
    _, other_roots = accept.make_trust(good.issuer, other_root, json.loads(good.entry_path.read_text(encoding="utf-8")))
    cases["a root that did not sign the registry"] = (registry, other_roots)
    expired_roots = json.loads(json.dumps(roots))
    expired_roots["roots"][0]["not_after"] = "2026-09-10T00:00:00Z"
    cases["root window ended before the evaluation time"] = (registry, expired_roots)
    for name, (reg, rts) in cases.items():
        rp, tp = tmp_path / "r.json", tmp_path / "t.json"
        rp.write_text(json.dumps(reg), encoding="utf-8")
        tp.write_text(json.dumps(rts), encoding="utf-8")
        args = (good.bundle, good.entry_path, rp, tp)
        py, ts = accept.run_python(*args), accept.run_ts(ts_dist, *args)
        assert py.surface() == ts.surface(), name
        assert py.status != "OFFLINE_OK", name
