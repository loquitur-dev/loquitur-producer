from __future__ import annotations

import pytest

from loquitur.produce import bundle
from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import canonical, digest

NONCE = "ab" * 32


def _files() -> dict[str, bytes]:
    ci = {"a": 1, "b": "x"}
    members = {"canonical_input.json": canonical(ci)}
    p1 = bundle.build_p1(ci)
    members["p1.json"] = canonical(p1)
    members["p1.sha256"] = bundle.sidecar(p1)
    manifest = bundle.build_manifest("bundle_t", NONCE, members)
    return {**members, "manifest.json": canonical(manifest), "manifest.sha256": bundle.sidecar(manifest)}


def test_p1_has_no_ik() -> None:
    p1 = bundle.build_p1({"k": "v"})
    assert set(p1) == {"s", "v", "ih"}
    assert p1["ih"] == digest(canonical({"k": "v"}))


def test_consistent_bundle_has_no_problems() -> None:
    assert bundle.recompute_problems(_files()) == []


def test_changed_byte_is_found() -> None:
    files = _files()
    files["canonical_input.json"] = files["canonical_input.json"] + b" "
    assert any("canonical_input.json" in p for p in bundle.recompute_problems(files))


def test_undeclared_member_is_found() -> None:
    files = _files()
    files["extra.txt"] = b"x"
    assert any("undeclared" in p for p in bundle.recompute_problems(files))


def test_sidecar_has_no_newline() -> None:
    s = bundle.sidecar({"a": 1})
    assert len(s) == 64 and not s.endswith(b"\n")


@pytest.mark.parametrize(
    "name", ["attestations/a.json", "document_index.json", "p1.json.", "manifest.json", "envelope_env1.json"]
)
def test_refused_member_names(name: str) -> None:
    with pytest.raises(Refusal):
        bundle.build_manifest("b", NONCE, {name: b"x"})


def test_bad_nonce_and_empty_refused() -> None:
    with pytest.raises(Refusal):
        bundle.build_manifest("b", "AB" * 32, {"x.json": b"1"})
    with pytest.raises(Refusal):
        bundle.build_manifest("b", NONCE, {})


@pytest.mark.parametrize("bundle_id", ["", " ", "\ufeff", "\u3000\ufeff"])
def test_a_bundle_id_of_whitespace_set_w_is_refused(bundle_id: str) -> None:
    # U+FEFF is in W (bundle-objects.md section 2) and str.strip() keeps it.
    with pytest.raises(Refusal, match="bad_bundle_id"):
        bundle.build_manifest(bundle_id, NONCE, {"canonical_input.json": b"{}"})
