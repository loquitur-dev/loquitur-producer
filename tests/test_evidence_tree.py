"""Malformed evidence trees: odd names, links, extra and missing files. Closed failure: a refusal that
names the cause, nothing written, never an unhandled exception and never a bundle."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import pytest
from test_pipeline import FIX, fixed_ids, inputs, make_set

from loquitur.produce import pipeline
from loquitur.produce.errors import Refusal

BASE = json.loads((FIX / "e1.canonical_input.json").read_text(encoding="utf-8"))
NAMES = [
    "attestations/a.pdf", "document_index.json", "claims_openings.json", "manifest.json", "MANIFEST.JSON",
    "envelope_env1.json", "verification_receipt.json", "p1.json", "documents/a b.pdf", "documents/café.pdf",
    "documents/CON.pdf", "documents/aux", "documents/x.", "documents/-x.pdf", "documents/../x.pdf", "../x.pdf",
    "/etc/passwd", "documents\\x.pdf", "documents/x:y.pdf", "documents//x.pdf", "documents/", "", ".", "..", "a" * 300,
    "documents/\u202e.pdf", "documents/x\x00.pdf", "Documents/a.pdf",
]  # fmt: skip


def _set(root: Path, docs: dict[str, dict[str, str]], create: bool = True) -> Path:
    ci = copy.deepcopy(BASE)
    ci["documents"] = docs
    for claim in ci["claims"].values():
        claim["support"] = []
    root.mkdir(parents=True)
    (root / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")
    if create:
        for name in docs:
            try:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"x")
            except (OSError, ValueError):
                pass
    return root


@pytest.mark.parametrize("name", NAMES)
def test_odd_document_names_are_refused_with_a_cause(tmp_path: Path, name: str) -> None:
    docs = {name: {"class": "administrator_nav_statement", "as_of": "2026-08-31"}}
    root = _set(tmp_path / "set", docs)
    out = tmp_path / "out"
    try:
        res = pipeline.build(inputs(root, ids=fixed_ids()))
    except Refusal as exc:
        assert exc.code and exc.message
        assert not out.exists()
        return
    # accepted only if the name is a portable member name that is not reserved
    from loquitur.produce import names

    assert all(
        names.is_portable_member_name(m) and not names.is_reserved(m) for m in res.files if m not in names.STRUCTURAL
    )


TAKEN = [
    "policy/policy-pack.json", "Policy/Policy-Pack.JSON", "canonical_input.json", "p1.json", "P1.SHA256",
    "coverage_summary.json", "lineage_summary.json", "change_summary.json", "verification_summary.json",
    "subject_ref_opening.json", "VERIFICATION_RECEIPT.json", "Envelope_Env1.json", "envelope.sha256",
    "p1.json/a.pdf", "policy",
]  # fmt: skip


@pytest.mark.parametrize("name", TAKEN)
def test_a_document_never_takes_the_name_of_a_producer_member(tmp_path: Path, name: str) -> None:
    # The fund_nav e1 input with its valuation policy renamed: the build would replace the pack, the input or a
    # summary with the document, or the document with it, and still report a consistent bundle.
    old = "documents/valuation_policy.pdf"
    src = json.loads(json.dumps(BASE).replace(json.dumps(old), json.dumps(name)))
    assert name in src["documents"] and old not in src["documents"]
    root = tmp_path / "set"
    root.mkdir()
    (root / "canonical_input.json").write_text(json.dumps(src), encoding="utf-8")
    for doc in src["documents"]:
        if doc == "canonical_input.json":
            continue
        target = root / doc
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"synthetic document")
    with pytest.raises(Refusal) as info:
        pipeline.build(inputs(root, ids=fixed_ids()))
    assert info.value.code == "document_name_taken", info.value.message


def test_a_document_in_the_pack_directory_keeps_its_own_name() -> None:
    pipeline.check_document_names(["policy/annex.pdf", "documents/p1.json.pdf", "documents/policy-pack.json"])


def test_case_variants_of_one_name_conflict(tmp_path: Path) -> None:
    docs = {
        "documents/a.pdf": {"class": "administrator_nav_statement", "as_of": "2026-08-31"},
        "documents/A.PDF": {"class": "fund_valuation_policy", "as_of": "2026-01-15"},
    }
    root = _set(tmp_path / "set", docs, create=False)
    (root / "documents").mkdir(exist_ok=True)
    (root / "documents" / "a.pdf").write_bytes(b"x")
    with pytest.raises(Refusal):
        pipeline.build(inputs(root, ids=fixed_ids()))


def test_a_link_in_the_evidence_set_is_never_followed(tmp_path: Path) -> None:
    docs = {"documents/a.pdf": {"class": "administrator_nav_statement", "as_of": "2026-08-31"}}
    root = _set(tmp_path / "set", docs, create=False)
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(b"secret outside the set")
    (root / "documents").mkdir()
    try:
        os.symlink(outside, root / "documents" / "a.pdf")
    except (OSError, NotImplementedError):
        pytest.skip("this host does not allow creating a symbolic link")
    with pytest.raises(Refusal, match="evidence_link"):
        pipeline.build(inputs(root, ids=fixed_ids()))


def test_missing_extra_and_non_regular_files_are_refused(tmp_path: Path) -> None:
    docs: dict[str, Any] = {"documents/a.pdf": {"class": "administrator_nav_statement", "as_of": "2026-08-31"}}
    root = _set(tmp_path / "a", docs)
    (root / "documents" / "a.pdf").unlink()
    with pytest.raises(Refusal, match="document_missing"):
        pipeline.build(inputs(root, ids=fixed_ids()))
    root = _set(tmp_path / "b", docs)
    (root / "documents" / "extra.pdf").write_bytes(b"x")
    with pytest.raises(Refusal, match="document_unlisted"):
        pipeline.build(inputs(root, ids=fixed_ids()))
    root = _set(tmp_path / "c", docs)
    (root / "canonical_input.json").unlink()
    with pytest.raises(Refusal):
        pipeline.build(inputs(root, ids=fixed_ids()))
    with pytest.raises(Refusal, match="not found|evidence_dir"):
        pipeline.build(inputs(tmp_path / "does-not-exist", ids=fixed_ids()))


def test_oversize_members_and_too_many_documents_are_refused(tmp_path: Path) -> None:
    docs = {
        f"documents/d{i:03d}.pdf": {"class": "portfolio_holdings_report", "as_of": "2026-08-31"} for i in range(520)
    }
    root = _set(tmp_path / "many", docs)
    # The input schema of the release bounds the documents at 256, below the bundle's own bound of file entries.
    with pytest.raises(Refusal, match="input_shape.*maxProperties"):
        pipeline.build(inputs(root, ids=fixed_ids()))
    docs = {"documents/big.pdf": {"class": "administrator_nav_statement", "as_of": "2026-08-31"}}
    root = _set(tmp_path / "big", docs)
    (root / "documents" / "big.pdf").write_bytes(b"0" * (20 * 1024 * 1024 + 1))
    with pytest.raises(Refusal, match="member_too_large"):
        pipeline.build(inputs(root, ids=fixed_ids()))


def test_the_tree_is_inspected_before_the_canonical_input_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docs = {"documents/a.pdf": {"class": "administrator_nav_statement", "as_of": "2026-08-31"}}
    read: list[Path] = []
    original = pipeline.load_strict

    def spy(path: Path, **options: Any) -> Any:
        read.append(path)
        return original(path, **options)

    monkeypatch.setattr(pipeline, "load_strict", spy)
    root = _set(tmp_path / "big", docs)
    (root / "canonical_input.json").write_bytes(b" " * (20 * 1024 * 1024 + 1))
    with pytest.raises(Refusal, match="member_too_large"):
        pipeline.build(inputs(root, ids=fixed_ids()))
    assert read == []
    root = _set(tmp_path / "linked", docs)
    real = tmp_path / "outside.json"
    (root / "canonical_input.json").replace(real)
    try:
        os.symlink(real, root / "canonical_input.json")
    except (OSError, NotImplementedError):
        pytest.skip("this host does not allow creating a symbolic link")
    with pytest.raises(Refusal, match="evidence_link"):
        pipeline.build(inputs(root, ids=fixed_ids()))
    assert read == []


def _grow(path: Path, size: int) -> None:
    """The same JSON document with blank space after it, up to ``size`` bytes."""

    data = path.read_bytes()
    path.write_bytes(data + b" " * (size - len(data)))


def test_a_canonical_input_that_grows_after_the_scan_is_held_to_the_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_set(tmp_path)
    ci = root / "canonical_input.json"
    small = ci.stat().st_size
    documents = sum(p.stat().st_size for p in (root / "documents").iterdir())
    original = pipeline.scan_evidence
    grown = 4_000_000  # far above every other member and their total, so only the canonical input meets a bound

    def scan_then_grow(evidence_dir: Path) -> Any:
        tree = original(evidence_dir)
        assert tree["canonical_input.json"] == small
        _grow(ci, grown)
        return tree

    def build() -> Any:
        pristine = ci.read_bytes()[:small]
        ci.write_bytes(pristine)
        return pipeline.build(inputs(root, ids=fixed_ids()))

    monkeypatch.setattr(pipeline, "scan_evidence", scan_then_grow)
    monkeypatch.setattr(pipeline.bundle, "MAX_MEMBER_BYTES", grown)
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", grown + documents)
    build()  # exactly at both bounds
    monkeypatch.setattr(pipeline.bundle, "MAX_MEMBER_BYTES", grown - 1)
    with pytest.raises(Refusal, match="member_too_large"):
        build()
    monkeypatch.setattr(pipeline.bundle, "MAX_MEMBER_BYTES", grown)
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", grown + documents - 1)
    with pytest.raises(Refusal, match="bundle_too_large"):
        build()


def test_every_read_is_bounded_also_when_a_file_grows_after_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "set"
    (root / "documents").mkdir(parents=True)
    (root / "documents" / "a.pdf").write_bytes(b"a" * 64)
    (root / "documents" / "b.pdf").write_bytes(b"b" * 64)
    names = ["documents/a.pdf", "documents/b.pdf"]
    stale = {"canonical_input.json": 10, "documents/a.pdf": 1, "documents/b.pdf": 1}  # sizes seen before they grew
    monkeypatch.setattr(pipeline.bundle, "MAX_MEMBER_BYTES", 64)
    assert sorted(pipeline.read_evidence(root, names, stale)) == names
    monkeypatch.setattr(pipeline.bundle, "MAX_MEMBER_BYTES", 63)
    with pytest.raises(Refusal, match="member_too_large"):
        pipeline.read_evidence(root, names, stale)
    monkeypatch.setattr(pipeline.bundle, "MAX_MEMBER_BYTES", 64)
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", 10 + 128)  # exactly the input and both documents
    assert sorted(pipeline.read_evidence(root, names, stale)) == names
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", 10 + 127)
    with pytest.raises(Refusal, match="bundle_too_large"):
        pipeline.read_evidence(root, names, stale)


def test_the_sizes_of_the_scan_are_bounded_before_any_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "set"
    (root / "documents").mkdir(parents=True)
    (root / "canonical_input.json").write_bytes(b"{}")
    (root / "documents" / "a.pdf").write_bytes(b"a" * 100)
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", 102)
    assert pipeline.scan_evidence(root) == {"canonical_input.json": 2, "documents/a.pdf": 100}
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", 101)
    with pytest.raises(Refusal, match="bundle_too_large"):
        pipeline.scan_evidence(root)


def test_the_bounds_hold_for_the_bundle_with_its_structural_members(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = make_set(tmp_path)
    built = pipeline.build(inputs(root, ids=fixed_ids()))
    total = sum(len(d) for d in built.files.values())
    declared = len(json.loads(built.files["manifest.json"])["files"])
    assert len(built.files) > declared  # manifest, sidecars, receipt and envelope are not declared
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", total)
    assert pipeline.build(inputs(root, ids=fixed_ids())).files == built.files
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", total - 1)
    with pytest.raises(Refusal, match="bundle_too_large.*structural"):
        pipeline.build(inputs(root, ids=fixed_ids()))
    monkeypatch.setattr(pipeline.bundle, "MAX_TOTAL_BYTES", total)
    monkeypatch.setattr(pipeline.bundle, "MAX_FILE_ENTRIES", len(built.files) - 1)
    with pytest.raises(Refusal, match="too_many_members"):
        pipeline.build(inputs(root, ids=fixed_ids()))
