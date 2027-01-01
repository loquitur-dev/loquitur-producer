from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from support.packs import write_pack
from support.signer import TestSigner

from loquitur.produce import pipeline
from loquitur.produce.bundle import recompute_problems
from loquitur.produce.entropy import RunIds, generate_run_ids
from loquitur.produce.entry import subject_ref_hash
from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import canonical, digest
from loquitur.produce.signing import RESPONSE_SCHEMA, accept_signature, signing_message

FIX = Path(__file__).parent / "fixtures" / "fund_nav"
SALT = bytes(range(32)).hex()  # 0001...1e1f


def fixed_ids(seed: int = 1) -> RunIds:
    counter = iter(range(seed * 1000, seed * 1000 + 100))
    return generate_run_ids(lambda n: bytes((next(counter) % 256) for _ in range(n)))


def make_set(tmp_path: Path, name: str = "e1", mutate: Any = None, fixtures: Path = FIX) -> Path:
    src = json.loads((fixtures / f"{name}.canonical_input.json").read_text(encoding="utf-8"))
    if mutate:
        mutate(src)
    root = tmp_path / "set"
    root.mkdir(parents=True)
    (root / "canonical_input.json").write_text(json.dumps(src), encoding="utf-8")
    for doc in src["documents"]:
        target = root / doc
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(f"synthetic document {doc}".encode())
    return root


def inputs(root: Path, signer: TestSigner | None = None, **kw: Any) -> pipeline.BuildInputs:
    return pipeline.BuildInputs(
        evidence_dir=root,
        pack_path=kw.pop("pack_path", FIX / "policy-pack.json"),
        issuer_id="issuer_synthetic_demo",
        issuer_key_id=(signer.key_id if signer else "test-key-1"),
        salt_hex=SALT,
        issued_at="2026-09-14T10:00:00Z",
        ids=kw.pop("ids", fixed_ids()),
        **kw,
    )


def test_subject_ref_hash_worked_example() -> None:
    assert (
        subject_ref_hash("example", "subject-0001", SALT)
        == "sha256:8cd0973fe7841d9ba5788ae768fd6ba3fbdc44c3d7b6f1167a42af335fed70b4"
    )


def test_build_e1_is_consistent_and_a_pass(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path)))
    assert res.verdict.verdict == "PASS"
    assert set(res.verdict.codes) == {
        "INTEGRITY_OK",
        "REQUIRED_CLAIMS_PRESENT",
        "REQUIRED_EVIDENCE_PRESENT",
        "FRESHNESS_OK",
    }
    assert recompute_problems(res.files) == []
    manifest = json.loads(res.files["manifest.json"])
    assert "verification_receipt.json" not in manifest["files"]
    assert "policy/policy-pack.json" in manifest["files"] and "p1.json" in manifest["files"]
    assert json.loads(res.files["p1.json"]).keys() == {"s", "v", "ih"}
    receipt = json.loads(res.files["verification_receipt.json"])
    assert receipt["policy_pack_sha256"] == digest(res.files["policy/policy-pack.json"]) == res.pack.sha256
    assert res.unsigned_entry["manifest_hash"] == receipt["manifest_sha256"] == res.manifest_digest
    assert res.unsigned_entry["receipt_hash"] == digest(res.files["verification_receipt.json"])
    assert "signature" not in res.unsigned_entry
    assert set(json.loads(res.files["envelope_env1.json"])) == {
        "s",
        "v",
        "bundle_id",
        "bundle_manifest_sha256",
        "p1_sha256",
    }
    assert "subject_ref_opening.json" not in res.files and "change_summary.json" not in res.files


def test_build_is_deterministic(tmp_path: Path) -> None:
    a = pipeline.build(inputs(make_set(tmp_path / "a")))
    b = pipeline.build(inputs(make_set(tmp_path / "b")))
    assert a.files == b.files
    assert canonical(a.unsigned_entry) == canonical(b.unsigned_entry)


def test_e2_has_change_and_lineage(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path, "e2")))
    assert res.verdict.verdict == "WARN"
    assert "change_summary.json" in res.files
    assert json.loads(res.files["lineage_summary.json"])["continuity_status"] == "linked"


def test_opening_recomputes_the_entry_hash(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path), include_opening=True))
    opening = json.loads(res.files["subject_ref_opening.json"])
    assert subject_ref_hash(opening["scheme"], opening["id"], opening["salt"]) == res.unsigned_entry["subject_ref_hash"]
    assert "subject_ref_opening.json" in json.loads(res.files["manifest.json"])["files"]


def test_salt_is_absent_from_the_bundle_unless_the_opening_is_requested(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path)))
    blob = b"".join(res.files.values()) + canonical(res.unsigned_entry) + canonical(res.record)
    assert SALT.encode() not in blob


def test_summaries_validate_against_the_published_schemas(tmp_path: Path) -> None:
    from loquitur.schemas import validate_instance, verdict_grounds_errors

    res = pipeline.build(inputs(make_set(tmp_path, "e2")))
    for name, kind in (
        ("coverage_summary.json", "coverage_summary"),
        ("lineage_summary.json", "lineage_summary"),
        ("change_summary.json", "change_summary"),
        ("verification_summary.json", "verification_summary"),
    ):
        doc = json.loads(res.files[name])
        result = validate_instance(kind, doc)
        assert result.ok, (name, [(e.path, e.code) for e in result.errors])
    assert verdict_grounds_errors(json.loads(res.files["verification_summary.json"])) == []


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("bundle_id", 42),
        ("bundle_id", {"isin": "XX0000000000"}),
        ("bundle_id", ""),
        ("valuation_date", 20260731),
        ("manifest_sha256", 7),
        ("manifest_sha256", "sha256:abc"),
    ],
)
def test_a_predecessor_member_of_the_wrong_form_is_refused(tmp_path: Path, member: str, value: Any) -> None:
    root = make_set(tmp_path, "e2", mutate=lambda ci: ci["predecessor"].__setitem__(member, value))
    with pytest.raises(Refusal) as info:
        pipeline.build(inputs(root))
    assert info.value.code == "input_shape" and member in info.value.message


def test_a_summary_that_breaks_its_schema_is_never_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    build_lineage = pipeline.build_lineage

    def broken(*args: Any) -> dict[str, Any]:
        return {**build_lineage(*args), "previous_bundle_id": 42}

    monkeypatch.setattr(pipeline, "build_lineage", broken)
    with pytest.raises(Refusal) as info:
        pipeline.build(inputs(make_set(tmp_path, "e2")))
    assert info.value.code == "summary_invalid" and "lineage_summary.json" in info.value.message


def test_unlisted_and_missing_documents_are_refused(tmp_path: Path) -> None:
    root = make_set(tmp_path)
    (root / "documents" / "extra.pdf").write_bytes(b"x")
    with pytest.raises(Refusal, match="document_unlisted"):
        pipeline.build(inputs(root))
    (root / "documents" / "extra.pdf").unlink()
    (root / "documents" / "valuation_policy.pdf").unlink()
    with pytest.raises(Refusal, match="document_missing"):
        pipeline.build(inputs(root))


def test_reserved_document_name_is_refused(tmp_path: Path) -> None:
    def mutate(ci: dict[str, Any]) -> None:
        ci["documents"]["attestations/x.pdf"] = ci["documents"].pop("documents/valuation_policy.pdf")

    root = make_set(tmp_path, mutate=mutate)
    with pytest.raises(Refusal, match="reserved"):
        pipeline.build(inputs(root))


def test_update_without_predecessor_is_a_finding_not_a_refusal(tmp_path: Path) -> None:
    root = make_set(tmp_path)
    ci = json.loads((root / "canonical_input.json").read_text(encoding="utf-8"))
    ci["workflow"] = "fund_nav_update"
    ci["predecessor"] = None
    (root / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")
    res = pipeline.build(inputs(root))  # predecessor null on an update is a finding, not a refusal
    assert "MISSING_REQUIRED_INPUTS" in res.verdict.codes and res.verdict.verdict == "REVIEW"


def test_write_and_finish_round_trip(tmp_path: Path) -> None:
    signer = TestSigner()
    res = pipeline.build(inputs(make_set(tmp_path), signer))
    out = tmp_path / "out"
    pipeline.write_output(res, out)
    with pytest.raises(Refusal, match="output_exists"):
        pipeline.write_output(res, out)
    assert sorted(p.name for p in out.iterdir()) == [
        "bundle",
        "registry_entry.unsigned.json",
        "run-record.json",
        "signing-request.json",
    ]
    request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
    resp = tmp_path / "resp.json"
    resp.write_text(json.dumps(signer.respond(request)), encoding="utf-8")
    signed, notes = pipeline.finish(out, resp, public_key_hex=None)
    assert signed["signature"]["key_id"] == signer.key_id
    assert (out / "registry_entry.json").exists()
    assert "signature verified against the public key" in notes
    shutil.rmtree(out)


@pytest.mark.parametrize("form,high", [("compact", False), ("compact", True), ("der", False), ("der", True)])
def test_signature_forms_are_accepted_and_normalized(tmp_path: Path, form: str, high: bool) -> None:
    signer = TestSigner()
    res = pipeline.build(inputs(make_set(tmp_path), signer))
    signed, notes = accept_signature(
        res.unsigned_entry, res.request, signer.respond(res.request, form=form, high_s=high)
    )
    s = int(signed["signature"]["signature"][64:], 16)
    assert s <= 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 // 2
    assert any("normalized" in n for n in notes) == high


def test_signature_refusals(tmp_path: Path) -> None:
    signer, other = TestSigner(), TestSigner()
    res = pipeline.build(inputs(make_set(tmp_path), signer))
    good = signer.respond(res.request)
    with pytest.raises(Refusal, match="signature_invalid"):
        accept_signature(
            res.unsigned_entry,
            res.request,
            other.respond(res.request) | {"public_key_hex": signer.public_key_hex, "key_id": signer.key_id},
        )
    with pytest.raises(Refusal, match="signature_key_id"):
        accept_signature(res.unsigned_entry, res.request, good | {"key_id": "another"})
    with pytest.raises(Refusal, match="signature_unverifiable"):
        accept_signature(res.unsigned_entry, res.request, signer.respond(res.request, with_pub=False))
    with pytest.raises(Refusal, match="signature_form"):
        accept_signature(
            res.unsigned_entry,
            res.request,
            {"response_schema": RESPONSE_SCHEMA, "key_id": signer.key_id, "signature_hex": "AB" * 64},
        )
    stale = dict(res.unsigned_entry, issued_at="2026-09-15T10:00:00Z")
    with pytest.raises(Refusal, match="signature_request_stale"):
        accept_signature(stale, res.request, good)
    assert res.request["message_hex"] == signing_message(res.unsigned_entry).hex()


def test_replay_guard_refuses_changed_content(tmp_path: Path) -> None:
    first = pipeline.build(inputs(make_set(tmp_path / "a")))
    changed = pipeline.build(
        inputs(
            make_set(tmp_path / "b", mutate=lambda ci: ci["claims"]["nav_frequency"].update(value="monthly")),
            ids=pipeline.ids_from_record(first.record),
        )
    )
    pipeline.check_replay(first.record, changed)  # identical content: accepted

    def mutate(ci: dict[str, Any]) -> None:
        ci["claims"]["share_class_id"]["value"] = "example-fund-a-class-y"
        ci["claims"]["share_class_id"]["support"][0]["found"] = "example-fund-a-class-y"

    other = pipeline.build(inputs(make_set(tmp_path / "c", mutate=mutate), ids=pipeline.ids_from_record(first.record)))
    with pytest.raises(Refusal, match="replay_content_differs"):
        pipeline.check_replay(first.record, other)


def test_replay_guard_refuses_a_record_without_the_run_values(tmp_path: Path) -> None:
    first = pipeline.build(inputs(make_set(tmp_path / "a")))
    again = pipeline.build(inputs(make_set(tmp_path / "b"), ids=pipeline.ids_from_record(first.record)))
    pipeline.check_replay(first.record, again)
    for name in pipeline.REPLAY_FIELDS:
        partial = {k: v for k, v in first.record.items() if k != name}
        with pytest.raises(Refusal, match="record_incomplete"):
            pipeline.check_replay(partial, again)


def test_unknown_vocabulary_value_is_refused_unless_allowed(tmp_path: Path) -> None:
    pack = json.loads((FIX / "policy-pack.json").read_text(encoding="utf-8"))
    pack["workflows"].append("fund_nav_exotic")
    pack["version"] = "9.0.0"  # an edited pack is not the release: it carries a version of its own and a pin
    pack_path = write_pack(
        tmp_path / "pack" / "pack.json",
        pack,
        edit_schema=lambda s: s["properties"]["workflow"]["enum"].append("fund_nav_exotic"),
    )
    root = make_set(tmp_path)
    ci = json.loads((root / "canonical_input.json").read_text(encoding="utf-8"))
    ci["workflow"] = "fund_nav_exotic"
    (root / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")
    base = inputs(root)
    pin = digest(canonical(pack))
    refused = pipeline.BuildInputs(**{**base.__dict__, "pack_path": pack_path, "expected_pack_sha256": pin})
    with pytest.raises(Refusal, match="vocabulary_value_unknown"):
        pipeline.build(refused)
    allowed = pipeline.BuildInputs(**{**refused.__dict__, "allow_unknown_vocabulary": True})
    res = pipeline.build(allowed)
    assert res.notes
    # reason-codes.md section 11: the object cites the code, so it is a review and never a plain pass
    assert "VOCABULARY_VALUE_UNKNOWN" in res.verdict.codes and res.verdict.verdict == "REVIEW"
    summary = json.loads(res.files["verification_summary.json"])
    assert summary["status"] == "review" and "VOCABULARY_VALUE_UNKNOWN" in summary["reason_codes"]
    assert {"code": "VOCABULARY_VALUE_UNKNOWN", "subject": "workflow", "observed": "fund_nav_exotic"}.items() <= next(
        c for c in summary["reason_context"] if c["code"] == "VOCABULARY_VALUE_UNKNOWN"
    ).items()
    assert next(c for c in summary["reason_context"] if c["code"] == "VOCABULARY_VALUE_UNKNOWN")["expected"].startswith(
        "workflow@"
    )
    assert "VOCABULARY_VALUE_UNKNOWN" in res.unsigned_entry["reason_codes"]
    assert res.unsigned_entry["verdict"] == "REVIEW"
    receipt = json.loads(res.files["verification_receipt.json"])
    assert "VOCABULARY_VALUE_UNKNOWN" in receipt["reason_codes"]


@pytest.mark.parametrize("key_id", [" ", "\ufeff", "\u2028\ufeff"])
def test_an_issuer_key_id_of_whitespace_set_w_is_refused(tmp_path: Path, key_id: str) -> None:
    # document-contracts.md: issuer_key_id needs a code point outside W, and U+FEFF is in W.
    root = make_set(tmp_path)
    args = inputs(root)
    with pytest.raises(Refusal, match="bad_issuer_key_id"):
        pipeline.build(pipeline.BuildInputs(**{**args.__dict__, "issuer_key_id": key_id}))


def test_a_pinned_pack_that_cites_other_codes_still_gives_each_its_context(tmp_path: Path) -> None:
    # VG-6: the context goes to the codes the pack cites for the outcome, not to a code name fixed in the rules.
    from loquitur.produce.pack import load_pack
    from loquitur.schemas import verdict_grounds_errors

    pack = json.loads((FIX / "policy-pack.json").read_text(encoding="utf-8"))
    pack["version"] = "1.0.1"
    next(r for r in pack["rules"] if r["id"] == "FN-010")["cites"]["broken"] = ["MARK_FAR_OUTSIDE_RANGE"]
    pack_path = write_pack(tmp_path / "pack" / "policy-pack.json", pack)
    sha = load_pack(pack_path).sha256

    def other_class(ci: dict[str, Any]) -> None:
        ci["predecessor"]["claims"]["share_class_id"] = "OTHER-CLASS"

    res = pipeline.build(inputs(make_set(tmp_path, "e2", other_class), pack_path=pack_path, expected_pack_sha256=sha))
    summary = json.loads(res.files["verification_summary.json"])
    assert "MARK_FAR_OUTSIDE_RANGE" in summary["reason_codes"]
    assert "MARK_FAR_OUTSIDE_RANGE" in {c["code"] for c in summary["reason_context"]}
    assert verdict_grounds_errors(summary) == []


def test_a_staging_directory_left_by_an_interrupted_run_is_never_reused(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path)))
    out = tmp_path / "out"
    leftover = out.with_name(out.name + ".staging-" + res.record["nonce"][:8])
    (leftover / "bundle" / "documents").mkdir(parents=True)
    (leftover / "bundle" / "documents" / "leftover.pdf").write_bytes(b"stale")
    with pytest.raises(Refusal, match="staging_exists"):
        pipeline.write_output(res, out)
    assert not out.exists()
    assert (leftover / "bundle" / "documents" / "leftover.pdf").read_bytes() == b"stale"  # not the producer's to remove
