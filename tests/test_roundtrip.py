"""Round trips: what is written reads back to the same objects, and every stage can be re-derived."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
from support.signer import TestSigner
from test_pipeline import SALT, inputs, make_set

from loquitur.produce import archive, pipeline
from loquitur.produce.bundle import recompute_problems
from loquitur.produce.entry import subject_ref_hash
from loquitur.produce.jsonio import canonical, digest
from loquitur.produce.signing import signing_message


def _read_tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.mark.parametrize("name", ["e1", "e2"])
def test_directory_round_trip(tmp_path: Path, name: str) -> None:
    signer = TestSigner()
    res = pipeline.build(inputs(make_set(tmp_path / "e", name), signer, include_opening=True))
    out = tmp_path / "out"
    pipeline.write_output(res, out)
    on_disk = _read_tree(out / "bundle")
    assert on_disk == res.files
    assert recompute_problems(on_disk) == []
    for member, data in on_disk.items():
        if member.endswith(".json"):
            assert canonical(json.loads(data)) == data, member
    # the manifest names exactly the members that are not structural
    manifest = json.loads(on_disk["manifest.json"])
    assert set(manifest["files"]) == {
        m
        for m in on_disk
        if m
        not in {
            "manifest.json",
            "manifest.sha256",
            "verification_receipt.json",
            "envelope_env1.json",
            "envelope.sha256",
        }
    }


def test_every_digest_that_commits_to_another_object_recomputes(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path)))
    f = res.files
    manifest = json.loads(f["manifest.json"])
    receipt = json.loads(f["verification_receipt.json"])
    envelope = json.loads(f["envelope_env1.json"])
    p1 = json.loads(f["p1.json"])
    assert digest(canonical(manifest)) == receipt["manifest_sha256"] == envelope["bundle_manifest_sha256"]
    assert res.unsigned_entry["manifest_hash"] == receipt["manifest_sha256"]
    assert digest(canonical(p1)) == receipt["p1_sha256"] == envelope["p1_sha256"]
    assert res.unsigned_entry["receipt_hash"] == digest(canonical(receipt))
    assert digest(canonical(envelope)).split(":")[1].encode() == f["envelope.sha256"]
    assert manifest["files"]["policy/policy-pack.json"] == receipt["policy_pack_sha256"] == res.pack.sha256
    assert p1["ih"] == digest(canonical(json.loads(f["canonical_input.json"])))
    assert manifest["bundle_id"] == receipt["bundle_id"] == envelope["bundle_id"]


def test_signature_round_trip(tmp_path: Path) -> None:
    signer = TestSigner()
    res = pipeline.build(inputs(make_set(tmp_path / "e"), signer))
    out = tmp_path / "out"
    pipeline.write_output(res, out)
    request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
    response = tmp_path / "resp.json"
    response.write_text(json.dumps(signer.respond(request)), encoding="utf-8")
    signed, _ = pipeline.finish(out, response, public_key_hex=None)
    on_disk = json.loads((out / "registry_entry.json").read_text(encoding="utf-8"))
    assert on_disk == signed
    assert {k: v for k, v in signed.items() if k != "signature"} == res.unsigned_entry
    assert signing_message({k: v for k, v in signed.items() if k != "signature"}).hex() == request["message_hex"]
    assert canonical(signed) == (out / "registry_entry.json").read_bytes()


def test_zip_round_trip(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path)))
    data = archive.zip_bytes(res.files)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert {n: z.read(n) for n in z.namelist()} == res.files
        extracted = tmp_path / "x"
        z.extractall(extracted)
    assert _read_tree(extracted) == res.files
    assert archive.zip_bytes(_read_tree(extracted)) == data


def test_opening_round_trip(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path), include_opening=True))
    opening = json.loads(res.files["subject_ref_opening.json"])
    assert opening == {"id": opening["id"], "salt": SALT, "scheme": opening["scheme"]}
    assert subject_ref_hash(opening["scheme"], opening["id"], opening["salt"]) == res.unsigned_entry["subject_ref_hash"]


def test_run_record_round_trip(tmp_path: Path) -> None:
    first = pipeline.build(inputs(make_set(tmp_path / "a")))
    record = json.loads(canonical(first.record))
    again = pipeline.build(inputs(make_set(tmp_path / "b"), ids=pipeline.ids_from_record(record)))
    pipeline.check_replay(record, again)
    assert again.files == first.files and again.unsigned_entry == first.unsigned_entry
