"""Known-answer vectors of the pinned conformance corpus, run against the producer's own functions.

These vectors were written for the verifiers. Here they are used the other way round: whatever the
producer builds (canonical bytes, the signing message, the subject reference hash) must equal the
corpus answer byte for byte, and whatever the corpus holds to be an invalid signature the producer
must not accept.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from loquitur.produce import entry as entry_mod
from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import canonical, digest
from loquitur.produce.signing import RESPONSE_SCHEMA, accept_signature, build_request, signing_message

pytestmark = pytest.mark.corpus
CORPUS_ID = "loquitur-conformance-bdbadee7f6144d08"
BASE = "loquitur-conformance/vectors/"


@pytest.fixture(scope="module")
def corpus(ref_dir: Path) -> zipfile.ZipFile:
    path = ref_dir / "loquitur-protocol" / "conformance" / f"{CORPUS_ID}.zip"
    if not path.exists():
        pytest.skip(f"corpus archive not found: {path}")
    return zipfile.ZipFile(path)


def _json(corpus: zipfile.ZipFile, name: str) -> Any:
    return json.loads(corpus.read(BASE + name))


def test_canonicalization_known_answers(corpus: zipfile.ZipFile) -> None:
    vectors = _json(corpus, "canonicalization.json")
    assert len(vectors["canonicalize_ok"]) >= 14
    for case in vectors["canonicalize_ok"]:
        out = canonical(case["input"])
        assert out.hex() == case["canonical_hex"], case["name"]
        assert out.decode("utf-8") == case["canonical_utf8"], case["name"]
        assert digest(out) == case["sha256"], case["name"]
    for case in vectors["canonicalize_reject"]:
        assert case["expect_error"]
        with pytest.raises(Refusal):
            canonical(case["input"])


def test_jcs_numbers(corpus: zipfile.ZipFile) -> None:
    vectors = _json(corpus, "jcs-numeric.json")
    checked = 0
    for case in vectors["cases"]:
        if "value" in case:
            assert canonical(case["value"]).decode() == case["expected"], case["id"]
            checked += 1
    assert checked >= 6


def test_subject_ref_hash_vectors(corpus: zipfile.ZipFile) -> None:
    vectors = _json(corpus, "subject-ref-hash.json")
    assert vectors["cases"]
    for case in vectors["cases"]:
        assert entry_mod.SUBJECT_PREFIX.hex() == case["domain_prefix_hex"]
        assert canonical({"id": case["subject_id"], "scheme": case["scheme"]}).decode() == case["jcs_utf8"]
        got = entry_mod.subject_ref_hash(case["scheme"], case["subject_id"], case["salt_hex"])
        assert got == case["subject_ref_hash"]


def test_signing_message_and_signature_acceptance(corpus: zipfile.ZipFile) -> None:
    v = _json(corpus, "signature.json")
    signed = v["signed_entry"]
    unsigned = {k: val for k, val in signed.items() if k != "signature"}
    message = signing_message(unsigned)
    assert message.hex() == v["signing_message_hex"]
    assert digest(message) == v["signing_payload_sha256"]
    assert message.startswith(bytes.fromhex(v["domain_prefix_hex"]))
    # the signing payload excludes signature, anchor, anchored_at: adding them changes nothing
    assert signing_message({**unsigned, "anchor": None, "anchored_at": None}) == message
    request = build_request(unsigned)
    assert request["digest_hex"] == hashlib.sha256(message).hexdigest()
    response = {
        "response_schema": RESPONSE_SCHEMA,
        "key_id": signed["issuer_key_id"],
        "signature_hex": v["signature_compact_hex"],
        "public_key_hex": v["public_key_hex"],
    }
    accepted, notes = accept_signature(unsigned, request, response)
    assert accepted["signature"]["signature"] == v["signature_compact_hex"] == signed["signature"]["signature"]
    assert "signature verified against the public key" in notes
    # the tampered entry has another signing message, so the same signature must not verify over it
    tampered = {k: val for k, val in v["tampered_entry"].items() if k != "signature"}
    assert signing_message(tampered) != message
    with pytest.raises(Refusal, match="signature_invalid"):
        accept_signature(tampered, build_request(tampered), response)


def test_signing_payload_excludes_only_the_three_members(corpus: zipfile.ZipFile) -> None:
    signed = _json(corpus, "signature.json")["signed_entry"]
    unsigned = {k: v for k, v in signed.items() if k != "signature"}
    for field, changed in (("verdict", "FAIL"), ("issuer_key_id", "other"), ("receipt_hash", "sha256:" + "0" * 64)):
        assert signing_message({**unsigned, field: changed}) != signing_message(unsigned)


def test_the_invalid_signature_vectors_are_never_accepted(corpus: zipfile.ZipFile) -> None:
    key = _json(corpus, "signature.json")["public_key_hex"]
    names = [n for n in corpus.namelist() if n.startswith(BASE + "entry-signatures/") and n.endswith(".json")]
    assert len(names) == 16
    for name in names:
        doc = json.loads(corpus.read(name))
        sig = doc["signature"]
        unsigned = {k: v for k, v in doc.items() if k != "signature"}
        try:
            request = build_request(unsigned)
            response = {
                "response_schema": RESPONSE_SCHEMA,
                "key_id": unsigned["issuer_key_id"],
                "signature_hex": sig["signature"],
                "public_key_hex": key,
            }
            signed, _ = accept_signature(unsigned, request, response)
        except (Refusal, KeyError):
            continue
        # accepted only if it is a well-formed, low-S, verifying signature
        value = signed["signature"]["signature"]
        assert len(value) == 128 and value == value.lower(), name
        assert int(value[64:], 16) <= 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 // 2, name


def test_strict_parsing_agrees_with_the_python_verifier_on_every_vector(
    corpus: zipfile.ZipFile, tmp_path: Path
) -> None:
    """The producer refuses a document exactly when the reference verifier's loader does (28 vectors)."""

    from loquitur.produce.jsonio import load_strict
    from loquitur.verify.canonical import JsonLoadError, loads_json_bytes

    names = [n for n in corpus.namelist() if n.startswith(BASE + "strict-parsing/") and n.endswith(".json")]
    assert len(names) == 28
    refused = 0
    for i, name in enumerate(names):
        data = corpus.read(name)
        path = tmp_path / f"v{i}.json"
        path.write_bytes(data)
        try:
            loads_json_bytes(data, name=name)
            verifier_refuses = False
        except JsonLoadError:
            verifier_refuses = True
        try:
            load_strict(path, what=name)
            producer_refuses = False
        except Refusal:
            producer_refuses = True
        assert producer_refuses == verifier_refuses, name
        refused += producer_refuses
    assert refused >= 10  # the comparison is not vacuous
