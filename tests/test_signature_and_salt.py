"""Edge cases of signature acceptance and of the subject salt, from the specification.

This is an internal, AI-assisted check; no external review has taken place. It fixes known edge cases as
tests so that a later reading starts from them.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from support.signer import N, TestSigner
from test_pipeline import SALT, fixed_ids, inputs, make_set

from loquitur.produce import cli, pipeline
from loquitur.produce.entry import subject_ref_hash
from loquitur.produce.errors import Refusal
from loquitur.produce.signing import RESPONSE_SCHEMA, accept_signature, signing_message
from loquitur.schemas import SIGNING_DOMAIN_PREFIX

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[pipeline.BuildResult, TestSigner]:
    signer = TestSigner()
    root = make_set(tmp_path_factory.mktemp("sig"), "e1")
    return pipeline.build(inputs(root, signer, ids=fixed_ids())), signer


def _compact(r: int, s: int) -> str:
    return f"{r:064x}{s:064x}"


def _ok(built: Any, **response: Any) -> Any:
    res, signer = built
    base = {"response_schema": RESPONSE_SCHEMA, "key_id": signer.key_id, "public_key_hex": signer.public_key_hex}
    merged = {k: v for k, v in {**base, **response}.items() if v is not None}
    return accept_signature(res.unsigned_entry, res.request, merged)


def _rs(built: Any) -> tuple[int, int]:
    res, signer = built
    return signer.rs(res.request["digest_hex"])


def test_the_signing_message_is_the_domain_prefix_then_the_canonical_envelope(built: Any) -> None:
    res, _ = built
    message = signing_message(res.unsigned_entry)
    assert message.startswith(SIGNING_DOMAIN_PREFIX)
    assert message[len(SIGNING_DOMAIN_PREFIX) :].startswith(b'{"domain":"org.loquitur.protocol')
    assert res.request["digest_hex"] == hashlib.sha256(message).hexdigest()  # hashed exactly once


@pytest.mark.parametrize("which", ["r", "s"])
@pytest.mark.parametrize("value", [0, N, N + 1, 2**256 - 1])
def test_scalars_outside_one_to_n_minus_one_are_refused(built: Any, which: str, value: int) -> None:
    r, s = _rs(built)
    r, s = (value, s) if which == "r" else (r, value)
    with pytest.raises(Refusal, match="signature_range"):
        _ok(built, signature_hex=_compact(r, s))


def test_a_signature_and_its_malleable_twin_give_the_same_accepted_signature(built: Any) -> None:
    r, s = _rs(built)
    low, high = (s, N - s) if s <= N // 2 else (N - s, s)
    a, _ = _ok(built, signature_hex=_compact(r, low))
    b, _ = _ok(built, signature_hex=_compact(r, high))
    assert a["signature"] == b["signature"]
    assert int(a["signature"]["signature"][64:], 16) == low


def test_the_boundary_of_low_s(built: Any) -> None:
    res, signer = built
    half = N // 2
    # s = n/2 is low; s = n/2 + 1 is high and is mapped to n - s. Neither verifies for this message,
    # so both are refused after the form checks, never accepted as a different signature.
    for s in (half, half + 1):
        with pytest.raises(Refusal, match="signature_invalid"):
            _ok(built, signature_hex=_compact(5, s))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "00",
        "0x" + "ab" * 64,
        "AB" * 64,
        "ab" * 63,
        "ab" * 65,
        "ab" * 64 + "\n",
        " " + "ab" * 64,
        "１" * 128,
        "g" * 128,
    ],
)
def test_malformed_compact_forms_are_refused(built: Any, text: str) -> None:
    with pytest.raises(Refusal, match="signature_form"):
        _ok(built, signature_hex=text)


def test_der_forms(built: Any) -> None:
    r, s = _rs(built)
    der = asym_utils.encode_dss_signature(r, s)
    assert _ok(built, signature_der_hex=der.hex())[0]["signature"]["signature"].startswith(f"{r:064x}")
    for bad in (
        der + b"\x00",
        der[:-1],
        b"\x30\x80" + der[2:] + b"\x00\x00",
        b"\x31" + der[1:],
        b"\x30\x00",
        der.hex().upper().encode(),
    ):
        text = bad.hex() if isinstance(bad, bytes) and bad is not der else str(bad)
        with pytest.raises(Refusal):
            _ok(built, signature_der_hex=text if isinstance(text, str) else text)
    with pytest.raises(Refusal, match="signature_form"):
        _ok(built, signature_hex=_compact(r, s), signature_der_hex=der.hex())  # both forms at once


def test_a_signature_over_another_message_or_a_double_hash_does_not_verify(built: Any) -> None:
    res, signer = built
    message = signing_message(res.unsigned_entry)
    key = signer._key  # test-only access to the in-memory key
    for payload in (
        hashlib.sha256(hashlib.sha256(message).digest()).digest(),
        hashlib.sha256(message[32:]).digest(),
        b"\x00" * 32,
    ):
        r, s = asym_utils.decode_dss_signature(key.sign(payload, ec.ECDSA(asym_utils.Prehashed(hashes.SHA256()))))
        with pytest.raises(Refusal, match="signature_invalid"):
            _ok(built, signature_hex=_compact(r, min(s, N - s)))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda k: "02" + k[2:66],  # compressed
        lambda k: "03" + k[2:66],
        lambda k: "06" + k[2:],  # hybrid
        lambda k: "07" + k[2:],
        lambda k: k.upper(),
        lambda k: k + "00",
        lambda k: k[:-2],
        lambda k: "04" + "0" * 128,  # not on the curve
        lambda k: "00",
        lambda k: "04" + f"{int(k[2:66], 16) + P:064x}" + k[66:],  # x + p: the same point, not below p
    ],
)
def test_public_keys_that_are_not_an_uncompressed_point_below_p_are_refused(built: Any, mutate: Any) -> None:
    res, signer = built
    r, s = _rs(built)
    with pytest.raises(Refusal, match="public_key"):
        _ok(built, signature_hex=_compact(r, min(s, N - s)), public_key_hex=mutate(signer.public_key_hex))


@pytest.mark.parametrize("which", ["x", "y", "both"])
def test_each_coordinate_not_below_p_is_refused_as_a_range_error(built: Any, which: str) -> None:
    res, signer = built
    r, s = _rs(built)
    big = "f" * 64
    key = signer.public_key_hex
    x = big if which in {"x", "both"} else key[2:66]
    y = big if which in {"y", "both"} else key[66:]
    with pytest.raises(Refusal, match="public_key_range"):
        _ok(built, signature_hex=_compact(r, min(s, N - s)), public_key_hex="04" + x + y)


def test_another_key_the_wrong_key_id_a_stale_request_and_an_echoed_digest(built: Any) -> None:
    res, signer = built
    other = TestSigner(signer.key_id)
    r, s = other.rs(res.request["digest_hex"])
    with pytest.raises(Refusal, match="signature_invalid"):
        _ok(built, signature_hex=_compact(r, min(s, N - s)))
    r, s = _rs(built)
    good = _compact(r, min(s, N - s))
    with pytest.raises(Refusal, match="signature_key_id"):
        _ok(built, signature_hex=good, key_id="another")
    with pytest.raises(Refusal, match="signature_digest"):
        _ok(built, signature_hex=good, digest_hex="00" * 32)
    changed = {**res.unsigned_entry, "issued_at": "2026-09-15T10:00:00Z"}
    with pytest.raises(Refusal, match="signature_request_stale"):
        accept_signature(
            changed,
            res.request,
            {
                "response_schema": RESPONSE_SCHEMA,
                "key_id": signer.key_id,
                "signature_hex": good,
                "public_key_hex": signer.public_key_hex,
            },
        )


def test_without_a_public_key_nothing_is_accepted(built: Any) -> None:
    res, signer = built
    r, s = _rs(built)
    response = {
        "response_schema": RESPONSE_SCHEMA,
        "key_id": signer.key_id,
        "signature_hex": _compact(r, min(s, N - s)),
    }
    with pytest.raises(Refusal, match="signature_unverifiable"):
        accept_signature(res.unsigned_entry, res.request, response)
    with pytest.raises(TypeError):
        accept_signature(res.unsigned_entry, res.request, response, accept_unverified=True)  # type: ignore[call-arg]
    signed, notes = accept_signature(res.unsigned_entry, res.request, response, public_key_hex=signer.public_key_hex)
    assert "signature verified against the public key" in notes and signed["signature"]["key_id"] == signer.key_id


# --- the subject salt --------------------------------------------------------------------------------


@pytest.mark.parametrize("salt", ["0" * 64, "ff" * 32, "ab" * 32])
def test_a_salt_of_one_repeated_byte_is_refused(salt: str) -> None:
    with pytest.raises(Refusal, match="bad_salt"):
        subject_ref_hash("isin", "XS0000000000", salt)


@pytest.mark.parametrize(
    "salt", ["", SALT.upper(), SALT[:-1], SALT + "0", "0x" + SALT[2:], " " + SALT[1:], SALT[:-1] + "g"]
)
def test_malformed_salts_are_refused(salt: str) -> None:
    with pytest.raises(Refusal, match="bad_salt"):
        subject_ref_hash("isin", "XS0000000000", salt)


def test_the_hash_depends_on_salt_scheme_and_id_and_not_on_the_id_alone() -> None:
    other_salt = SALT[:-2] + "ff"
    base = subject_ref_hash("isin", "XS0000000000", SALT)
    assert base != subject_ref_hash("isin", "XS0000000000", other_salt)
    assert base != subject_ref_hash("isin", "XS0000000001", SALT)
    assert base != subject_ref_hash("issuer_class_ref", "XS0000000000", SALT)
    # a guessable identifier hashed without the salt (the public computation) does not equal it
    plain = "sha256:" + hashlib.sha256(b'{"id":"XS0000000000","scheme":"isin"}').hexdigest()
    assert base != plain


def test_salt_file_handling(tmp_path: Path) -> None:
    path = tmp_path / "salt.txt"
    for content, ok in (
        (SALT, True),
        (SALT + "\n", True),
        (SALT + "\r\n", True),
        (SALT + "\n\n", False),
        ("\ufeff" + SALT, False),
        (SALT.upper(), False),
        (SALT + " ", False),
    ):
        path.write_bytes(content.encode("utf-8"))
        if ok:
            assert cli._read_salt(path) == SALT
        else:
            with pytest.raises(Refusal):
                cli._read_salt(path)
    with pytest.raises(Refusal):
        cli._read_salt(tmp_path / "missing.txt")
    path.write_bytes(b"\xff\xfe" + SALT.encode())
    with pytest.raises(Refusal):
        cli._read_salt(path)


def test_the_salt_leaves_no_trace_in_any_public_object(built: Any) -> None:
    res, _ = built
    blob = (
        repr(res.unsigned_entry)
        + repr(res.request)
        + repr(res.record)
        + b"".join(res.files.values()).decode("utf-8", "replace")
    )
    assert SALT not in blob


def test_a_response_without_its_schema_label_is_refused(built: Any) -> None:
    r, s = _rs(built)
    good = _compact(r, min(s, N - s))
    with pytest.raises(Refusal, match="signature_response_schema"):
        _ok(built, signature_hex=good, response_schema=None)
    with pytest.raises(Refusal, match="signature_response_schema"):
        _ok(built, signature_hex=good, response_schema="loquitur.produce.signature_response.v2")


def test_a_member_written_as_null_is_present_and_refused(built: Any) -> None:
    res, signer = built
    r, s = _rs(built)
    good = {
        "response_schema": RESPONSE_SCHEMA,
        "key_id": signer.key_id,
        "public_key_hex": signer.public_key_hex,
        "signature_hex": _compact(r, min(s, N - s)),
    }
    assert accept_signature(res.unsigned_entry, res.request, good)
    for member, code in (
        ("digest_hex", "signature_digest"),
        ("signature_der_hex", "signature_form"),
        ("signature_hex", "signature_form"),
        ("public_key_hex", "public_key_form"),
    ):
        with pytest.raises(Refusal, match=code):
            accept_signature(
                res.unsigned_entry, res.request, {**good, member: None}, public_key_hex=signer.public_key_hex
            )
    der_only = {k: v for k, v in good.items() if k != "signature_hex"}
    with pytest.raises(Refusal, match="signature_der"):
        accept_signature(res.unsigned_entry, res.request, {**der_only, "signature_der_hex": None})


def test_a_response_with_a_member_it_may_not_carry_is_refused(built: Any) -> None:
    r, s = _rs(built)
    good = _compact(r, min(s, N - s))
    with pytest.raises(Refusal, match="signature_response_member"):
        _ok(built, signature_hex=good, signature=good)  # a misspelled member is not ignored
