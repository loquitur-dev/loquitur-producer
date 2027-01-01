from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from support.packs import write_pack
from support.signer import TestSigner
from test_pipeline import FIX, SALT, make_set

from loquitur.produce import cli
from loquitur.produce.jsonio import canonical
from loquitur.produce.signing import build_request


def _args(tmp_path: Path, out: Path, evidence: Path, extra: list[str] | None = None) -> list[str]:
    salt = tmp_path / "salt.txt"
    salt.write_text(SALT, encoding="ascii")
    return [
        "build",
        "--evidence",
        str(evidence),
        "--pack",
        str(FIX / "policy-pack.json"),
        "--out",
        str(out),
        "--issuer-id",
        "issuer_synthetic_demo",
        "--issuer-key-id",
        "test-key-1",
        "--salt-file",
        str(salt),
        "--issued-at",
        "2026-09-14T10:00:00Z",
        *(extra or []),
    ]


def test_build_finish_and_replay(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    signer = TestSigner("test-key-1")
    request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
    sig = tmp_path / "sig.json"
    sig.write_text(json.dumps(signer.respond(request)), encoding="utf-8")
    assert cli.main(["finish", "--out", str(out), "--signature", str(sig)]) == 0
    assert (out / "registry_entry.json").exists()
    # replay: same record, same inputs, same bytes
    again = tmp_path / "again"
    assert cli.main(_args(tmp_path, again, evidence, ["--replay", str(out / "run-record.json")])) == 0
    for name in (out / "bundle").rglob("*"):
        if name.is_file():
            assert name.read_bytes() == (again / "bundle" / name.relative_to(out / "bundle")).read_bytes()
    assert (
        canonical(json.loads((out / "registry_entry.unsigned.json").read_text(encoding="utf-8")))
        == (again / "registry_entry.unsigned.json").read_bytes()
    )


def test_existing_output_is_refused_with_exit_1(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    assert cli.main(_args(tmp_path, out, evidence)) == 1


def test_usage_errors_exit_64(tmp_path: Path) -> None:
    assert cli.main([]) == 64
    assert cli.main(["build", "--evid", "x"]) == 64  # no abbreviations
    assert cli.main(["nope"]) == 64


def test_bad_salt_file_is_refused(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    args = _args(tmp_path, tmp_path / "out", evidence)
    (tmp_path / "salt.txt").write_text("not hex", encoding="ascii")
    assert cli.main(args) == 1


def test_fail_on_turns_a_finding_into_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    evidence = make_set(tmp_path, "e2")  # WARN
    assert cli.main(_args(tmp_path, tmp_path / "o1", evidence, ["--fail-on", "WARN"])) == 1
    assert (tmp_path / "o1" / "bundle").exists()
    err = capsys.readouterr().err
    assert err.startswith("fail-on: verdict WARN is at or above WARN") and "refused" not in err
    assert cli.main(_args(tmp_path, tmp_path / "o2", evidence, ["--fail-on", "REVIEW"])) == 0


def test_the_readme_documents_fail_on_and_both_meanings_of_exit_1() -> None:
    readme = (FIX.parents[2] / "README.md").read_text(encoding="utf-8")
    assert "`build --fail-on WARN|REVIEW|FAIL`" in readme
    item = readme[readme.index("- `1`:") : readme.index("- `5`:")]
    assert "nothing is written" in item and "the output is written" in item


def test_pack_digest(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["pack-digest", str(FIX / "policy-pack.json")]) == 0
    assert capsys.readouterr().out.strip().startswith("sha256:")


def test_a_signature_without_a_public_key_is_never_written(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    signer = TestSigner("test-key-1")
    request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
    sig = tmp_path / "sig.json"
    sig.write_text(json.dumps(signer.respond(request, with_pub=False)), encoding="utf-8")
    assert cli.main(["finish", "--out", str(out), "--signature", str(sig)]) == 1
    assert cli.main(["finish", "--out", str(out), "--signature", str(sig), "--accept-unverified-signature"]) == 64
    assert not (out / "registry_entry.json").exists()
    assert (
        cli.main(["finish", "--out", str(out), "--signature", str(sig), "--public-key-hex", signer.public_key_hex]) == 0
    )
    assert (out / "registry_entry.json").exists()


OTHER_SALT = bytes(range(31, -1, -1)).hex()  # 1f1e...0100


@pytest.mark.parametrize(
    "change",
    [
        ["--salt-file", "OTHER_SALT"],
        ["--issuer-id", "issuer_another_demo"],
        ["--issuer-key-id", "test-key-2"],
        ["--issued-at", "2026-09-15T10:00:00Z"],
        ["--effective-at", "2026-09-14T10:00:00Z"],
        ["--disclosure-profile", "minimal_public"],
        ["--include-subject-opening"],
    ],
    ids=lambda change: change[0],
)
def test_a_replay_with_another_run_value_is_refused_and_writes_nothing(tmp_path: Path, change: list[str]) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    args = _args(tmp_path, tmp_path / "again", evidence, ["--replay", str(out / "run-record.json")])
    if change[0] == "--salt-file":
        other = tmp_path / "other-salt.txt"
        other.write_text(OTHER_SALT, encoding="ascii")
        args[args.index("--salt-file") + 1] = str(other)
    elif change[0] in args:
        args[args.index(change[0]) + 1] = change[1]
    else:
        args += change
    assert cli.main(args) == 1
    assert not (tmp_path / "again").exists()
    assert not list(tmp_path.glob("again*"))


@pytest.mark.parametrize(
    ("member", "value", "code"),
    [
        ("producer_version", "9.9.9", "replay_run_differs"),
        ("vocabularies", {"asset_type": "0.0.1", "workflow": "0.0.1"}, "replay_run_differs"),
        ("bundle_id", "bundle_" + "ab" * 16, "replay_run_differs"),
        ("nonce", "cd" * 32, "replay_run_differs"),
        ("receipt_id", "vr_" + "ef" * 16, "replay_run_differs"),
        ("nonce", 5, "record_malformed"),
        ("nonce", "zz", "record_malformed"),
        ("bundle_id", None, "record_malformed"),
        ("registry_entry_id", ["reg_x"], "record_malformed"),
        ("record_schema", "other", "record_malformed"),
        ("manifest_sha256", None, "replay_run_differs"),
    ],
)
def test_a_replay_of_an_edited_or_older_record_is_refused_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], member: str, value: object, code: str
) -> None:
    # Another producer version, other vocabularies, or ids edited in the record would make other bytes under the
    # recorded nonce and ids; a malformed record is a refusal, not a traceback.
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    record = json.loads((out / "run-record.json").read_text(encoding="utf-8"))
    record[member] = value
    edited = tmp_path / "edited-record.json"
    edited.write_text(json.dumps(record), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(_args(tmp_path, tmp_path / "again", evidence, ["--replay", str(edited)])) == 1
    err = capsys.readouterr().err
    assert err.startswith("refused:") and code in err, err
    assert not list(tmp_path.glob("again*"))


def test_a_replay_takes_the_recorded_issued_at_when_none_is_given(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    args = _args(tmp_path, tmp_path / "again", evidence, ["--replay", str(out / "run-record.json")])
    at = args.index("--issued-at")
    del args[at : at + 2]
    assert cli.main(args) == 0
    assert (out / "registry_entry.unsigned.json").read_bytes() == (
        tmp_path / "again" / "registry_entry.unsigned.json"
    ).read_bytes()


@pytest.mark.parametrize("value", [[], ["nav_statement"], {}, {"id": "nav_statement"}])
def test_a_document_class_that_is_not_a_string_is_refused_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], value: object
) -> None:
    def mutate(ci: dict[str, object]) -> None:
        documents = ci["documents"]
        assert isinstance(documents, dict)
        documents[next(iter(documents))]["class"] = value

    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, make_set(tmp_path, mutate=mutate))) == 1
    assert "input_shape" in capsys.readouterr().err
    assert not out.exists()


def test_a_given_public_key_is_never_overridden_by_the_response(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    signer, other = TestSigner("test-key-1"), TestSigner("test-key-1")
    request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
    sig = tmp_path / "sig.json"
    sig.write_text(json.dumps(signer.respond(request)), encoding="utf-8")
    finish = ["finish", "--out", str(out), "--signature", str(sig), "--public-key-hex"]
    assert cli.main([*finish, other.public_key_hex]) == 1
    assert not (out / "registry_entry.json").exists()
    assert cli.main([*finish, signer.public_key_hex]) == 0
    assert (out / "registry_entry.json").exists()


def test_the_module_docstring_names_every_command() -> None:
    import argparse

    parser = cli._parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    summary = (cli.__doc__ or "").splitlines()[0]
    named = summary.split("``loquitur-produce ", 1)[1].split("``", 1)[0].split(" | ")
    assert named == list(sub.choices)


def test_a_pinned_pack_whose_input_contract_omits_a_member_is_refused_not_a_crash(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from loquitur.produce.pack import load_pack

    pack = json.loads((FIX / "policy-pack.json").read_text(encoding="utf-8"))
    pack["version"] = "1.0.1"
    pack["input_contract"]["members"].remove("predecessor")
    pack_path = write_pack(tmp_path / "pack" / "policy-pack.json", pack)
    capsys.readouterr()
    with pytest.raises(Exception, match="pack_malformed"):
        load_pack(pack_path)

    def no_predecessor(ci: dict[str, object]) -> None:
        del ci["predecessor"]

    args = _args(tmp_path, tmp_path / "out", make_set(tmp_path, mutate=no_predecessor))
    args[args.index("--pack") + 1] = str(pack_path)
    assert cli.main([*args, "--pack-sha256", "sha256:" + "0" * 64]) == 1
    assert capsys.readouterr().err.startswith("refused: pack_malformed")
    assert not (tmp_path / "out").exists()


def test_a_defect_of_the_producer_exits_3_not_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # exit 1 means "refused"; an unexpected exception is the producer's own fault and has its own code
    def broken(_: object) -> None:
        raise RuntimeError("simulated defect")

    monkeypatch.setattr(cli.pipeline, "build", broken)
    assert cli.main(_args(tmp_path, tmp_path / "out", make_set(tmp_path))) == 3
    err = capsys.readouterr().err
    assert err.startswith("internal error: RuntimeError") and "Traceback" not in err


ANCHOR = {"method": "evm_transaction", "system": "eip155:1", "anchor_reference": "0x01"}


@pytest.mark.parametrize(
    "target,edit",
    [
        ("registry_entry.unsigned.json", lambda d: []),
        ("registry_entry.unsigned.json", lambda d: {k: v for k, v in d.items() if k != "issuer_key_id"}),
        ("registry_entry.unsigned.json", lambda d: {**d, "policy_version": "1"}),
        ("registry_entry.unsigned.json", lambda d: {**d, "signature": {}}),
        ("registry_entry.unsigned.json", lambda d: {**d, "anchor": ANCHOR}),
        ("registry_entry.unsigned.json", lambda d: {**d, "anchor": {**ANCHOR, "system": " "}}),
        ("registry_entry.unsigned.json", lambda d: {**d, "anchor": None}),
        ("registry_entry.unsigned.json", lambda d: {**d, "anchored_at": "2026-09-14T10:00:00Z"}),
        ("registry_entry.unsigned.json", lambda d: {**d, "issued_at": "2026-02-30T00:00:00Z"}),
        ("signing-request.json", lambda d: "request"),
        ("signing-request.json", lambda d: {k: v for k, v in d.items() if k != "digest_hex"}),
        ("signing-request.json", lambda d: {**d, "preview": {**d["preview"], "policy_version": True}}),
        ("signing-request.json", lambda d: {**d, "extra": 1}),
    ],
)
def test_a_malformed_saved_signing_state_is_a_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], target: str, edit: object
) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    signer = TestSigner("test-key-1")
    request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
    sig = tmp_path / "sig.json"
    sig.write_text(json.dumps(signer.respond(request)), encoding="utf-8")
    path = out / target
    path.write_text(json.dumps(edit(json.loads(path.read_text(encoding="utf-8")))), encoding="utf-8")  # type: ignore[operator]
    capsys.readouterr()
    assert cli.main(["finish", "--out", str(out), "--signature", str(sig)]) == 1
    err = capsys.readouterr().err
    assert err.startswith("refused: signature_request_") and "internal error" not in err
    assert not (out / "registry_entry.json").exists()


@pytest.mark.parametrize(
    "change",
    [
        {"policy_id": " "},
        {"policy_id": "\u3000"},
        {"verdict": "FAIL"},
        {"verdict": "WARN"},
        {"reason_codes": ["NEEDS_REVIEW"]},
    ],
)
def test_an_entry_that_breaks_its_contract_is_refused_even_when_freshly_signed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], change: dict[str, object]
) -> None:
    """The request is rebuilt from the edited entry and signed, so only the contract of the entry can refuse it."""

    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, make_set(tmp_path))) == 0
    path = out / "registry_entry.unsigned.json"
    entry = {**json.loads(path.read_text(encoding="utf-8")), **change}
    path.write_text(json.dumps(entry), encoding="utf-8")
    request = build_request(entry)
    (out / "signing-request.json").write_text(json.dumps(request), encoding="utf-8")
    sig = tmp_path / "sig.json"
    sig.write_text(json.dumps(TestSigner("test-key-1").respond(request)), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["finish", "--out", str(out), "--signature", str(sig)]) == 1
    assert capsys.readouterr().err.startswith("refused: signature_request_malformed")
    assert not (out / "registry_entry.json").exists()


@pytest.mark.parametrize(
    ("member", "value", "code"),
    [
        ("include_opening", 0, "replay_run_differs"),
        ("with_zip", 0, "replay_run_differs"),
        ("with_zip", True, "replay_run_differs"),
        ("pack_sha256", "sha256:" + "0" * 64, "replay_run_differs"),
        ("notes", ["another note"], "replay_run_differs"),
        ("issued_at", "2026-09-14T10:00:00Z ", "replay_run_differs"),
        ("extra", 1, "record_malformed"),
    ],
)
def test_every_recorded_member_is_compared_with_its_type(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], member: str, value: object, code: str
) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    record = json.loads((out / "run-record.json").read_text(encoding="utf-8"))
    assert record["with_zip"] is False and record["include_opening"] is False
    record[member] = value
    edited = tmp_path / "edited-record.json"
    edited.write_text(json.dumps(record), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(_args(tmp_path, tmp_path / "again", evidence, ["--replay", str(edited)])) == 1
    err = capsys.readouterr().err
    assert err.startswith("refused:") and code in err, err
    assert not list(tmp_path.glob("again*"))


def test_a_replay_repeats_the_archive_option(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence, ["--zip"])) == 0
    record = str(out / "run-record.json")
    assert cli.main(_args(tmp_path, tmp_path / "plain", evidence, ["--replay", record])) == 1
    assert cli.main(_args(tmp_path, tmp_path / "again", evidence, ["--replay", record, "--zip"])) == 0
    assert (out / "bundle.zip").read_bytes() == (tmp_path / "again" / "bundle.zip").read_bytes()
    assert (out / "run-record.json").read_bytes() == (tmp_path / "again" / "run-record.json").read_bytes()


def _run(args: list[str], encoding: str) -> subprocess.CompletedProcess[bytes]:
    env = {**os.environ, "PYTHONIOENCODING": encoding, "PYTHONUTF8": "0"}
    return subprocess.run(
        [sys.executable, "-m", "loquitur.produce.cli", *args], capture_output=True, env=env, timeout=300
    )


def test_a_path_the_console_cannot_encode_never_changes_the_exit_code(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "uscita-é-出力"
    proc = _run(_args(tmp_path, out, evidence), "ascii")
    assert proc.returncode == 0, proc.stderr
    assert (out / "bundle" / "manifest.json").is_file()
    assert b"\\xe9" in proc.stdout and b"internal error" not in proc.stderr
    # a refusal that names the same path is still a refusal, exit 1
    proc = _run(_args(tmp_path, out, evidence), "ascii")
    assert proc.returncode == 1 and proc.stderr.startswith(b"refused: output_exists")


def test_a_file_in_place_of_the_parent_of_the_output_is_a_host_failure(tmp_path: Path) -> None:
    evidence = make_set(tmp_path)
    blocker = tmp_path / "blocker"
    blocker.write_bytes(b"a file, not a directory")
    assert cli.main(_args(tmp_path, blocker / "out", evidence)) == 5
    assert blocker.read_bytes() == b"a file, not a directory"


def test_an_empty_issued_at_is_refused_and_never_replaced_by_the_clock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evidence = make_set(tmp_path)
    out = tmp_path / "out"
    assert cli.main(_args(tmp_path, out, evidence)) == 0
    for extra in ([], ["--replay", str(out / "run-record.json")]):
        args = _args(tmp_path, tmp_path / "empty", evidence, extra)
        args[args.index("--issued-at") + 1] = ""
        capsys.readouterr()
        assert cli.main(args) == 1
        assert "bad_instant" in capsys.readouterr().err
        assert not (tmp_path / "empty").exists()
