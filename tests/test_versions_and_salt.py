"""Versions of the packs and of the producer, the release index, and where the subject salt comes from."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import pytest
from support.packs import write_pack
from test_pipeline import FIX, SALT, make_set

import loquitur.produce
from loquitur.produce import cli, entropy
from loquitur.produce import pack as pack_module
from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import canonical, digest
from loquitur.produce.pack import RELEASED_PACKS, SUPERSEDED_PACKS, check_release, load_pack

ROOT = Path(__file__).resolve().parents[1]
PROP = FIX.parent / "property"
FUND_PACK = FIX / "policy-pack.json"
FUND_INDEX = FIX / "index.json"
PROP_INDEX = PROP / "index.json"


@pytest.fixture(scope="module")
def profiles_dir() -> Path:
    value = os.environ.get("LOQUITUR_PROFILES_DIR")
    if not value or not Path(value).is_dir():
        pytest.skip("LOQUITUR_PROFILES_DIR is not set (a git archive copy of the profiles release)")
    return Path(value)


# --- the version of the producer is 0.1.0, apart from the versions of the profiles ---------------------


def test_the_producer_is_version_0_1_0_everywhere() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'^version = "0\.1\.0"$', pyproject, re.M)
    assert loquitur.produce.__version__ == "0.1.0"
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    # The heading carries the release date, or the placeholder that the release copy replaces with it.
    assert re.search(r"^## \[0\.1\.0\] - (?:\d{4}-\d{2}-\d{2}|\(date set at publication\))$", changelog, re.M)


def test_the_pack_versions_are_not_the_producer_version() -> None:
    assert (
        load_pack(FUND_PACK).version == "1.0.0-preview.3"
        and load_pack(PROP / "policy-pack.json").version == "1.0.0-preview.2"
    )


# --- release index and superseded releases ------------------------------------------------------------------


@pytest.mark.parametrize("kind,index", [("fund_nav", FUND_INDEX), ("property", PROP_INDEX)])
def test_the_current_release_agrees_with_its_index_and_its_model(kind: str, index: Path) -> None:
    pack = load_pack(ROOT / "tests" / "fixtures" / kind / "policy-pack.json")
    model = ROOT / "tests" / "fixtures" / kind / "evidence-model.md"
    assert check_release(pack, index, model) == "current"


def test_a_pack_the_index_marks_superseded_is_refused(tmp_path: Path) -> None:
    pack = load_pack(FUND_PACK)
    doc = json.loads(FUND_INDEX.read_text(encoding="utf-8"))
    for release in doc["releases"]:
        if release["version"] == "1.0.0-preview.3":
            release["status"] = "superseded"
    path = tmp_path / "index.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(Refusal, match="pack_superseded"):
        check_release(pack, path)


def test_release_index_refusals(tmp_path: Path) -> None:
    pack = load_pack(FUND_PACK)
    base = json.loads(FUND_INDEX.read_text(encoding="utf-8"))

    def write(doc: Any) -> Path:
        path = tmp_path / "i.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    unlisted = json.loads(json.dumps(base))
    unlisted["releases"] = [r for r in unlisted["releases"] if r["version"] != "1.0.0-preview.3"]
    with pytest.raises(Refusal, match="pack_unlisted"):
        check_release(pack, write(unlisted))
    twice = json.loads(json.dumps(base))
    twice["releases"].append(twice["releases"][-1])
    with pytest.raises(Refusal, match="pack_unlisted"):
        check_release(pack, write(twice))
    for key, value in (("policy_id", "loquitur.policy.property"), ("schema_version", "other"), ("releases", {})):
        bad = json.loads(json.dumps(base))
        bad[key] = value
        with pytest.raises(Refusal, match="release_index"):
            check_release(pack, write(bad))
    other_model = json.loads(json.dumps(base))
    other_model["releases"][-1]["evidence_model_sha256"] = "sha256:" + "1" * 64
    with pytest.raises(Refusal, match="release_index"):
        check_release(pack, write(other_model))
    altered = tmp_path / "model.md"
    altered.write_bytes((FIX / "evidence-model.md").read_bytes() + b" ")
    with pytest.raises(Refusal, match="evidence_model_digest"):
        check_release(pack, FUND_INDEX, altered)
    with pytest.raises(Refusal, match="evidence_model"):
        check_release(pack, FUND_INDEX, tmp_path / "missing.md")


def test_the_cli_applies_the_release_index(tmp_path: Path) -> None:
    evidence = make_set(tmp_path / "ev")
    salt = tmp_path / "salt.txt"
    salt.write_text(SALT, encoding="ascii")
    args = [
        "build", "--evidence", str(evidence), "--pack", str(FUND_PACK),
        "--issuer-id", "issuer_synthetic_demo", "--issuer-key-id", "k1", "--salt-file", str(salt),
        "--issued-at", "2026-09-14T10:00:00Z", "--release-index", str(FUND_INDEX),
        "--evidence-model", str(FIX / "evidence-model.md"),
    ]  # fmt: skip
    assert cli.main([*args, "--out", str(tmp_path / "ok")]) == 0
    doc = json.loads(FUND_INDEX.read_text(encoding="utf-8"))
    doc["releases"][-1]["status"] = "superseded"
    bad = tmp_path / "index.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    args[args.index("--release-index") + 1] = str(bad)
    assert cli.main([*args, "--out", str(tmp_path / "refused")]) == 1
    assert not (tmp_path / "refused").exists()


def test_no_release_is_superseded_and_a_listed_digest_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    assert SUPERSEDED_PACKS == {}
    sha = load_pack(FUND_PACK).sha256
    monkeypatch.setitem(pack_module.SUPERSEDED_PACKS, sha, "fund_nav 1.0.0-preview.3")
    with pytest.raises(Refusal, match="pack_superseded"):
        load_pack(FUND_PACK)


def test_every_release_of_the_profiles_recomputes_and_only_the_current_ones_run(profiles_dir: Path) -> None:
    lock = json.loads((profiles_dir / "tests" / "digests.lock.json").read_text(encoding="utf-8"))
    superseded_in_lock: set[str] = set()
    checked = 0
    for kind, version in (("fund_nav", "1.0.0-preview.3"), ("property", "1.0.0-preview.2")):
        index = json.loads((profiles_dir / "profiles" / kind / "index.json").read_text(encoding="utf-8"))
        assert [(r["version"], r["status"]) for r in index["releases"]] == [(version, "current")]
        for release in index["releases"]:
            folder = profiles_dir / "profiles" / kind / release["version"]
            pack_path, model_path = folder / "policy-pack.json", folder / "evidence-model.md"
            pack_digest = digest(canonical(json.loads(pack_path.read_text(encoding="utf-8"))))
            model_digest = digest(model_path.read_bytes())
            assert pack_digest == release["policy_pack_sha256"], (kind, release["version"])
            assert model_digest == release["evidence_model_sha256"], (kind, release["version"])
            assert {model_digest, pack_digest} == set(lock[kind][release["version"]]["digests"])
            checked += 1
            if release["status"] == "superseded":
                superseded_in_lock.add(pack_digest)
                with pytest.raises(Refusal, match="pack_superseded"):
                    load_pack(pack_path)
            else:
                pack = load_pack(pack_path)
                assert pack.sha256 == pack_digest
                assert check_release(pack, profiles_dir / "profiles" / kind / "index.json", model_path) == "current"
    assert checked == 2
    assert superseded_in_lock == set(SUPERSEDED_PACKS)


def test_the_released_digests_are_those_of_the_release_indexes() -> None:
    for kind, index in (("fund_nav", FUND_INDEX), ("property", PROP_INDEX)):
        doc = json.loads(index.read_text(encoding="utf-8"))
        listed = {(doc["policy_id"], r["version"]): r["policy_pack_sha256"] for r in doc["releases"]}
        assert {k: v for k, v in RELEASED_PACKS.items() if k[0] == doc["policy_id"]} == listed, kind
    assert set(SUPERSEDED_PACKS) < set(RELEASED_PACKS.values())
    assert load_pack(FUND_PACK).sha256 == RELEASED_PACKS[("loquitur.policy.fund_nav", "1.0.0-preview.3")]


def test_the_released_digests_are_those_of_the_profiles_repository(profiles_dir: Path) -> None:
    listed = {}
    for kind in ("fund_nav", "property"):
        doc = json.loads((profiles_dir / "profiles" / kind / "index.json").read_text(encoding="utf-8"))
        listed.update({(doc["policy_id"], r["version"]): r["policy_pack_sha256"] for r in doc["releases"]})
    assert listed == RELEASED_PACKS


def _build_args(tmp_path: Path, pack: Path, out: str, extra: list[str] | None = None) -> list[str]:
    evidence = tmp_path / "ev" / "set"
    if not evidence.exists():
        make_set(tmp_path / "ev")
    salt = tmp_path / "salt.txt"
    salt.write_text(SALT, encoding="ascii")
    return [
        "build", "--evidence", str(evidence), "--pack", str(pack), "--out", str(tmp_path / out),
        "--issuer-id", "issuer_synthetic_demo", "--issuer-key-id", "k1", "--salt-file", str(salt),
        "--issued-at", "2026-09-14T10:00:00Z", *(extra or []),
    ]  # fmt: skip


def _edited_pack(tmp_path: Path, version: str | None = None) -> tuple[Path, str]:
    doc = json.loads(FUND_PACK.read_text(encoding="utf-8"))
    doc["rules"][0]["name"] += " (edited)"
    if version is not None:
        doc["version"] = version
    path = write_pack(tmp_path / f"pack-{version or 'same'}" / "policy-pack.json", doc)
    return path, digest(canonical(doc))


def test_an_edited_pack_that_names_a_released_version_is_refused_even_when_pinned(tmp_path: Path) -> None:
    path, sha = _edited_pack(tmp_path)
    assert cli.main(_build_args(tmp_path, path, "plain")) == 1
    assert cli.main(_build_args(tmp_path, path, "pinned", ["--pack-sha256", sha])) == 1
    assert not (tmp_path / "plain").exists() and not (tmp_path / "pinned").exists()


def test_a_pack_of_an_unknown_version_is_applied_only_when_pinned(tmp_path: Path) -> None:
    path, sha = _edited_pack(tmp_path, "9.0.0")
    assert cli.main(_build_args(tmp_path, path, "plain")) == 1
    assert not (tmp_path / "plain").exists()
    assert cli.main(_build_args(tmp_path, path, "pinned", ["--pack-sha256", sha])) == 0
    doc = json.loads(FUND_INDEX.read_text(encoding="utf-8"))
    for release in doc["releases"]:
        release["status"] = "superseded"
    model = doc["releases"][-1]["evidence_model_sha256"]
    doc["releases"].append({"version": "9.0.0", "policy_pack_sha256": sha, "evidence_model_sha256": model,
                            "status": "current", "supersedes": "1.0.0-preview.3"})  # fmt: skip
    index = tmp_path / "index.json"
    index.write_text(json.dumps(doc), encoding="utf-8")
    assert cli.main(_build_args(tmp_path, path, "indexed", ["--release-index", str(index)])) == 0


def test_the_released_pack_is_applied_without_a_pin(tmp_path: Path) -> None:
    assert cli.main(_build_args(tmp_path, FUND_PACK, "plain")) == 0


# --- the salt ----------------------------------------------------------------------------------------------


def test_the_salt_is_32_bytes_from_the_operating_system_source() -> None:
    import secrets

    assert entropy.generate_salt_hex.__defaults__ == (secrets.token_bytes,)  # the CSPRNG, not a seeded generator
    asked: list[int] = []

    def source(n: int) -> bytes:
        asked.append(n)
        return bytes(range(n))

    assert entropy.generate_salt_hex(source) == bytes(range(32)).hex() and asked == [32]
    draws = {entropy.generate_salt_hex() for _ in range(2000)}
    assert len(draws) == 2000
    assert all(re.fullmatch(r"[0-9a-f]{64}", d) for d in draws)
    # no draw is a degenerate salt (one repeated byte); that would be a failure of the source
    assert all(len(set(bytes.fromhex(d))) > 1 for d in draws)


def test_new_salt_writes_a_file_prints_nothing_secret_and_never_overwrites(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "salt.txt"
    assert cli.main(["new-salt", "--out", str(path)]) == 0
    text = path.read_text(encoding="ascii")
    assert re.fullmatch(r"[0-9a-f]{64}\n", text)
    salt = text.strip()
    seen = capsys.readouterr()
    assert salt not in seen.out and salt not in seen.err
    assert cli._read_salt(path) == salt
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    before = path.read_bytes()
    assert cli.main(["new-salt", "--out", str(path)]) == 1
    assert path.read_bytes() == before


def test_two_new_salts_differ(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    assert cli.main(["new-salt", "--out", str(a)]) == 0 and cli.main(["new-salt", "--out", str(b)]) == 0
    assert a.read_bytes() != b.read_bytes()


def test_new_salt_creates_the_file_private_before_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The mode is given when the file is created: there is no moment at which the salt sits in a readable file.
    calls: list[tuple[int, int]] = []
    real_open = os.open

    def spy(path: Any, flags: int, mode: int = 0o777, *a: Any, **kw: Any) -> int:
        calls.append((flags, mode))
        return real_open(path, flags, mode, *a, **kw)

    monkeypatch.setattr(cli.os, "open", spy)
    assert cli.main(["new-salt", "--out", str(tmp_path / "salt.txt")]) == 0
    assert calls and calls[0][1] == 0o600 and calls[0][0] & os.O_EXCL and calls[0][0] & os.O_CREAT


def test_new_salt_refuses_and_removes_a_file_others_could_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A POSIX file system that ignores the mode: the command does not report success over a readable salt.
    monkeypatch.setattr(cli, "_POSIX", True)
    monkeypatch.setattr(cli, "_mode_of", lambda path: 0o644)
    path = tmp_path / "salt.txt"
    assert cli.main(["new-salt", "--out", str(path)]) == 1
    assert not path.exists()
