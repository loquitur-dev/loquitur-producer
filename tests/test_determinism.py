"""Determinism across processes: same inputs and same run record give the same bytes, whatever the
hash seed, the working directory, the time zone, the locale or the interpreter."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_pipeline import FIX, SALT, make_set

SRC = Path(__file__).resolve().parents[1] / "src"
CODE = "import sys; from loquitur.produce.cli import main; raise SystemExit(main(sys.argv[1:]))"


def _tree(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _run(
    python: str, out: Path, evidence: Path, salt: Path, *, cwd: Path, env_extra: dict[str, str], replay: Path | None
) -> None:
    args = [
        python,
        "-c",
        CODE,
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
        "--zip",
        "--include-subject-opening",
    ]
    if replay:
        args += ["--replay", str(replay)]
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONDONTWRITEBYTECODE": "1", **env_extra}
    proc = subprocess.run(args, capture_output=True, text=True, cwd=cwd, env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr


def _setup(tmp_path: Path) -> tuple[Path, Path]:
    evidence = make_set(tmp_path / "ev", "e2")
    salt = tmp_path / "salt.txt"
    salt.write_text(SALT, encoding="ascii")
    return evidence, salt


def test_same_record_same_bytes_under_other_hash_seed_cwd_timezone_and_locale(tmp_path: Path) -> None:
    evidence, salt = _setup(tmp_path)
    (tmp_path / "w1").mkdir()
    (tmp_path / "w2").mkdir()
    first = tmp_path / "first"
    _run(
        sys.executable,
        first,
        evidence,
        salt,
        cwd=tmp_path / "w1",
        env_extra={"PYTHONHASHSEED": "1", "TZ": "UTC"},
        replay=None,
    )
    record = first / "run-record.json"
    second = tmp_path / "second"
    _run(
        sys.executable,
        second,
        evidence,
        salt,
        cwd=tmp_path / "w2",
        replay=record,
        env_extra={
            "PYTHONHASHSEED": "987654",
            "TZ": "Pacific/Auckland",
            "LC_ALL": "tr_TR.UTF-8",
            "LANG": "tr_TR.UTF-8",
        },
    )
    assert _tree(first) == _tree(second)
    assert "bundle.zip" in _tree(first)


def test_without_replay_two_runs_differ_only_in_the_entropy(tmp_path: Path) -> None:
    evidence, salt = _setup(tmp_path)
    a, b = tmp_path / "a", tmp_path / "b"
    for out in (a, b):
        _run(sys.executable, out, evidence, salt, cwd=tmp_path, env_extra={}, replay=None)
    ra = json.loads((a / "run-record.json").read_text(encoding="utf-8"))
    rb = json.loads((b / "run-record.json").read_text(encoding="utf-8"))
    assert ra["nonce"] != rb["nonce"] and ra["bundle_id"] != rb["bundle_id"]
    assert ra["registry_entry_id"] != rb["registry_entry_id"] and ra["receipt_id"] != rb["receipt_id"]
    assert ra["input_digest"] == rb["input_digest"] and ra["subject_ref_hash"] == rb["subject_ref_hash"]
    ta, tb = _tree(a / "bundle"), _tree(b / "bundle")
    assert {k for k in ta if ta[k] != tb[k]} >= {"manifest.json", "verification_receipt.json"}
    # members that carry no entropy are identical
    for stable in ("canonical_input.json", "policy/policy-pack.json", "p1.json", "p1.sha256"):
        assert ta[stable] == tb[stable], stable


def test_other_interpreters_give_the_same_bytes(tmp_path: Path) -> None:
    """Set LOQUITUR_EXTRA_PYTHONS to interpreters (os.pathsep separated) that have the siblings installed."""

    extra = [p for p in os.environ.get("LOQUITUR_EXTRA_PYTHONS", "").split(os.pathsep) if p]
    if not extra:
        pytest.skip("LOQUITUR_EXTRA_PYTHONS is not set")
    evidence, salt = _setup(tmp_path)
    first = tmp_path / "base"
    _run(sys.executable, first, evidence, salt, cwd=tmp_path, env_extra={}, replay=None)
    reference = _tree(first)
    for i, python in enumerate(extra):
        out = tmp_path / f"py{i}"
        _run(python, out, evidence, salt, cwd=tmp_path, env_extra={}, replay=first / "run-record.json")
        assert _tree(out) == reference, python
