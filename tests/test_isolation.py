"""Isolation: what the producer touches during a run, shown by the interpreter's own runtime events.

A runtime hook sees every file open, socket and subprocess the process makes while a build, a ZIP write
and a finish run. The test then asserts that the producer read only its inputs and the libraries it
imports, wrote only inside the output directory, opened no socket and started no process.
"""

from __future__ import annotations

import ast
import json
import os
import sys
import sysconfig
from pathlib import Path
from typing import Any

from support.signer import TestSigner
from test_pipeline import FIX, SALT, fixed_ids, make_set

from loquitur.produce import cli, pipeline

SRC = Path(__file__).resolve().parents[1] / "src" / "loquitur" / "produce"
EVENTS: list[tuple[str, tuple[Any, ...]]] = []
STATE = {"recording": False}
WATCHED = {
    "open",
    "socket.connect",
    "socket.bind",
    "socket.getaddrinfo",
    "socket.__new__",
    "subprocess.Popen",
    "os.system",
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "ctypes.dlopen",
}


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if STATE["recording"] and event in WATCHED:
        EVENTS.append((event, args))


sys.addaudithook(_hook)


def _inside(path: str, roots: list[Path]) -> bool:
    try:
        resolved = Path(path).resolve()
    except (OSError, ValueError):
        return False
    return any(resolved == r or r in resolved.parents for r in roots)


def test_a_full_run_touches_only_what_it_should(tmp_path: Path) -> None:
    evidence = make_set(tmp_path / "ev", "e2")
    out = tmp_path / "out"
    work = tmp_path / "cwd"
    work.mkdir()
    signer = TestSigner()
    inputs = pipeline.BuildInputs(
        evidence_dir=evidence,
        pack_path=FIX / "policy-pack.json",
        issuer_id="issuer_synthetic_demo",
        issuer_key_id=signer.key_id,
        salt_hex=SALT,
        issued_at="2026-09-14T10:00:00Z",
        ids=fixed_ids(),
    )
    warm = pipeline.build(inputs)  # warm the imports and caches: what is measured is the producer's own behaviour
    response = tmp_path / "response.json"
    response.write_text(json.dumps(signer.respond(warm.request)), encoding="utf-8")  # same ids, same request
    before = set(tmp_path.rglob("*"))
    old = os.getcwd()
    os.chdir(work)
    EVENTS.clear()
    STATE["recording"] = True
    try:
        res = pipeline.build(inputs)
        pipeline.write_output(res, out, with_zip=True)
        pipeline.finish(out, response, public_key_hex=None)
    finally:
        STATE["recording"] = False
        os.chdir(old)

    staging = out.with_name(out.name + ".staging-" + res.record["nonce"][:8])
    writable = [out.resolve(), staging.resolve()]
    readable = [
        evidence.resolve(),
        FIX.resolve(),
        response.resolve(),
        out.resolve(),
        staging.resolve(),
        Path(sys.prefix).resolve(),
        Path(sys.base_prefix).resolve(),
        Path(sysconfig.get_path("stdlib")).resolve(),
        SRC.parent.parent.resolve(),
        *(Path(p).resolve() for p in sys.path if p and Path(p).is_absolute()),  # the libraries it imports
        *(Path(p).resolve() for p in (sysconfig.get_path("purelib"), sysconfig.get_path("platlib"))),
    ]
    bad: list[str] = []
    writes: list[str] = []
    for event, args in EVENTS:
        if event == "open":
            path, mode, flags = args[0], args[1], args[2]
            if isinstance(path, int):
                continue
            text = path.decode() if isinstance(path, bytes) else str(path)
            writing = (
                bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC))
                if isinstance(flags, int)
                else any(c in str(mode) for c in "wax+")
            )
            if writing:
                writes.append(text)
                if not _inside(text, writable[:2]):
                    bad.append(f"write outside the output: {text}")
            elif not _inside(text, readable):
                bad.append(f"read outside inputs and libraries: {text}")
        else:
            bad.append(f"{event} {args!r}")
    assert bad == [], bad
    assert writes, "the hook saw no write: it is not recording"
    assert list(work.iterdir()) == []  # nothing in the working directory
    created = set(tmp_path.rglob("*")) - before
    assert all(p == out or out in p.parents for p in created), sorted(str(p) for p in created)


def test_imports_are_the_standard_library_the_siblings_and_cryptography() -> None:
    allowed_top = set(sys.stdlib_module_names) | {"loquitur", "cryptography"}
    found: dict[str, set[str]] = {}
    for path in SRC.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                if name.split(".")[0] not in allowed_top:
                    found.setdefault(path.name, set()).add(name)
                if name.startswith("loquitur.") and not name.startswith(("loquitur.schemas", "loquitur.produce")):
                    found.setdefault(path.name, set()).add(name)
    assert found == {}


def test_only_the_envelope_module_knows_the_envelope() -> None:
    literals = ("env1", "envelope_env1", "envelope.sha256", "bundle_manifest_sha256")
    allowed = {"envelope.py", "names.py"}  # names.py lists the structural file names of the bundle layout
    offenders = {
        p.name: [lit for lit in literals if lit in p.read_text(encoding="utf-8")]
        for p in SRC.glob("*.py")
        if p.name not in allowed and any(lit in p.read_text(encoding="utf-8") for lit in literals)
    }
    assert offenders == {}


def test_nothing_prints_the_salt(tmp_path: Path, capsys: Any) -> None:
    evidence = make_set(tmp_path / "ev", "e1")
    salt = tmp_path / "salt.txt"
    salt.write_text(SALT, encoding="ascii")
    base = [
        "build", "--evidence", str(evidence), "--pack", str(FIX / "policy-pack.json"),
        "--issuer-id", "issuer_synthetic_demo", "--issuer-key-id", "k1", "--salt-file", str(salt),
        "--issued-at", "2026-09-14T10:00:00Z", "--include-subject-opening",
    ]  # fmt: skip
    assert cli.main([*base, "--out", str(tmp_path / "o"), "--json"]) == 0
    assert cli.main([*base, "--out", str(tmp_path / "o")]) == 1  # output exists
    assert cli.main([*base, "--out", str(tmp_path / "o2"), "--pack-sha256", "sha256:" + "0" * 64]) == 1
    salt.write_text(SALT[:-1], encoding="ascii")  # a salt that is one character short
    assert cli.main([*base, "--out", str(tmp_path / "o3")]) == 1
    seen = capsys.readouterr()
    for text in (SALT, SALT[:-1]):
        assert text not in seen.out and text not in seen.err


def test_the_recorder_does_see_an_outside_read_a_socket_and_a_process(tmp_path: Path) -> None:
    """Self-test of the runtime hook: without it the test above could pass because it sees nothing."""

    import socket
    import subprocess

    probe = Path.home() / ".loquitur_isolation_probe_does_not_exist"
    EVENTS.clear()
    STATE["recording"] = True
    try:
        try:
            probe.read_bytes()
        except OSError:
            pass
        sock = socket.socket()
        sock.close()
        subprocess.run([sys.executable, "-c", "pass"], check=True)
    finally:
        STATE["recording"] = False
    kinds = {event for event, _ in EVENTS}
    assert {"open", "socket.__new__", "subprocess.Popen"} <= kinds
    assert any(event == "open" and str(probe) in str(args[0]) for event, args in EVENTS)
    assert not _inside(str(probe), [tmp_path.resolve()])
