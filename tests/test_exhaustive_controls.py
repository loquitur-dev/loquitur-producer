"""Exhaustive negative controls: one change at a time, at every position that matters, never a pass.

`test_controls.py` changes whole members and fields and runs both verifiers. Here the reference Python
verifier is called in process, so every character of the signature and of each digest, a byte at many
positions of every file, and every date can be changed one by one. A sample of the cases is repeated
through the TypeScript verifier to show that the two agree.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from support import accept
from test_acceptance import Produced, ts_dist  # noqa: F401

# The reference Python verifier is installed only where the acceptance job installs it (LOQUITUR_REF_DIR);
# elsewhere this module is skipped and says why, like the other acceptance tests.
_runner = pytest.importorskip(
    "loquitur.verify.runner",
    reason="loquitur-verify is not installed: the exhaustive controls run in the acceptance job",
)
verify_path = _runner.verify_path

pytestmark = pytest.mark.acceptance
FLIP = {c: format((int(c, 16) + 1) % 16, "x") for c in "0123456789abcdef"}


@pytest.fixture(scope="module")
def good(tmp_path_factory: pytest.TempPathFactory, ref_dir: Path) -> dict[str, Any]:  # noqa: ARG001
    produced = Produced(tmp_path_factory.mktemp("exhaustive"), "e1")
    entry = json.loads(produced.entry_path.read_text(encoding="utf-8"))
    return {
        "p": produced,
        "entry": entry,
        "roots": json.loads(produced.roots_path.read_text(encoding="utf-8")),
        "work": tmp_path_factory.mktemp("work"),
    }


def _status(good: dict[str, Any], bundle: Path | None = None, entry: dict[str, Any] | None = None) -> str:
    p: Produced = good["p"]
    work: Path = good["work"]
    entry_path = p.entry_path
    if entry is not None:
        entry_path = work / "entry.json"
        entry_path.write_text(json.dumps(entry), encoding="utf-8")
    report = verify_path(
        bundle or p.bundle,
        registry_entry_path=entry_path,
        trust_registry_path=p.registry_path,
        evaluation_time=accept.EVALUATION_TIME,
        trust_roots=good["roots"],
    )
    return str(report.status)


def _bundle_with(good: dict[str, Any], member: str, data: bytes) -> Path:
    target = good["work"] / "bundle"
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(good["p"].bundle, target)
    (target / member).write_bytes(data)
    return target


def test_the_unmodified_case_passes_in_process(good: dict[str, Any]) -> None:
    assert _status(good) == "OFFLINE_OK"


def test_every_character_of_the_signature_blocks_ok(good: dict[str, Any], ts_dist: Path) -> None:  # noqa: F811
    entry = good["entry"]
    sig = entry["signature"]["signature"]
    assert len(sig) == 128
    for i in range(128):
        changed = sig[:i] + FLIP[sig[i]] + sig[i + 1 :]
        mutated = {**entry, "signature": {**entry["signature"], "signature": changed}}
        assert _status(good, entry=mutated) != "OFFLINE_OK", i
    p: Produced = good["p"]
    for i in (0, 31, 63, 64, 100, 127):  # a sample, through both verifiers
        changed = sig[:i] + FLIP[sig[i]] + sig[i + 1 :]
        path = good["work"] / f"sig{i}.json"
        path.write_text(
            json.dumps({**entry, "signature": {**entry["signature"], "signature": changed}}), encoding="utf-8"
        )
        args = (p.bundle, path, p.registry_path, p.roots_path)
        py, ts = accept.run_python(*args), accept.run_ts(ts_dist, *args)
        assert py.surface() == ts.surface() and py.status != "OFFLINE_OK", i


@pytest.mark.parametrize("field", ["manifest_hash", "receipt_hash", "subject_ref_hash"])
def test_every_character_of_each_digest_in_the_entry_blocks_ok(good: dict[str, Any], field: str) -> None:
    value = good["entry"][field]
    start = len("sha256:")
    for i in range(start, len(value)):
        changed = value[:i] + FLIP[value[i]] + value[i + 1 :]
        assert _status(good, entry={**good["entry"], field: changed}) != "OFFLINE_OK", (field, i)


def test_every_date_changed_blocks_ok(good: dict[str, Any], ts_dist: Path) -> None:  # noqa: F811
    entry = good["entry"]
    for field in ("issued_at", "effective_at"):
        if field not in entry:
            continue
        for new in ("2026-09-14T10:00:01Z", "2026-09-14T09:59:59Z", "2025-09-14T10:00:00Z", "2026-02-30T00:00:00Z",
                    "2026-09-14T10:00:00", "2026-09-14", ""):  # fmt: skip
            assert _status(good, entry={**entry, field: new}) != "OFFLINE_OK", (field, new)
    bundle = good["p"].bundle
    for member, key in (("verification_receipt.json", "verified_at"), ("canonical_input.json", "evaluation_clock")):
        doc = json.loads((bundle / member).read_text(encoding="utf-8"))
        for new in ("2026-09-14T09:00:01Z", "2000-01-01T00:00:00Z", "2026-02-30T00:00:00Z", "yesterday"):
            changed = {**doc, key: new}
            data = json.dumps(changed, separators=(",", ":")).encode()
            assert _status(good, _bundle_with(good, member, data)) != "OFFLINE_OK", (member, new)


def test_a_byte_changed_at_many_positions_of_every_file_blocks_ok(good: dict[str, Any]) -> None:
    root: Path = good["p"].bundle
    members = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    runs = 0
    for member in members:
        data = (root / member).read_bytes()
        positions = sorted({0, len(data) // 4, len(data) // 2, (3 * len(data)) // 4, len(data) - 1, 1 % len(data)})
        for pos in positions:
            for delta in (0x01, 0x20):
                mutated = bytearray(data)
                mutated[pos] ^= delta
                if bytes(mutated) == data:
                    continue
                status = _status(good, _bundle_with(good, member, bytes(mutated)))
                runs += 1
                # a change inside the whitespace of a canonical-digest member (or the case of a hex digit of a
                # sidecar that is compared as text) can leave the value unchanged: those are the only exceptions
                # and are named below; every other byte must move the status off OFFLINE_OK
                if status == "OFFLINE_OK":
                    assert member in {"manifest.json", "verification_receipt.json", "envelope_env1.json"}, (
                        member,
                        pos,
                        delta,
                    )
                    assert json.loads(bytes(mutated).decode("utf-8", "replace") or "null") == json.loads(
                        data.decode()
                    ), (member, pos)
    assert runs >= 150


def test_every_character_of_a_sidecar_and_of_the_envelope_links_blocks_ok(good: dict[str, Any]) -> None:
    root: Path = good["p"].bundle
    for sidecar in ("manifest.sha256", "p1.sha256", "envelope.sha256"):
        text = (root / sidecar).read_text(encoding="ascii")
        assert len(text) == 64
        for i in range(64):
            changed = text[:i] + FLIP[text[i]] + text[i + 1 :]
            assert _status(good, _bundle_with(good, sidecar, changed.encode())) != "OFFLINE_OK", (sidecar, i)
    envelope = json.loads((root / "envelope_env1.json").read_text(encoding="utf-8"))
    for key in ("bundle_manifest_sha256", "p1_sha256"):
        value = envelope[key]
        for i in range(len("sha256:"), len(value), 4):
            changed = {**envelope, key: value[:i] + FLIP[value[i]] + value[i + 1 :]}
            data = json.dumps(changed, separators=(",", ":"), sort_keys=True).encode()
            assert _status(good, _bundle_with(good, "envelope_env1.json", data)) != "OFFLINE_OK", (key, i)
