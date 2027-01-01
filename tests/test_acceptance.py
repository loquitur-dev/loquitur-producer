"""Both reference verifiers accept the producer's output with the expected outcome."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from support import accept
from support.signer import TestSigner
from test_pipeline import inputs, make_set

from loquitur.produce import pipeline
from loquitur.produce.jsonio import canonical as _canonical
from loquitur.produce.signing import accept_signature

pytestmark = pytest.mark.acceptance


@pytest.fixture(scope="module")
def ts_dist(ref_dir: Path) -> Path:
    dist = ref_dir / "loquitur-verify-ts" / "dist"
    if not accept.node_available() or not (dist / "src" / "index.js").exists():
        pytest.skip("loquitur-verify-ts is not built in the reference copy, or node is missing")
    return dist


class Produced:
    def __init__(self, root: Path, name: str, mutate: Any = None, issuer: TestSigner | None = None) -> None:
        self.root = root
        self.issuer = issuer or TestSigner("issuer-key-1")
        self.rootkey = TestSigner("root-key-1")
        result = pipeline.build(inputs(make_set(root / "evidence", name, mutate), self.issuer))
        self.result = result
        out = root / "out"
        pipeline.write_output(result, out)
        request = json.loads((out / "signing-request.json").read_text(encoding="utf-8"))
        self.entry_path = root / "entry.json"
        signed, _ = accept_signature(result.unsigned_entry, request, self.issuer.respond(request))
        self.entry_path.write_bytes(_canonical(signed))
        registry, roots = accept.make_trust(self.issuer, self.rootkey, signed)
        self.registry_path, self.roots_path = root / "registry.json", root / "roots.json"
        self.registry_path.write_text(json.dumps(registry), encoding="utf-8")
        self.roots_path.write_text(json.dumps(roots), encoding="utf-8")
        self.bundle = out / "bundle"

    def both(self, ts_dist: Path, *, full: bool = True) -> tuple[accept.Report, accept.Report]:
        args = (self.bundle, self.entry_path, self.registry_path if full else None, self.roots_path if full else None)
        return accept.run_python(*args), accept.run_ts(ts_dist, *args)


def _expect(py: accept.Report, ts: accept.Report, status: str, exit_code: int) -> None:
    assert py.surface() == ts.surface(), (py.raw, ts.raw)
    assert (py.status, py.exit_code) == (status, exit_code), py.raw


def test_pass_is_offline_ok_in_both(tmp_path: Path, ts_dist: Path) -> None:
    py, ts = Produced(tmp_path, "e1").both(ts_dist)
    _expect(py, ts, "OFFLINE_OK", 0)
    assert py.raw["checks"]["registry_link"] is True


def test_warn_is_review_in_both(tmp_path: Path, ts_dist: Path) -> None:
    py, ts = Produced(tmp_path, "e2").both(ts_dist)
    _expect(py, ts, "OFFLINE_REVIEW", 2)


def test_review_verdict_is_review_in_both(tmp_path: Path, ts_dist: Path) -> None:
    def mutate(ci: dict[str, Any]) -> None:
        del ci["claims"]["nav_per_unit"]

    py, ts = Produced(tmp_path, "e1", mutate).both(ts_dist)
    _expect(py, ts, "OFFLINE_REVIEW", 2)


def test_link_only_run_is_integrity_and_link(tmp_path: Path, ts_dist: Path) -> None:
    py, ts = Produced(tmp_path, "e1").both(ts_dist, full=False)
    assert py.surface() == ts.surface()
    assert py.raw["checks"]["registry_link"] is True


# --- negative controls: the harness must be able to fail --------------------------------------------


def test_control_changed_byte_fails(tmp_path: Path, ts_dist: Path) -> None:
    p = Produced(tmp_path, "e1")
    target = p.bundle / "documents" / "valuation_policy.pdf"
    target.write_bytes(target.read_bytes() + b"x")
    _expect(*p.both(ts_dist), "OFFLINE_FAIL", 1)


def test_control_extra_file_is_review(tmp_path: Path, ts_dist: Path) -> None:
    p = Produced(tmp_path, "e1")
    (p.bundle / "extra.txt").write_bytes(b"x")
    py, ts = p.both(ts_dist)
    _expect(py, ts, "OFFLINE_REVIEW", 2)
    assert "bundle_extra_files" in py.review_reasons or py.reason == "bundle_extra_files"


def test_control_without_envelope_is_review(tmp_path: Path, ts_dist: Path) -> None:
    p = Produced(tmp_path, "e1")
    (p.bundle / "envelope_env1.json").unlink()
    (p.bundle / "envelope.sha256").unlink()
    py, ts = p.both(ts_dist)
    _expect(py, ts, "OFFLINE_REVIEW", 2)


def test_control_unauthorized_key_is_not_ok(tmp_path: Path, ts_dist: Path) -> None:
    p = Produced(tmp_path, "e1")
    stranger = TestSigner("issuer-key-1")  # same key id, another key: the registry holds the real public key
    request = json.loads((p.root / "out" / "signing-request.json").read_text(encoding="utf-8"))
    signed, _ = accept_signature(p.result.unsigned_entry, request, stranger.respond(request))
    p.entry_path.write_bytes(_canonical(signed))
    py, ts = p.both(ts_dist)
    assert py.surface() == ts.surface()
    assert py.status != "OFFLINE_OK"


def test_control_tampered_entry_fails_link(tmp_path: Path, ts_dist: Path) -> None:
    p = Produced(tmp_path, "e1")
    entry = json.loads(p.entry_path.read_text(encoding="utf-8"))
    entry["manifest_hash"] = "sha256:" + "0" * 64
    p.entry_path.write_text(json.dumps(entry), encoding="utf-8")
    py, ts = p.both(ts_dist)
    assert py.surface() == ts.surface()
    assert py.status == "OFFLINE_FAIL"
