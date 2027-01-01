"""Acceptance harness: run both reference verifiers over a produced bundle and compare their reports.

The Python verifier runs through its command line (``--json``). The TypeScript verifier has no command
line in 0.1.0, so a small Node script calls its library. Both come from git-archive copies of the
reference repositories, never from a working tree, and nothing is built inside those repositories.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

from loquitur.schemas.trust_root import trust_registry_signing_bytes

from .signer import N, TestSigner

SURFACE = ("status", "verdict", "exit_code")
NODE_RUNNER = Path(__file__).with_name("verify_ts.mjs")
EVALUATION_TIME = "2026-09-20T00:00:00Z"


@dataclass
class Report:
    status: str
    verdict: str | None
    exit_code: int
    reason: str | None
    errors: list[str]
    review_reasons: list[str]
    raw: dict[str, Any]

    def surface(self) -> tuple[Any, ...]:
        return (self.status, self.verdict, self.exit_code, self.reason, tuple(self.errors))


def _report(raw: dict[str, Any], exit_code: int) -> Report:
    outcome = raw.get("outcome") or {}
    return Report(
        status=raw["status"],
        verdict=raw.get("verdict"),
        exit_code=exit_code,
        reason=outcome.get("reason"),
        errors=sorted(e["code"] for e in raw.get("errors", [])),
        review_reasons=sorted(outcome.get("review_reasons") or raw.get("review_reasons") or []),
        raw=raw,
    )


def make_trust(
    issuer: TestSigner, root: TestSigner, entry: dict[str, Any], *, root_key_id: str = "root-key-1"
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (trust registry signed by the root, trust-root document), both built at test time."""

    registry: dict[str, Any] = {
        "effective_at": "2026-09-01T00:00:00Z",
        "entries": [
            {
                "allowed_asset_types": [entry["asset_type"]],
                "allowed_workflows": [entry["workflow"]],
                "effective_from": "2026-09-01T00:00:00Z",
                "expires_at": "2026-12-31T00:00:00Z",
                "issuer_display_name": "Synthetic Issuer",
                "issuer_id": entry["issuer_id"],
                "issuer_key_id": issuer.key_id,
                "key_type": "secp256k1",
                "notes": "Synthetic test issuer.",
                "public_key_hex": issuer.public_key_hex,
                "revocation_reason": None,
                "revoked_at": None,
                "status": "active",
            }
        ],
        "expires_at": "2026-12-31T00:00:00Z",
        "issued_at": "2026-09-01T00:00:00Z",
        "object_type": "trust_registry",
        "registry_operator_id": "operator_synthetic_test",
        "registry_version": "0.1.0-test",
        "schema_version": "v1",
        "trust_registry_id": "tr_synthetic_test_0001",
    }
    import hashlib

    digest = hashlib.sha256(trust_registry_signing_bytes(registry)).digest()
    der = root._key.sign(digest, ec.ECDSA(asym_utils.Prehashed(hashes.SHA256())))
    r, s = asym_utils.decode_dss_signature(der)
    if s > N // 2:
        s = N - s
    registry["signature"] = {
        "algorithm": "secp256k1_ecdsa_sha256",
        "key_id": root_key_id,
        "signature": f"{r:064x}{s:064x}",
    }
    roots = {
        "object_type": "trust_root_document",
        "schema_version": "v1",
        "roots": [
            {
                "key_id": root_key_id,
                "key_type": "secp256k1",
                "public_key_hex": root.public_key_hex,
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
            }
        ],
    }
    return registry, roots


def run_python(bundle: Path, entry: Path | None, registry: Path | None, roots: Path | None) -> Report:
    args = [str(bundle), "--json"]
    if entry:
        args += ["--registry-entry", str(entry)]
    if registry:
        args += ["--trust-registry", str(registry)]
    if roots:
        args += ["--trust-root", str(roots)]
    if registry:
        args += ["--evaluation-time", EVALUATION_TIME]
    code = "import sys; from loquitur.verify.cli import main; raise SystemExit(main(sys.argv[1:]))"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True, env=env, timeout=120)
    return _report(json.loads(proc.stdout), proc.returncode)


def node_available() -> bool:
    return shutil.which("node") is not None


def run_ts(ts_dist: Path, bundle: Path, entry: Path | None, registry: Path | None, roots: Path | None) -> Report:
    args = [
        "node",
        str(NODE_RUNNER),
        str(ts_dist),
        str(bundle),
        str(entry or ""),
        str(registry or ""),
        str(roots or ""),
        EVALUATION_TIME,
    ]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"node runner failed: {proc.stderr[:500]}")
    data = json.loads(proc.stdout)
    return _report(data["report"], data["exit_code"])
