"""P1, manifest, sidecars and the producer's own recomputation of a staged bundle.

The constructions are those of canonicalization-and-hashing.md section 3 and bundle-objects.md.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from . import names
from .errors import Refusal
from .jsonio import canonical, digest, non_empty, sha256_hex

MANIFEST_SCHEMA_VERSION = "loquitur.bundle.v1"
MAX_MEMBER_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_FILE_ENTRIES = 512
_NONCE = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def build_p1(canonical_input: Mapping[str, Any]) -> dict[str, Any]:
    """P1 commits the whole canonical input: the producer never writes ``ik``."""

    return {"s": "p1", "v": 1, "ih": digest(canonical(canonical_input, what="canonical input"))}


def sidecar(obj: Any) -> bytes:
    """64 lowercase hex characters, no newline: the digest of the object's canonical bytes."""

    return sha256_hex(canonical(obj)).encode("ascii")


def build_manifest(bundle_id: str, nonce: str, members: Mapping[str, bytes]) -> dict[str, Any]:
    if _NONCE.fullmatch(nonce) is None:
        raise Refusal("bad_nonce", "the nonce must be 64 lowercase hexadecimal characters")
    if not non_empty(bundle_id):
        raise Refusal("bad_bundle_id", "the bundle id must not be empty")
    check_member_set(members)
    return {
        "bundle_id": bundle_id,
        "files": {name: digest(data) for name, data in sorted(members.items())},
        "nonce": nonce,
        "schema_version": MANIFEST_SCHEMA_VERSION,
    }


def check_member_set(members: Mapping[str, bytes]) -> None:
    """Names, reserved names, conflicts and the size bounds, before anything is written."""

    if not members:
        raise Refusal("empty_manifest", "a manifest that declares nothing commits to nothing")
    if len(members) > MAX_FILE_ENTRIES:
        raise Refusal("too_many_members", f"more than {MAX_FILE_ENTRIES} file entries")
    total = 0
    for name, data in members.items():
        if not names.is_portable_member_name(name):
            raise Refusal("member_name_not_portable", f"{name!r} is not a portable member name")
        if names.is_manifest_key_forbidden(name):
            raise Refusal("member_name_forbidden", f"{name!r} cannot be declared in the manifest")
        if names.is_reserved(name):
            raise Refusal("member_name_reserved", f"{name!r} is reserved for a later bundle version")
        if name in names.STRUCTURAL:
            raise Refusal("member_name_structural", f"{name!r} is a structural name and is never declared")
        if len(data) > MAX_MEMBER_BYTES:
            raise Refusal("member_too_large", f"{name!r} exceeds {MAX_MEMBER_BYTES} bytes")
        total += len(data)
    if total > MAX_TOTAL_BYTES:
        raise Refusal("bundle_too_large", f"members exceed {MAX_TOTAL_BYTES} bytes in total")
    conflict = names.find_conflict(members)
    if conflict is not None:
        raise Refusal("member_names_conflict", f"{conflict[0]!r} and {conflict[1]!r} conflict")


def check_bundle_bounds(files: Mapping[str, bytes]) -> None:
    """The bounds of bundle-objects.md section 5 over every file of the bundle as it will be written, the structural
    members included: a verifier applies them to the archive of the bundle, so the producer never writes a bundle
    whose archive a verifier refuses. The declared members are bounded before (``check_member_set``)."""

    if len(files) > MAX_FILE_ENTRIES:
        raise Refusal("too_many_members", f"the bundle would have more than {MAX_FILE_ENTRIES} file entries")
    for name, data in files.items():
        if len(data) > MAX_MEMBER_BYTES:
            raise Refusal("member_too_large", f"{name!r} would exceed {MAX_MEMBER_BYTES} bytes")
    if sum(len(data) for data in files.values()) > MAX_TOTAL_BYTES:
        raise Refusal(
            "bundle_too_large", f"the bundle with its structural members would exceed {MAX_TOTAL_BYTES} bytes"
        )


def recompute_problems(files: Mapping[str, bytes]) -> list[str]:
    """Recompute every digest of a staged bundle. An empty list means the bundle is consistent.

    This is the producer's own check, the ground of ``INTEGRITY_OK``. It is not a verifier run.
    """

    problems: list[str] = []

    def load(name: str) -> Any:
        try:
            return json.loads(files[name].decode("utf-8"))
        except (KeyError, ValueError):
            problems.append(f"{name}: missing or not JSON")
            return None

    manifest = load("manifest.json")
    if not isinstance(manifest, dict):
        return problems
    if files.get("manifest.sha256") != sidecar(manifest):
        problems.append("manifest.sha256 does not match the manifest")
    declared = manifest.get("files")
    if not isinstance(declared, dict) or not declared:
        problems.append("manifest declares no member")
        return problems
    for name, value in declared.items():
        if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
            problems.append(f"{name}: malformed digest in the manifest")
        elif name not in files:
            problems.append(f"{name}: declared and absent")
        elif digest(files[name]) != value:
            problems.append(f"{name}: digest differs from the manifest")
    for name in files:
        if name not in declared and name not in names.STRUCTURAL:
            problems.append(f"{name}: present and undeclared")
    p1 = load("p1.json")
    if isinstance(p1, dict):
        if files.get("p1.sha256") != sidecar(p1):
            problems.append("p1.sha256 does not match p1.json")
        canon_input = load("canonical_input.json")
        if isinstance(canon_input, dict):
            ik = p1.get("ik")
            payload = canon_input if ik is None else {k: canon_input.get(k) for k in ik}
            if p1.get("ih") != digest(canonical(payload)):
                problems.append("p1.ih does not match the canonical input")
    return problems
