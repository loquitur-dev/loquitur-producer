"""Portable member names, structural names, reserved names (bundle-objects.md sections 1 and 2)."""

from __future__ import annotations

import re
from collections.abc import Iterable

STRUCTURAL = frozenset(
    {
        "manifest.json",
        "manifest.sha256",
        "envelope_env1.json",
        "envelope.sha256",
        "verification_receipt.json",
    }
)
RESERVED_FILES = frozenset({"document_index.json", "claims_openings.json"})
RESERVED_DIR = "attestations"

_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_DEVICES = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
)
_MAX_NAME_BYTES = 255


def _lower(name: str) -> str:
    """Fold ASCII letters only, the one folding the specification applies."""

    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)


def fold(name: str) -> str:
    """A name with its ASCII letters lower-cased, as the specification compares member names."""

    return _lower(name)


def is_portable_member_name(name: object) -> bool:
    if not isinstance(name, str) or not name:
        return False
    if len(name.encode("utf-8")) > _MAX_NAME_BYTES:
        return False
    for segment in name.split("/"):
        if not segment or _SEGMENT.fullmatch(segment) is None:
            return False
        if segment in {".", ".."} or segment.endswith(".") or segment.startswith("-"):
            return False
        if _lower(segment.split(".", 1)[0]) in _DEVICES:
            return False
    return True


def is_reserved(name: str) -> bool:
    return name in RESERVED_FILES or name.startswith(RESERVED_DIR + "/")


def is_manifest_key_forbidden(name: str) -> bool:
    return _lower(name) in {"manifest.json", "manifest.sha256"}


def find_conflict(names: Iterable[str]) -> tuple[str, str] | None:
    """Return a pair of names that conflict, or None.

    Two names conflict when they are equal once ASCII letters are lower-cased; when one names a file
    and equals a directory the other implies; or when two directories are equal that way and spelled
    differently.
    """

    files: dict[str, str] = {}
    dirs: dict[str, str] = {}
    ordered = sorted(names)
    for name in ordered:
        folded = _lower(name)
        if folded in files:
            return files[folded], name
        files[folded] = name
    for name in ordered:
        parts = name.split("/")
        for i in range(1, len(parts)):
            spelled = "/".join(parts[:i])
            folded = _lower(spelled)
            if folded in files:
                return files[folded], name
            if folded in dirs and dirs[folded] != spelled:
                return dirs[folded], spelled
            dirs[folded] = spelled
    return None
