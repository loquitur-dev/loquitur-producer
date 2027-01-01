"""Strict JSON in, canonical bytes out, digests.

Loading and canonicalization are the functions of ``loquitur-schemas``, which implement the input
strictness rules of the specification. The producer adds nothing of its own to what a document is
allowed to be.
"""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path
from typing import Any

from loquitur.schemas import RegistryCanonicalizationError, SchemaValidationUsageError, canonical_json_bytes
from loquitur.schemas.validator import input_strictness_violation, load_json_document

from .errors import Refusal

# The whitespace set W of the specification (bundle-objects.md section 2): a free string is empty when every
# code point is in W. Python's str.strip() leaves U+FEFF and a few others in place, so it is never used for this.
WHITESPACE = frozenset(
    "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\xa0\u1680\u2000\u2001\u2002\u2003"
    "\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def non_empty(text: object) -> bool:
    """A string with at least one code point outside W."""

    return isinstance(text, str) and any(ch not in WHITESPACE for ch in text)


# No file the producer is given is read above this size: the bound of a bundle member, which is also that of every
# document of the command line.
MAX_FILE_BYTES = 20 * 1024 * 1024


def _file_state(path: Path) -> tuple[int, int, int] | None:
    """What tells a regular file that was replaced or written to while it was read; None when there is none to tell."""

    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_size, st.st_mtime_ns, st.st_ino) if stat.S_ISREG(st.st_mode) else None


def load_strict(path: Path, *, what: str, limit: int | None = None, code: str = "input_too_large") -> Any:
    """Read a JSON document under the protocol's input strictness, or refuse.

    The reader of ``loquitur-schemas`` takes a path and reads the whole file, so the size of a regular file is
    checked before, and a file that changed while it was read is refused: what was read is never above the bound.
    """

    bound = MAX_FILE_BYTES if limit is None else limit
    before = _file_state(path)
    if before is not None and before[0] > bound:
        raise Refusal(code, f"{what}: the file exceeds {bound} bytes")
    try:
        document = load_json_document(path)
    except SchemaValidationUsageError as exc:
        raise Refusal("input_not_strict_json", f"{what}: {exc}") from exc
    if _file_state(path) != before:
        raise Refusal("input_changed", f"{what}: the file changed while it was read")
    return document


def read_bounded(path: Path, *, what: str, code: str = "input_too_large") -> bytes:
    """The bytes of a file, or a refusal above the bound; one byte more is read only to know that it is above."""

    with path.open("rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise Refusal(code, f"{what}: the file exceeds {MAX_FILE_BYTES} bytes")
    return data


def check_value(value: Any, *, what: str) -> None:
    """Refuse an in-memory value that input strictness would refuse when loaded."""

    violation = input_strictness_violation(value)
    if violation is not None:
        raise Refusal("input_strictness", f"{what}: {violation}")


def canonical(value: Any, *, what: str = "value") -> bytes:
    try:
        return bytes(canonical_json_bytes(value))
    except (RegistryCanonicalizationError, RecursionError) as exc:
        raise Refusal("not_canonicalizable", f"{what}: {exc}") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(data: bytes) -> str:
    """The self-describing digest of the protocol: ``sha256:`` and 64 lowercase hex characters."""

    return "sha256:" + sha256_hex(data)
