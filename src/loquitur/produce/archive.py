"""A deterministic ZIP archive of a bundle.

The specification states what an archive reader accepts and nothing about how to write one, so this
writer follows the narrowest reading of the intake rules (bundle-objects.md section 5): file entries
only, portable names in byte order, the bundle root at the top level, method stored (deflate output
depends on the zlib build, stored does not), a fixed timestamp, regular-file attributes, no extra
fields, no data descriptors, no comment. The same bundle gives the same archive bytes everywhere.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Mapping

from . import names
from .errors import Refusal

_DATE = (1980, 1, 1, 0, 0, 0)
_MODE = 0o100644 << 16
_CREATE_SYSTEM_UNIX = 3


def zip_bytes(files: Mapping[str, bytes]) -> bytes:
    for name in files:
        if not names.is_portable_member_name(name):
            raise Refusal("member_name_not_portable", f"{name!r} cannot be an archive entry")
    if names.find_conflict(files) is not None:
        raise Refusal("member_names_conflict", "member names conflict")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name in sorted(files, key=lambda n: n.encode("ascii")):
            info = zipfile.ZipInfo(name, _DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = _CREATE_SYSTEM_UNIX
            info.external_attr = _MODE
            archive.writestr(info, files[name])
    return buffer.getvalue()
