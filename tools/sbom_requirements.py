"""The requirements an install of local wheels needs from elsewhere, for the SBOM environment of the release job.

    python tools/sbom_requirements.py WHEEL [WHEEL ...] > requirements.txt

Prints, one per line, every `Requires-Dist` of the wheels given that is not behind an extra and does not name one of
those wheels' own distributions. The release job installs the wheels themselves from local files with `--no-index`,
and downloads only what this prints, so a distribution it has as a local wheel (loquitur-schemas, which is on no
package index) is never looked up on an index. A wheel without metadata is an error. Standard library only.
"""

from __future__ import annotations

import re
import sys
import zipfile
from email.parser import Parser
from pathlib import Path


def _name(text: str) -> str:
    """The normalized distribution name a requirement or a `Name` field starts with (PEP 503)."""

    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", text)
    if match is None:
        raise ValueError(f"no distribution name in {text!r}")
    return re.sub(r"[-_.]+", "-", match.group(1)).lower()


def _metadata(wheel: Path) -> tuple[str, list[str]]:
    with zipfile.ZipFile(wheel) as z:
        names = [n for n in z.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
        if len(names) != 1:
            raise ValueError(f"{wheel.name}: expected one .dist-info/METADATA, found {len(names)}")
        message = Parser().parsestr(z.read(names[0]).decode("utf-8"))
    name = message.get("Name")
    if not name:
        raise ValueError(f"{wheel.name}: the metadata has no Name")
    return _name(name), list(message.get_all("Requires-Dist") or [])


def requirements(wheels: list[Path]) -> list[str]:
    read = [_metadata(w) for w in wheels]
    local = {name for name, _ in read}
    out: list[str] = []
    for _, requires in read:
        for req in requires:
            marker = req.split(";", 1)[1] if ";" in req else ""
            if re.search(r"\bextra\s*==", marker) or _name(req) in local or req in out:
                continue
            out.append(req)
    return out


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        lines = requirements([Path(a) for a in args])
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"sbom requirements: {exc}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
