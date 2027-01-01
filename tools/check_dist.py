"""Check the built files of the distribution: what they hold and what they must not hold.

    python tools/check_dist.py DIST_DIR [--tag vX.Y.Z]

Fails closed: a directory without exactly one wheel and one source distribution is a failure. Checks:

  - the wheel and the sdist hold no `loquitur/__init__.py` (the namespace is shared with sibling packages);
  - no member of either looks like private-key material: PEM private-key armour, a key file name, or a long
    hexadecimal run that is not a digest (a tripwire for a key or a salt introduced by accident);
  - the wheel holds the package, its `py.typed` marker and the licence files;
  - the sdist holds no test and no tool: they need a checkout, so a source distribution that shipped them would
    ship tests that cannot run (`MANIFEST.in` leaves them out);
  - the version in the file names is the version in `pyproject.toml` and has a section in `CHANGELOG.md`
    whose heading is `## [X.Y.Z] - YYYY-MM-DD` with a real calendar date, or, before the release,
    `## [X.Y.Z] - (date set at publication)`;
  - with `--tag`, the tag is `v` plus that version and the heading carries the date, not the placeholder.
"""

from __future__ import annotations

import argparse
import datetime
import re
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PRIVATE = "PRIV" + "ATE"
ARMOUR = re.compile(rb"-----BEGIN [A-Z0-9 ]*" + PRIVATE.encode() + rb" KEY|" + PRIVATE.encode() + rb" KEY-{5}")
# Key files, and salt files (`salt.txt`, which the README's quickstart writes, and `new-salt`, the command's name).
KEY_NAMES = re.compile(
    r"(^|/)(id_(rsa|ed25519|ecdsa)|[^/]*\.(pem|key|p12|pfx)|new-salt|[^/]*\.salt|[^/]*salt[^/]*\.(txt|hex|bin)|salt)$",
    re.IGNORECASE,
)
# 64 hexadecimal characters on their own: a digest is labelled `sha256:` or sits in a known file; a bare run
# outside the documented fixtures is reported for a person to read.
BARE_HEX = re.compile(rb"(?<![0-9A-Za-z:_-])[0-9a-fA-F]{64}(?![0-9A-Za-z-])")
ALLOWED_BARE_HEX_IN = ("tests/fixtures/", "docs/")


def _members(path: Path) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as z:
            out = [(n, z.read(n)) for n in z.namelist() if not n.endswith("/")]
    else:
        with tarfile.open(path) as t:
            for m in t.getmembers():
                if m.isfile():
                    handle = t.extractfile(m)
                    out.append((m.name.split("/", 1)[1] if "/" in m.name else m.name, handle.read() if handle else b""))
    return out


DATE_PLACEHOLDER = "(date set at publication)"


def changelog_problems(version: str, text: str, tag: str | None = None) -> list[str]:
    """The heading of the version is `## [X.Y.Z] - YYYY-MM-DD` with a real calendar date. Without a tag it may
    still carry the placeholder `(date set at publication)`; a tag needs the date of the release."""

    heading = re.search(rf"^## \[{re.escape(version)}\].*$", text, re.M)
    if heading is None:
        return [f"CHANGELOG.md has no section for {version}"]
    if heading.group(0) == f"## [{version}] - {DATE_PLACEHOLDER}":
        if tag is None:
            return []
        return [f"the CHANGELOG.md heading of {version} still has the date placeholder: a tag needs the date"]
    match = re.fullmatch(rf"## \[{re.escape(version)}\] - (\d{{4}}-\d{{2}}-\d{{2}})", heading.group(0))
    if match is None:
        return [f"the CHANGELOG.md heading of {version} carries no release date: {heading.group(0)!r}"]
    try:
        datetime.date.fromisoformat(match.group(1))
    except ValueError:
        return [f"the CHANGELOG.md date {match.group(1)!r} is not a calendar date"]
    return []


def check(dist: Path, tag: str | None, changelog: str | None = None) -> list[str]:
    problems: list[str] = []
    wheels = sorted(dist.glob("*.whl"))
    sdists = sorted(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        return [f"expected one wheel and one sdist in {dist}, found {len(wheels)} and {len(sdists)}"]
    version = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    if f"-{version}-" not in wheels[0].name or not sdists[0].name.endswith(f"-{version}.tar.gz"):
        problems.append(f"the file names do not carry version {version}: {wheels[0].name}, {sdists[0].name}")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8") if changelog is None else changelog
    problems += changelog_problems(version, changelog, tag)
    if tag is not None and tag != f"v{version}":
        problems.append(f"the tag {tag} is not v{version}")
    for path in (wheels[0], sdists[0]):
        names = set()
        for name, data in _members(path):
            names.add(name)
            if name in {"loquitur/__init__.py", "src/loquitur/__init__.py"}:
                problems.append(f"{path.name}: ships {name}")
            if ARMOUR.search(data):
                problems.append(f"{path.name}: {name} holds private-key armour")
            if KEY_NAMES.search(name):
                problems.append(f"{path.name}: {name} has the name of a key or salt file")
            if (
                BARE_HEX.search(data)
                and not name.startswith(ALLOWED_BARE_HEX_IN)
                and name.endswith((".py", ".json", ".md"))
            ):
                if not name.startswith("tests/"):
                    problems.append(f"{path.name}: {name} holds a bare 64-hex run for a person to read")
        if path.suffix != ".whl":
            for name in sorted(n for n in names if n.startswith(("tests/", "tools/"))):
                problems.append(f"{path.name}: ships {name}, which runs only from a checkout")
        if path.suffix == ".whl":
            for needed in ("loquitur/produce/__init__.py", "loquitur/produce/py.typed"):
                if needed not in names:
                    problems.append(f"{path.name}: missing {needed}")
            if not any(n.endswith("LICENSE-MIT") for n in names) or not any(
                n.endswith("LICENSE-APACHE") for n in names
            ):
                problems.append(f"{path.name}: licence files missing")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--tag")
    args = parser.parse_args(argv)
    problems = check(args.dist, args.tag)
    for p in problems:
        print(p)
    print("dist check: " + ("FAILED" if problems else "ok"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
