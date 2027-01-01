"""Wording of the repository's own texts: the word for an outside examination is used only in its negation."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORD = re.compile(r"\b" + "aud" + r"it\w*", re.IGNORECASE)
ALLOWED = "not an " + "aud" + "it"
# The publication scanner and its test hold the word in their own rules and samples, and the scanner refuses it
# in every other file itself.
SKIP = ("tests/fixtures/", "LICENSE-APACHE", "tools/scan_publication.py", "tests/test_scan_publication.py")


def _tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=False).stdout
    return [n for n in out.splitlines() if n and not n.startswith(SKIP)]


def violations(text: str) -> list[str]:
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        for m in WORD.finditer(line):
            if line[: m.end()].lower().endswith(ALLOWED):
                continue
            found.append(f"{n}: {line.strip()[:80]}")
    return found


def test_the_word_appears_only_in_the_phrase_not_an_examination() -> None:
    names = _tracked()
    if not names:
        return  # not a git checkout (an sdist): nothing to scan
    bad = []
    for name in names:
        try:
            text = (ROOT / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        bad += [f"{name}:{v}" for v in violations(text)]
    assert not bad, bad


def test_the_rule_can_fail_and_allows_only_the_exact_phrase() -> None:
    assert violations("an " + "aud" + "it of the code")
    assert violations("independently " + "aud" + "ited")
    assert violations("no " + "aud" + "it has been done")
    assert not violations("which is internal verification and " + ALLOWED)
    assert not violations("which is internal verification and Not An " + "Aud" + "it.")


def test_the_readme_states_the_status_and_the_unexamined_signature_code() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "internal verification and " + ALLOWED in text
    assert "No external review has taken place" in text
    assert "No one outside has examined it" in text


def _readme() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


def test_the_readme_installs_from_clones_in_an_order_that_works() -> None:
    installs = [line.split() for line in _readme().splitlines() if line.startswith("python -m pip install ")]
    paths = [arg for args in installs for arg in args if arg.startswith(("./", '"./'))]
    named = {re.sub(r"^\"?\./([\w-]+).*$", r"\1", path) for path in paths}
    assert named == {"loquitur-schemas", "loquitur-verify-py", "loquitur-producer"}, named
    first = [arg for arg in installs[0] if arg.startswith("./")]
    assert first == ["./loquitur-schemas"]  # not on PyPI: installed before anything that depends on it
    cloned = set(re.findall(r"git clone --branch v0\.1\.1 https://github\.com/loquitur-dev/([\w-]+)\.git", _readme()))
    assert cloned == {"loquitur-schemas", "loquitur-verify-py"}


def test_the_readme_documents_every_variable_the_tests_read() -> None:
    read: set[str] = set()
    for path in (ROOT / "tests").glob("*.py"):
        read |= set(re.findall(r"environ\.get\(\"(LOQUITUR_\w+)\"", path.read_text(encoding="utf-8")))
    assert read >= {"LOQUITUR_REF_DIR", "LOQUITUR_PROFILES_DIR", "LOQUITUR_EXTRA_PYTHONS"}
    assert all(f"`{name}`" in _readme() for name in read), read
    assert "npm ci && npm run build" in _readme()


def test_the_readme_says_what_is_true_of_the_summaries_loader_and_archive() -> None:
    text = _readme()
    assert "four summaries" not in text and "an initial workflow writes three" in text
    assert "same strict JSON loader as the verifiers" not in text
    assert "strict loader of `loquitur-schemas`" in text
    assert "reads directory bundles only" in text
    assert "mutation" not in text
    assert "https://github.com/loquitur-dev/loquitur-protocol/tree/v0.1.1/docs/specification" in text


def test_the_markdown_documents_wrap_at_100_columns() -> None:
    for name in (
        "README.md",
        "docs/README.md",
        "docs/maintainers/releasing.md",
        "docs/maintainers/REPOSITORY_LAYOUT.md",
        "STABILITY.md",
    ):
        fence = False
        for n, line in enumerate((ROOT / name).read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("```"):
                fence = not fence
            if fence or len(line) <= 100:
                continue
            assert re.search(r"\]\(https://\S+\)\S*$", line), f"{name}:{n} is {len(line)} columns"
