from __future__ import annotations

import pytest

from loquitur.produce import names


@pytest.mark.parametrize(
    "name",
    ["data/input.json", ".hidden", "a-b_c.d.json", "console.json", "Z9/x-"],
)
def test_portable(name: str) -> None:
    assert names.is_portable_member_name(name)


@pytest.mark.parametrize(
    "name",
    [
        " leading-space.json",
        "a b.json",
        "./p1.json",
        "sub\\p1.json",
        "p1.json:hidden",
        "a<b.json",
        "a~1.json",
        "café.json",
        "x\ufdd0.json",
        "x\x01.json",
        "-flag.json",
        "p1.json.",
        "nul.txt",
        "Com1",
        "CON.tar.gz",
        "a//b",
        "a/",
        "../outside.txt",
        "/etc/passwd",
        "",
        "a/./b",
        "x" * 256,
    ],
)
def test_not_portable(name: str) -> None:
    assert not names.is_portable_member_name(name)


def test_conflicts() -> None:
    assert names.find_conflict(["Data/x.json", "data/y.json"]) is not None
    assert names.find_conflict(["a.json", "A.JSON"]) is not None
    assert names.find_conflict(["a", "A/b"]) is not None
    assert names.find_conflict(["a/x", "a/y", "b"]) is None


def test_reserved() -> None:
    assert names.is_reserved("attestations/x.json")
    assert names.is_reserved("document_index.json")
    assert names.is_reserved("claims_openings.json")
    assert not names.is_reserved("attestations.json")
    assert names.is_manifest_key_forbidden("MANIFEST.JSON")
