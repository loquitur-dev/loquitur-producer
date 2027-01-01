"""Reading the files the producer is given: bounded, and refused when they change while they are read."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from loquitur.produce import cli, jsonio
from loquitur.produce.errors import Refusal


def test_a_document_is_read_up_to_the_bound_and_refused_above_it(tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    path.write_bytes(b"{}" + b" " * 8)
    assert jsonio.load_strict(path, what="x", limit=10) == {}
    with pytest.raises(Refusal, match="input_too_large"):
        jsonio.load_strict(path, what="x", limit=9)
    with pytest.raises(Refusal, match="member_too_large"):
        jsonio.load_strict(path, what="x", limit=9, code="member_too_large")


def test_the_default_bound_is_that_of_a_bundle_member(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from loquitur.produce.bundle import MAX_MEMBER_BYTES

    assert MAX_MEMBER_BYTES == jsonio.MAX_FILE_BYTES
    path = tmp_path / "x.json"
    path.write_bytes(b"{}" + b" " * 8)
    for bound, refused in ((10, False), (9, True)):
        monkeypatch.setattr(jsonio, "MAX_FILE_BYTES", bound)
        for read in (jsonio.load_strict, jsonio.read_bounded):
            if refused:
                with pytest.raises(Refusal, match="input_too_large"):
                    read(path, what="x")
            else:
                read(path, what="x")


def test_a_document_that_changes_while_it_is_read_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "x.json"
    path.write_bytes(b"{}")
    original = jsonio.load_json_document

    def grow_then_read(p: Path) -> Any:
        path.write_bytes(b"{}" + b" " * 100)
        return original(p)

    monkeypatch.setattr(jsonio, "load_json_document", grow_then_read)
    with pytest.raises(Refusal, match="input_changed"):
        jsonio.load_strict(path, what="x", limit=50)


def test_a_missing_document_and_a_missing_salt_file_are_refusals(tmp_path: Path) -> None:
    with pytest.raises(Refusal, match="input_not_strict_json"):
        jsonio.load_strict(tmp_path / "none.json", what="x")
    with pytest.raises(Refusal, match="salt_file"):
        cli._read_salt(tmp_path / "none.txt")


def test_a_salt_file_above_the_bound_is_refused_and_its_line_end_is_still_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "salt.txt"
    salt = "ab" * 32
    for end in (b"", b"\n", b"\r\n"):
        path.write_bytes(salt.encode("ascii") + end)
        assert cli._read_salt(path) == salt
    monkeypatch.setattr(jsonio, "MAX_FILE_BYTES", 64)
    with pytest.raises(Refusal, match="input_too_large"):
        cli._read_salt(path)
