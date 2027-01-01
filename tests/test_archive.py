from __future__ import annotations

import zipfile
from pathlib import Path

import pytest
from support import accept
from support.signer import TestSigner
from test_pipeline import inputs, make_set

from loquitur.produce import archive, pipeline
from loquitur.produce.errors import Refusal


def test_archive_is_deterministic_and_plain(tmp_path: Path) -> None:
    res = pipeline.build(inputs(make_set(tmp_path)))
    a, b = archive.zip_bytes(res.files), archive.zip_bytes(dict(reversed(list(res.files.items()))))
    assert a == b
    with zipfile.ZipFile(__import__("io").BytesIO(a)) as z:
        infos = z.infolist()
        assert [i.filename for i in infos] == sorted(res.files, key=lambda n: n.encode())
        for i in infos:
            assert i.compress_type == zipfile.ZIP_STORED and i.extra == b"" and i.flag_bits == 0
            assert i.external_attr >> 16 == 0o100644 and i.date_time == (1980, 1, 1, 0, 0, 0)
            assert not i.is_dir()
        assert z.comment == b"" and z.testzip() is None
        assert {i.filename: z.read(i) for i in infos} == res.files


def test_bad_names_refused() -> None:
    with pytest.raises(Refusal):
        archive.zip_bytes({"a b.json": b"x"})
    with pytest.raises(Refusal):
        archive.zip_bytes({"a.json": b"x", "A.JSON": b"y"})


@pytest.mark.acceptance
def test_python_verifier_reads_the_archive_like_the_directory(tmp_path: Path, ref_dir: Path) -> None:
    signer = TestSigner("issuer-key-1")
    res = pipeline.build(inputs(make_set(tmp_path / "e"), signer))
    out = tmp_path / "out"
    pipeline.write_output(res, out, with_zip=True)
    directory = accept.run_python(out / "bundle", None, None, None)
    zipped = accept.run_python(out / "bundle.zip", None, None, None)
    assert directory.status == zipped.status == "OFFLINE_OK"
    assert zipped.surface() == directory.surface()
