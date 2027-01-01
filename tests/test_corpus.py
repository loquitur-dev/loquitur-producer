"""The producer's recomputation reproduces every sidecar of the corpus bundles that are valid."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from loquitur.produce import bundle

pytestmark = pytest.mark.corpus
CORPUS_ID = "loquitur-conformance-bdbadee7f6144d08"


@pytest.fixture(scope="module")
def corpus(ref_dir: Path) -> zipfile.ZipFile:
    path = ref_dir / "loquitur-protocol" / "conformance" / f"{CORPUS_ID}.zip"
    if not path.exists():
        pytest.skip(f"corpus archive not found: {path}")
    return zipfile.ZipFile(path)


def _valid_cases(corpus: zipfile.ZipFile) -> list[str]:
    manifest = json.loads(corpus.read("loquitur-conformance/vectors/bundles/manifest.json"))
    out = []
    for case in manifest["cases"]:
        expected = case["expected"]
        if expected.get("status") == "OFFLINE_OK" and expected.get("exit_code") == 0:
            out.append(case["bundle"])
    return sorted(set(out))


def _files(corpus: zipfile.ZipFile, name: str) -> dict[str, bytes]:
    prefix = f"loquitur-conformance/vectors/bundles/{name}/"
    return {n[len(prefix) :]: corpus.read(n) for n in corpus.namelist() if n.startswith(prefix) and not n.endswith("/")}


def test_valid_corpus_bundles_are_reproduced(corpus: zipfile.ZipFile) -> None:
    names = _valid_cases(corpus)
    assert len(names) >= 1
    checked = 0
    for name in names:
        files = _files(corpus, name)
        if "manifest.json" not in files:
            continue
        assert bundle.recompute_problems(files) == [], name
        checked += 1
    assert checked >= 1
