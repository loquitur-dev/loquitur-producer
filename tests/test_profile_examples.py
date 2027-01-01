"""The worked examples of `loquitur-profiles` (`docs/design/examples/`), rebuilt by this producer.

Each example is a bundle `tools/make_profile_examples.py` builds with fixed ids and salt; with LOQUITUR_PROFILES_DIR
set, the files of that checkout are compared with a new run byte for byte, so a change of the producer that changes
an example is seen here. The examples are rewritten by running the script, never edited by hand.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "make_profile_examples.py"


def _tool():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("make_profile_examples", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)  # the dataclasses of the script look their module up
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def profiles() -> Path:
    value = os.environ.get("LOQUITUR_PROFILES_DIR")
    if not value or not Path(value).is_dir():
        pytest.skip("LOQUITUR_PROFILES_DIR is not set (a git archive copy of the profiles release)")
    return Path(value)


def test_the_examples_of_the_profiles_are_this_producer_s_runs(profiles: Path) -> None:
    tool = _tool()
    _, files = tool.build_all(profiles)
    examples = profiles / "docs" / "design" / "examples"
    assert sorted(files) == sorted(p for p in examples.glob("*/*")), "an example file is missing or left over"
    for path, data in files.items():
        assert path.read_bytes() == data, path.name


def test_each_update_names_the_run_before_it(profiles: Path) -> None:
    order, _ = _tool().build_all(profiles)
    by_name = {b.example.name: b for b in order}
    for b in order:
        pred = b.ci["predecessor"]
        if b.example.predecessor is None:
            assert pred is None and b.seq == 1
            continue
        before = by_name[b.example.predecessor]
        assert pred["bundle_id"] == before.result.record["bundle_id"]
        assert pred["manifest_sha256"] == before.result.manifest_digest
        assert pred["snapshot_seq"] == before.seq and b.seq == before.seq + 1
        lineage = json.loads(b.result.files["lineage_summary.json"])
        assert lineage["continuity_status"] == "linked"
        assert lineage["previous_bundle_id"] == pred["bundle_id"]
    assert [b.result.verdict.verdict for b in order if b.example.asset == "property"] == ["PASS", "WARN", "REVIEW"]
