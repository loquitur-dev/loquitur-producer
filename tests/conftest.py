from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def ref_dir() -> Path:
    value = os.environ.get("LOQUITUR_REF_DIR")
    if not value:
        pytest.skip("LOQUITUR_REF_DIR is not set (git archive copies of the reference repositories)")
    return Path(value)
