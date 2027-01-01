"""The distribution must never ship loquitur/__init__.py (PEP 420 namespace shared with siblings)."""

from __future__ import annotations

import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_wheel_has_no_namespace_init(tmp_path: Path) -> None:
    out = tmp_path / "wheels"
    subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "-q", "--no-deps", "--no-build-isolation", "-w", str(out), str(ROOT)],
        check=True,
        capture_output=True,
        env={**__import__("os").environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    wheel = next(out.glob("loquitur_produce-*.whl"))
    names = zipfile.ZipFile(wheel).namelist()
    assert "loquitur/__init__.py" not in names
    assert "loquitur/produce/__init__.py" in names
    assert "loquitur/produce/py.typed" in names


def test_the_dev_extra_pins_the_build_backend_the_wheel_test_uses() -> None:
    """The wheel above is built without isolation, so the dev extra must install the pinned backend itself."""

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    backend = project["build-system"]["requires"]
    assert len(backend) == 1 and backend[0].startswith("setuptools==")
    assert backend[0] in project["project"]["optional-dependencies"]["dev"]
