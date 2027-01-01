"""Writing an edited pack for a test, with the input schema it pins beside it."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from loquitur.produce.jsonio import canonical, digest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def write_pack(
    path: Path,
    pack: dict[str, Any],
    *,
    asset: str = "fund_nav",
    edit_schema: Callable[[dict[str, Any]], None] | None = None,
) -> Path:
    """Write `pack` at `path` and the fixture input schema of `asset` beside it, as `input.schema.json`.

    With `edit_schema` the schema is edited first and the pack is made to pin the edited schema, as the author of an
    edited release would do. Without it the schema is copied unchanged and the pack is written as given.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    source = FIXTURES / asset / "input.schema.json"
    if edit_schema is None:
        shutil.copy(source, path.parent / "input.schema.json")
    else:
        schema = json.loads(source.read_text(encoding="utf-8"))
        edit_schema(schema)
        (path.parent / "input.schema.json").write_text(json.dumps(schema), encoding="utf-8")
        pack["input_contract"]["input_schema_sha256"] = digest(canonical(schema))
    path.write_text(json.dumps(pack, allow_nan=True), encoding="utf-8")
    return path
