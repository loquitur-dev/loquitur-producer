from __future__ import annotations

import json
from pathlib import Path

import pytest
from support.packs import write_pack

from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import canonical, digest
from loquitur.produce.pack import load_pack

FIX = Path(__file__).parent / "fixtures" / "fund_nav" / "policy-pack.json"


def _write(tmp_path: Path, data: object) -> Path:
    return write_pack(tmp_path / "pack" / "pack.json", data)  # type: ignore[arg-type]


def _base() -> dict:  # type: ignore[type-arg]
    return json.loads(FIX.read_text(encoding="utf-8"))


def test_digest_is_the_jcs_digest_with_label() -> None:
    pack = load_pack(FIX)
    assert pack.sha256 == digest(canonical(_base()))
    assert pack.sha256.startswith("sha256:") and len(pack.sha256) == 71
    assert (pack.policy_id, pack.version, pack.major, pack.asset_type) == (
        "loquitur.policy.fund_nav",
        "1.0.0-preview.3",
        1,
        "fund_nav",
    )


RELEASE_PACK_DIGEST = "sha256:a379c92ce507ad7fd428b61b477c28db893ee20b1c1d24af3978f25c984f7afc"


def test_released_pack_digest_matches_the_release_index() -> None:
    assert load_pack(FIX).sha256 == RELEASE_PACK_DIGEST
    model = (FIX.parent / "evidence-model.md").read_bytes()
    assert digest(model) == _base()["evidence_model_sha256"]


def test_pinned_digest_mismatch_refused() -> None:
    with pytest.raises(Refusal):
        load_pack(FIX, expected_sha256="sha256:" + "0" * 64)


@pytest.mark.parametrize(
    "code",
    [
        "AUTHORIZATION_VERIFIED",
        "INTEGRITY_OK",
        "OFFLINE_REPLAY_FAILED",
        "VOCABULARY_VALUE_UNKNOWN",
        "BUNDLE_EXTRA_FILES",
        "NOT_A_CODE",
    ],
)
def test_forbidden_or_unknown_code_refused(tmp_path: Path, code: str) -> None:
    data = _base()
    data["rules"][1]["cites"]["violated"].append(code)
    with pytest.raises(Refusal):
        load_pack(_write(tmp_path, data))


@pytest.mark.parametrize(
    "key,value",
    [
        ("version", "0.1.0"),
        ("version", "1.0.0-rc1"),
        ("version", "01.0.0"),
        ("policy_id", "loquitur.policy.property"),
        ("schema_version", "other"),
        ("reason_code_catalog_version", "9.9.9"),
        ("workflows", []),
    ],
)
def test_bad_identity_refused(tmp_path: Path, key: str, value: object) -> None:
    data = _base()
    data[key] = value
    with pytest.raises(Refusal):
        load_pack(_write(tmp_path, data))


def test_float_in_pack_refused(tmp_path: Path) -> None:
    data = _base()
    data["parameters"]["units_move_bps"] = 20.5
    with pytest.raises(Refusal):
        load_pack(_write(tmp_path, data))
