"""Source guards: randomness only in entropy.py, no private-key API, no network, no verifier import."""

from __future__ import annotations

import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "loquitur" / "produce"


def _sources() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in SRC.glob("*.py")}


def test_randomness_only_in_entropy() -> None:
    pattern = re.compile(
        r"\bimport secrets\b|\bfrom secrets\b|\bimport random\b|\bfrom random\b|os\.urandom|SystemRandom"
    )
    offenders = [n for n, t in _sources().items() if n != "entropy.py" and pattern.search(t)]
    assert offenders == []


def test_no_private_key_api() -> None:
    pattern = re.compile(
        r"generate_private_key|derive_private_key|load_pem_private_key|load_der_private_key|\.sign\(|PRIVATE KEY"
    )
    offenders = [n for n, t in _sources().items() if pattern.search(t)]
    assert offenders == []


def test_no_network_no_verifier_import() -> None:
    pattern = re.compile(r"\b(import|from) (socket|urllib|http|requests|ssl|loquitur\.verify)\b")
    offenders = [n for n, t in _sources().items() if pattern.search(t)]
    assert offenders == []


def test_no_system_clock_in_stages() -> None:
    pattern = re.compile(r"datetime\.now|datetime\.utcnow|time\.time\(|time\.strftime|locale\.")
    allowed = {"cli.py"}
    offenders = [n for n, t in _sources().items() if n not in allowed and pattern.search(t)]
    assert offenders == []
