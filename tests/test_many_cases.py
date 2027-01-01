"""Many generated cases through both reference verifiers, with identical reports required.

Each case is a valid-shaped canonical input changed by a few random edits (dates, values, classes,
documents, conflicting sources, the predecessor). The producer builds it or refuses it; every bundle it
builds is signed, given a trust registry and a pinned root, and run through `loquitur-verify` and
`@loquitur/verify`. The two reports must be identical, and the status must be the one the committed
verdict implies: PASS reaches OFFLINE_OK, WARN and REVIEW reach OFFLINE_REVIEW.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import random
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from support import accept
from support.signer import TestSigner
from test_acceptance import ts_dist  # noqa: F401
from test_pipeline import fixed_ids, inputs

from loquitur.produce import pipeline
from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import canonical
from loquitur.produce.signing import accept_signature

pytestmark = pytest.mark.acceptance
FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED = {"PASS": "OFFLINE_OK", "WARN": "OFFLINE_REVIEW", "REVIEW": "OFFLINE_REVIEW"}


def _shift(date_text: str, days: int) -> str:
    return (dt.date.fromisoformat(date_text) + dt.timedelta(days=days)).isoformat()


def _mutate(ci: dict[str, Any], pack: dict[str, Any], rng: random.Random) -> list[str]:
    """Apply a few random valid-shaped edits and name them."""

    notes: list[str] = []
    claims, docs = ci["claims"], ci["documents"]
    defs = {c["id"]: c for c in pack["claims"]}
    for _ in range(rng.randint(1, 4)):
        edit = rng.choice(
            [
                "clock",
                "as_of",
                "drop_doc",
                "enum",
                "decimal",
                "valuation_date",
                "conflict",
                "drop_claim",
                "predecessor",
                "currency",
            ]
        )
        if edit == "clock":
            day = _shift(ci["evaluation_clock"][:10], rng.randint(-400, 400))
            ci["evaluation_clock"] = day + "T09:00:00Z"
        elif edit == "as_of" and docs:
            name = rng.choice(sorted(docs))
            docs[name]["as_of"] = _shift(docs[name]["as_of"], rng.randint(-200, 200))
        elif edit == "drop_doc" and docs:
            docs.pop(rng.choice(sorted(docs)))
        elif edit == "enum":
            name = rng.choice([c for c, d in defs.items() if d["value_type"] == "enum" and c in claims])
            value = rng.choice(defs[name]["values"])
            claims[name]["value"] = value
            for entry in claims[name].get("support", []):
                entry["found"] = value
        elif edit == "decimal":
            names = [c for c, d in defs.items() if d["value_type"] in ("decimal", "integer_string") and c in claims]
            if names:
                name = rng.choice(names)
                old = claims[name]["value"]
                new = str(int(old.split(".")[0]) + rng.randint(-300, 300)) + (
                    ("." + old.split(".")[1]) if "." in old else ""
                )
                new = new if not new.startswith("-") else "1"
                if defs[name].get("range"):
                    new = str(rng.randint(0, 10000))
                claims[name]["value"] = new
                for entry in claims[name].get("support", []):
                    entry["found"] = new
        elif edit == "valuation_date" and "valuation_date" in claims:
            new = _shift(claims["valuation_date"]["value"], rng.randint(-60, 60))
            claims["valuation_date"]["value"] = new
            for entry in claims["valuation_date"].get("support", []):
                entry["found"] = new
        elif edit == "conflict":
            name = rng.choice(sorted(claims))
            if claims[name].get("support") and defs[name]["value_type"] in ("decimal", "string"):
                extra = dict(claims[name]["support"][0])
                extra["found"] = claims[name]["value"] + "9"
                other = [d for d in docs if d != extra["document"]]
                if other:
                    extra["document"] = rng.choice(other)
                    claims[name]["support"].append(extra)
        elif edit == "drop_claim" and rng.random() < 0.4:
            claims.pop(rng.choice(sorted(claims)), None)
        elif edit == "predecessor" and ci["predecessor"]:
            pred = ci["predecessor"]
            pred["valuation_date"] = _shift(pred["valuation_date"], rng.randint(-120, 120))
            pred["snapshot_seq"] = rng.randint(1, 9)
            if rng.random() < 0.3:
                pred["claims"]["share_class_id" if "share_class_id" in pred["claims"] else "property_ref"] = "another"
        elif edit == "currency" and "reporting_currency" in claims:
            claims["reporting_currency"]["value"] = rng.choice(["EUR", "USD", "GBP"])
            for entry in claims["reporting_currency"].get("support", []):
                entry["found"] = claims["reporting_currency"]["value"]
        notes.append(edit)
    return notes


def _case(tmp: Path, kind: str, base: str, seed: int, ts: Path) -> tuple[str, str, list[str]] | None:
    rng = random.Random(seed)
    folder = FIXTURES / kind
    pack = json.loads((folder / "policy-pack.json").read_text(encoding="utf-8"))
    ci = copy.deepcopy(json.loads((folder / f"{base}.canonical_input.json").read_text(encoding="utf-8")))
    notes = _mutate(ci, pack, rng)
    root = tmp / "set"
    root.mkdir(parents=True)
    (root / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")
    for doc in ci["documents"]:
        (root / doc).parent.mkdir(parents=True, exist_ok=True)
        (root / doc).write_bytes(f"synthetic {doc}".encode())
    issuer, rootkey = TestSigner("issuer-key-1"), TestSigner("root-key-1")
    try:
        res = pipeline.build(inputs(root, issuer, ids=fixed_ids(seed % 50 + 1), pack_path=folder / "policy-pack.json"))
    except Refusal:
        return None
    out = tmp / "out"
    pipeline.write_output(res, out)
    signed, _ = accept_signature(res.unsigned_entry, res.request, issuer.respond(res.request))
    entry_path = tmp / "entry.json"
    entry_path.write_bytes(canonical(signed))
    registry, roots = accept.make_trust(issuer, rootkey, signed)
    registry_path, roots_path = tmp / "registry.json", tmp / "roots.json"
    registry_path.write_text(json.dumps(registry), encoding="utf-8")
    roots_path.write_text(json.dumps(roots), encoding="utf-8")
    args = (out / "bundle", entry_path, registry_path, roots_path)
    py, ts_report = accept.run_python(*args), accept.run_ts(ts, *args)
    assert py.surface() == ts_report.surface(), (kind, base, seed, notes, py.raw, ts_report.raw)
    assert py.status == EXPECTED[res.verdict.verdict], (kind, base, seed, notes, res.verdict, py.raw)
    return res.verdict.verdict, py.status, notes


@pytest.mark.parametrize(
    "kind,bases",
    [("fund_nav", ["e1", "e2"]), ("property", ["p1", "p2", "p3"])],
)
def test_generated_cases_give_identical_reports_and_the_status_the_verdict_implies(
    tmp_path: Path,
    ts_dist: Path,
    kind: str,
    bases: list[str],  # noqa: F811
) -> None:
    verdicts: Counter[str] = Counter()
    refused = 0
    total = 60
    for seed in range(total):
        base = bases[seed % len(bases)]
        outcome = _case(tmp_path / f"c{seed}", kind, base, 1000 * (1 + (kind == "property")) + seed, ts_dist)
        if outcome is None:
            refused += 1
        else:
            verdicts[outcome[0]] += 1
    assert sum(verdicts.values()) + refused == total
    assert sum(verdicts.values()) >= 24  # most cases build
    assert len(verdicts) >= 2  # and they do not all reach the same verdict
    print(f"{kind}: built {dict(verdicts)}, refused {refused}")
