"""Write, or check, the worked examples of the profiles with this producer.

    python tools/make_profile_examples.py PROFILES_DIR          # write docs/design/examples/ of that checkout
    python tools/make_profile_examples.py PROFILES_DIR --check  # exit 1 if a file differs from what a run gives

The examples are two series of synthetic runs of the current releases of `loquitur-profiles`:

  - `fund_nav`: E1, the initial run of a monthly share class for August 2026; E2, the September update, whose
    predecessor is E1; E3 to E5, three alternative October updates whose predecessor is E2.
  - `property`: one asset updated each quarter: P1, the pre-listing of March 2026; P2, the June review, whose
    predecessor is P1; P3, the September review, whose predecessor is P2.

Each run is a real build: its documents are synthetic bytes written by this script, its ids and nonce are derived
from the example's name, and its salt from a fixed label, so the same producer gives the same bytes on every host.
A predecessor block is built from the run before: its bundle id, its snapshot sequence, the digest of its manifest,
its dates and the plain values of its claims. For each example the script writes the canonical input, the summaries
of the bundle (the bundle members, indented for reading) and `<name>.manifest.sha256`, the bundle's sidecar of the
manifest, which the next run names as `predecessor.manifest_sha256`. All data is invented.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from loquitur.produce import pipeline
from loquitur.produce.entropy import RunIds

SUMMARIES = ("coverage_summary", "lineage_summary", "change_summary", "verification_summary")
ISSUER_ID = "issuer_synthetic_demo"
ISSUER_KEY_ID = "example-key-1"
DATE_CLAIMS = ("valuation_date", "report_date", "reporting_date", "debt_as_of")


def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def run_ids(name: str) -> RunIds:
    """Ids of the forms a run draws, derived from the example's name instead of the random source."""

    h = _h("loquitur synthetic example " + name)
    return RunIds("bundle_" + h[:32], _h(h + " nonce"), "reg_" + h[32:], "vr_" + _h(h + " receipt")[:32])


SALT = _h("loquitur synthetic example salt")  # a salt for the examples only, published with them


@dataclass
class Example:
    asset: str
    name: str
    predecessor: str | None
    make: Callable[[], dict[str, Any]]


@dataclass
class Built:
    example: Example
    ci: dict[str, Any]
    result: pipeline.BuildResult
    seq: int


def _vector_input(profiles: Path, case: str) -> dict[str, Any]:
    path = profiles / "tests" / "rule-vectors" / "end_to_end" / f"{case}.json"
    return copy.deepcopy(json.loads(path.read_text(encoding="utf-8"))["canonical_input"])


def _set(ci: dict[str, Any], claim: str, value: str) -> None:
    ci["claims"][claim]["value"] = value
    for entry in ci["claims"][claim]["support"]:
        entry["found"] = value


def _rename_document(ci: dict[str, Any], old: str, new: str) -> None:
    ci["documents"][new] = ci["documents"].pop(old)
    for claim in ci["claims"].values():
        for entry in claim["support"]:
            if entry["document"] == old:
                entry["document"] = new


def _drop_document(ci: dict[str, Any], doc: str) -> None:
    del ci["documents"][doc]
    for claim in ci["claims"].values():
        claim["support"] = [e for e in claim["support"] if e["document"] != doc]


# --- fund_nav ---------------------------------------------------------------------------------------------------

NAV_08, NAV_09, NAV_10 = (
    "documents/nav_statement_2026_08.pdf",
    "documents/nav_statement_2026_09.pdf",
    "documents/nav_statement_2026_10.pdf",
)
REGISTER_10 = "documents/unit_register_2026_10.pdf"
POLICY = "documents/valuation_policy.pdf"


def _fund_october(profiles: Path, clock: str, nav: str, total: str) -> dict[str, Any]:
    ci = _vector_input(profiles, "fund_nav_update")
    ci["evaluation_clock"] = clock
    _rename_document(ci, NAV_09, NAV_10)
    ci["documents"][NAV_10]["as_of"] = "2026-10-31"
    _set(ci, "valuation_date", "2026-10-31")
    _set(ci, "nav_per_unit", nav)
    _set(ci, "net_assets_total", total)
    return ci


def fund_examples(profiles: Path) -> list[Example]:
    def e1() -> dict[str, Any]:
        return _vector_input(profiles, "fund_nav_initial")

    def e2() -> dict[str, Any]:
        return _vector_input(profiles, "fund_nav_update")

    def e3() -> dict[str, Any]:
        # evaluated late: the October statement is 81 days old on 2027-01-20, past the stale value of 75
        return _fund_october(profiles, "2027-01-20T09:00:00Z", "10.2400", "10240000.00")

    def e4() -> dict[str, Any]:
        # NAV per unit up about 60 bps, below the 100 of the set; the unit register states other units
        ci = _fund_october(profiles, "2026-11-12T09:00:00Z", "10.2959", "10295900.00")
        ci["documents"][REGISTER_10] = {"class": "unit_register_extract", "as_of": "2026-10-31"}
        ci["claims"]["units_outstanding"]["support"].append(
            {"document": REGISTER_10, "locator": "p.1, total", "found": "1000500.0000"}
        )
        return ci

    def e5() -> dict[str, Any]:
        ci = _fund_october(profiles, "2026-11-12T09:00:00Z", "10.2400", "10240000.00")
        _drop_document(ci, POLICY)
        return ci

    return [
        Example("fund_nav", "e1_initial_pass", None, e1),
        Example("fund_nav", "e2_update_material_change", "e1_initial_pass", e2),
        Example("fund_nav", "e3_update_stale_statement", "e2_update_material_change", e3),
        Example("fund_nav", "e4_update_conflicting_sources", "e2_update_material_change", e4),
        Example("fund_nav", "e5_update_missing_required_class", "e2_update_material_change", e5),
    ]


# --- property ----------------------------------------------------------------------------------------------------


def _day(text: str, days: int) -> str:
    return (dt.date.fromisoformat(text) + dt.timedelta(days=days)).isoformat()


def _quarter(profiles: Path, workflow: str, valuation_date: str, value: str, ltv_bps: str) -> dict[str, Any]:
    """The property of the vectors at the end of a quarter: valuation and debt statement at the quarter end, rent
    roll ten days before it, title extract fifteen days before it, report five days after, evaluated after twelve."""

    case = "property_pre_listing" if workflow == "property_pre_listing" else "property_review"
    ci = _vector_input(profiles, case)
    ci["predecessor"] = None
    ci["evaluation_clock"] = _day(valuation_date, 12) + "T09:00:00Z"
    dates = {
        "valuation_date": valuation_date,
        "report_date": _day(valuation_date, 5),
        "reporting_date": _day(valuation_date, -10),
        "debt_as_of": valuation_date,
    }
    for claim, value_of_date in dates.items():
        _set(ci, claim, value_of_date)
    as_of = {
        "documents/valuation_report.pdf": valuation_date,
        "documents/title_extract.pdf": _day(valuation_date, -15),
        "documents/rent_roll.pdf": dates["reporting_date"],
        "documents/debt_statement.pdf": valuation_date,
    }
    for doc, date in as_of.items():
        ci["documents"][doc]["as_of"] = date
    _set(ci, "appraised_value", value)
    _set(ci, "ltv_bps", ltv_bps)
    return ci


def property_examples(profiles: Path) -> list[Example]:
    def p1() -> dict[str, Any]:
        return _quarter(profiles, "property_pre_listing", "2026-03-31", "1000000.00", "6500")

    def p2() -> dict[str, Any]:
        # the value up 600 bps against the 500 of the set: 650000.00 over 1060000.00 is 6132.08 bps
        return _quarter(profiles, "property_review", "2026-06-30", "1060000.00", "6132")

    def p3() -> dict[str, Any]:
        ci = _quarter(profiles, "property_review", "2026-09-30", "1060000.00", "6132")
        _drop_document(ci, "documents/title_extract.pdf")
        return ci

    return [
        Example("property", "p1_2026_03_pre_listing_pass", None, p1),
        Example("property", "p2_2026_06_review_material_change", "p1_2026_03_pre_listing_pass", p2),
        Example("property", "p3_2026_09_review_missing_required_class", "p2_2026_06_review_material_change", p3),
    ]


# --- the runs ----------------------------------------------------------------------------------------------------


def predecessor_block(before: Built) -> dict[str, Any]:
    """The predecessor block of the run after ``before``, as its issuer states it: the header from the run before,
    its dates as header members only, and the plain values of its other claims."""

    pack = before.result.pack.data
    roles = pack["roles"]
    values = {name: c["value"] for name, c in before.ci["claims"].items()}
    block: dict[str, Any] = {
        "bundle_id": before.result.record["bundle_id"],
        "snapshot_seq": before.seq,
        "manifest_sha256": before.result.manifest_digest,
        "parameter_set": before.ci["parameter_set"],
    }
    for name in [roles["date_claim"], *roles["lineage_date_claims"]]:
        block[name] = values.get(name)
    block["claims"] = {name: v for name, v in values.items() if name not in DATE_CLAIMS}
    return block


def _documents(ci: dict[str, Any], root: Path, name: str) -> None:
    root.mkdir(parents=True)
    for doc in ci["documents"]:
        target = root / doc
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(f"Synthetic document {doc} of the example {name}. All data is invented.\n".encode())
    (root / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")


def build_all(profiles: Path) -> tuple[list[Built], dict[Path, bytes]]:
    built: dict[str, Built] = {}
    order: list[Built] = []
    files: dict[Path, bytes] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for asset, examples in (("fund_nav", fund_examples(profiles)), ("property", property_examples(profiles))):
            pack = profiles / "profiles" / asset
            version = json.loads((pack / "index.json").read_text(encoding="utf-8"))["releases"][-1]["version"]
            for ex in examples:
                ci = ex.make()
                seq = 1
                if ex.predecessor is not None:
                    before = built[ex.predecessor]
                    ci["predecessor"] = predecessor_block(before)
                    seq = before.seq + 1
                root = Path(tmp) / ex.name
                _documents(ci, root, ex.name)
                result = pipeline.build(
                    pipeline.BuildInputs(
                        evidence_dir=root,
                        pack_path=pack / version / "policy-pack.json",
                        issuer_id=ISSUER_ID,
                        issuer_key_id=ISSUER_KEY_ID,
                        salt_hex=SALT,
                        issued_at=ci["evaluation_clock"],
                        ids=run_ids(ex.name),
                        release_index=pack / "index.json",
                        evidence_model=pack / version / "evidence-model.md",
                    )
                )
                b = Built(ex, ci, result, seq)
                built[ex.name] = b
                order.append(b)
                out = profiles / "docs" / "design" / "examples" / asset
                files[out / f"{ex.name}.canonical_input.json"] = _pretty(ci)
                for summary in SUMMARIES:
                    member = result.files.get(f"{summary}.json")
                    if member is not None:
                        files[out / f"{ex.name}.{summary}.json"] = _pretty(json.loads(member))
                files[out / f"{ex.name}.manifest.sha256"] = result.files["manifest.sha256"] + b"\n"
    return order, files


def _pretty(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("profiles", type=Path, help="a checkout of loquitur-profiles")
    ap.add_argument("--check", action="store_true", help="compare instead of writing")
    args = ap.parse_args(argv)
    order, files = build_all(args.profiles)
    examples = args.profiles / "docs" / "design" / "examples"
    if args.check:
        bad = sorted(str(p) for p, data in files.items() if not p.is_file() or p.read_bytes() != data)
        extra = sorted(str(p) for p in examples.glob("*/*") if p not in files)
        for x in bad + extra:
            print("differs:", x)
        return 1 if bad or extra else 0
    for p in examples.glob("*/*"):
        if p not in files:
            p.unlink()
    for p, data in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    for b in order:
        print(f"{b.example.name}: {b.result.record['bundle_id']} seq {b.seq} {b.result.verdict.verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
