"""The rule kinds a policy pack names (``fund_nav`` FN-001 to FN-011, ``property`` PR-001 to PR-015), driven by
the data of the pack (profiles format ``loquitur.policy_pack.v2``, sections 9 to 12).

Everything here is a pure function of the canonical input, the pack and the evaluation clock, which the input
carries. There is no clock, no randomness, no network and no model. Amounts are decimal strings, read as pairs of
integers (mantissa, scale); every check is an inequality between products of integers, so no division, no rounding
and no decimal context is on the path of the verdict (format, section 10). The pack names which codes a rule cites
for each outcome (``cites``); the engine decides which outcome holds and cites exactly the codes the pack lists for
it. Which claims a rule reads, and every number it uses, is the pack's data too: ``roles``, ``identity_claim``,
``mark_claim``, ``reconciliation``, the members of each rule, and the parameter set the input names. The engine
names no claim and holds no number of its own.

The rules of a profile have one implementation, this one; the verifiers do not rerun them. The rule vectors of
``loquitur-profiles`` (``tests/rule-vectors/``) are written for a second evaluator.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

from loquitur.schemas import load_reason_codes_catalog
from loquitur.schemas.validator import is_calendar_instant
from loquitur.schemas.verdict_grounds import STATUSES_REQUIRING_CONTEXT

from .errors import Refusal
from .inputschema import refusal as schema_refusal
from .jsonio import non_empty as _non_empty
from .pack import FORMAT_VALUE_TYPES, Pack

_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_DECIMAL = re.compile(r"(-?)([0-9]+)(?:\.([0-9]+))?")
_SAFE_RATIO = 2**53
BPS = 10000
# The order in which the kinds that feed the support scale run, before every other rule (format, section 11.1).
FIRST_KINDS = {
    "source_conflicts": 0,
    "claim_conflict": 1,
    "reconciliation": 2,
    "ratio_consistency": 3,
    "part_of_whole": 4,
    "conditional_exclusion": 5,
}


@dataclass
class RuleResult:
    rule_id: str
    name: str
    result: str  # pass | warn | review | not_applicable
    codes: list[str] = field(default_factory=list)


@dataclass
class Context:
    code: str
    subject: str
    observed: str
    expected: str
    window: str | None = None


@dataclass
class Evaluation:
    workflow: str
    clock: str
    frequency: str | None
    parameter_set: str = ""
    parameter_set_changed: bool | None = None
    rules: list[RuleResult] = field(default_factory=list)
    contexts: list[Context] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    missing_claims: list[str] = field(default_factory=list)
    required_claims: list[str] = field(default_factory=list)
    claim_levels: dict[str, str] = field(default_factory=dict)
    required_classes: list[str] = field(default_factory=list)
    recommended_classes: list[str] = field(default_factory=list)
    present_classes: list[str] = field(default_factory=list)
    stale_classes: list[str] = field(default_factory=list)
    warning_classes: list[str] = field(default_factory=list)
    conflicting_classes: list[str] = field(default_factory=list)
    conflict_groups: list[dict[str, Any]] = field(default_factory=list)
    freshness_status: str = "pass"
    # None when the identity or the lineage date claim is missing: the first rule reports it, and no lineage is stated
    lineage_status: str | None = "first"
    material_change: bool | None = None
    materiality_basis: dict[str, Any] | None = None
    materiality_threshold: dict[str, Any] | None = None
    fields_changed: list[str] = field(default_factory=list)
    mark_delta_pct: float | None = None
    mark_changed: bool | None = None

    @property
    def codes(self) -> set[str]:
        return {c for r in self.rules for c in r.codes}


def parse_date(text: object) -> dt.date | None:
    if not isinstance(text, str) or _DATE.fullmatch(text) is None:
        return None
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        return None


def parse_decimal(text: object) -> tuple[int, int] | None:
    """A decimal string as (mantissa, scale): ``x = mantissa / 10**scale`` (format, section 10.2)."""

    if not isinstance(text, str):
        return None
    m = _DECIMAL.fullmatch(text)
    if m is None:
        return None
    sign, whole, frac = m.group(1), m.group(2), m.group(3) or ""
    mantissa = int(whole + frac)
    return (-mantissa if sign else mantissa), len(frac)


def parse_predecessor_decimal(definition: Mapping[str, Any], text: object) -> tuple[int, int] | None:
    """A predecessor's value of a claim read as a decimal, or None when it cannot be read: when it is not a decimal
    string of section 10.1, its limits of 18 integer digits and 12 decimals included, and the sign of a claim declared
    ``nonnegative`` (section 11.13). The input schema bounds the values of the current run, not the predecessor's."""

    form = FORMAT_VALUE_TYPES["decimal"]["pattern_nonnegative" if definition.get("nonnegative") else "pattern"]
    if not isinstance(text, str) or re.fullmatch(form, text) is None:
        return None
    return parse_decimal(text)


def _pow10(exponent: int) -> int:
    """``10 ** exponent`` for a non-negative exponent, as an integer."""

    return int(10**exponent)


def _at_scale(value: tuple[int, int], scale: int) -> int:
    return value[0] * _pow10(scale - value[1])


def agree(a: str, b: str) -> bool:
    """Two decimals agree when they differ by at most half a unit of the last place of the coarser (section 10.4);
    strings that are not both decimals agree when they are equal. Only for the values of a ``decimal`` claim: the
    agreement of a claim's values follows its declared type (``values_agree``)."""

    da, db = parse_decimal(a), parse_decimal(b)
    if da is None or db is None:
        return a == b
    top, coarse = max(da[1], db[1]), min(da[1], db[1])
    return abs(_at_scale(da, top) - _at_scale(db, top)) * 2 <= _pow10(top - coarse)


def scaled(operands: list[tuple[tuple[int, int], str]]) -> tuple[list[tuple[int, int]], int]:
    """The operands of one check as integers (section 10.2): with ``P`` the largest scale and ``K = 2 * 10**P``, each
    operand ``x`` becomes ``X = x * K`` and its half unit ``H = h * K`` (``10**(P - p)`` as written, 0 exact)."""

    top = max(v[1] for v, _ in operands)
    out = [
        (v[0] * 2 * 10 ** (top - v[1]), 10 ** (top - v[1]) if precision == "as_written" else 0)
        for v, precision in operands
    ]
    return out, 2 * 10**top


def ratio_holds(
    declared: tuple[int, int],
    numerator: tuple[int, int],
    denominator: tuple[int, int],
    precisions: tuple[str, str, str],
    scale: int,
) -> str:
    """``pass``, ``mismatch`` or ``undetermined`` for a declared ratio against numerator over denominator, by the two
    inequalities of section 11.8 in integers."""

    ops, k = scaled([(declared, precisions[0]), (numerator, precisions[1]), (denominator, precisions[2])])
    (xr, hr), (xn, hn), (xd, hd) = ops
    if xd - hd <= 0:
        return "undetermined"
    if (xr - hr) * (xd - hd) <= scale * k * (xn + hn) and (xr + hr) * (xd + hd) >= scale * k * (xn - hn):
        return "pass"
    return "mismatch"


def part_holds(part: tuple[int, int], whole: tuple[int, int], precisions: tuple[str, str]) -> bool:
    """``part - h_part <= whole + h_whole`` in integers (section 11.7)."""

    (xp, hp), (xw, hw) = scaled([(part, precisions[0]), (whole, precisions[1])])[0]
    return xp - hp <= xw + hw


def predecessor_workflows(pack: Pack) -> set[str]:
    """The workflows that take a predecessor, as the pack's ``predecessor_workflows`` lists them."""

    return set(pack.data["predecessor_workflows"])


def values_agree(definition: Mapping[str, Any], a: str, b: str) -> bool:
    """Whether two values of one claim agree, by the type the pack declares for it (section 10.4): the values of a
    ``decimal`` claim within the half unit of the coarser, those of every other type equal by bytes, also when both
    look like decimals (the references ``12.10`` and ``12.1`` differ)."""

    if definition["value_type"] == "decimal":
        return agree(a, b)
    return a == b


def differs(definition: Mapping[str, Any], a: str, b: str) -> bool:
    """Whether two values of one claim differ: the negation of ``values_agree``."""

    return not values_agree(definition, a, b)


def _claim_defs(pack: Pack) -> dict[str, dict[str, Any]]:
    return {c["id"]: c for c in pack.data["claims"]}


def check_shape(ci: Any, pack: Pack) -> None:
    """Refuse a canonical input that does not follow the release's input schema, or one of the checks the schema
    cannot express (format, section 12.4). A refusal is not a verdict: no bundle is written."""

    found = schema_refusal(pack.input_schema, ci)
    if found is not None:
        raise Refusal(*found)
    defs = _claim_defs(pack)
    exception = pack.data["input_refusal"]["exception_claim"]
    for claim_id in sorted(ci["claims"]):
        value = ci["claims"][claim_id]["value"]
        definition = defs[claim_id]
        kind = definition["value_type"]
        if claim_id != exception and not _non_empty(value):
            raise Refusal("input_value_type", f"claim {claim_id!r}: the value is only whitespace")
        if kind == "date" and parse_date(value) is None:
            raise Refusal("input_value_type", f"claim {claim_id!r}: the value is not a calendar date")
        if kind == "integer_string":
            low, high = definition["range"]
            if int(value) < low or (high is not None and int(value) > high):
                raise Refusal("input_value_type", f"claim {claim_id!r}: the value is outside the claim's range")
    if not is_calendar_instant(ci["evaluation_clock"]):
        raise Refusal("input_shape", "evaluation_clock must be a calendar instant YYYY-MM-DDTHH:MM:SSZ")
    if not _non_empty(ci["subject"]["id"]):
        raise Refusal("input_shape", "subject.id is only whitespace")
    pred = ci["predecessor"]
    if pred is not None:
        if ci["workflow"] not in predecessor_workflows(pack):
            raise Refusal("input_shape", f"workflow {ci['workflow']!r} takes no predecessor")
        seq = pred["snapshot_seq"]
        if not (isinstance(seq, int) and not isinstance(seq, bool) and seq >= 1):
            raise Refusal("input_shape", "predecessor.snapshot_seq must be an integer of at least 1")
        roles = pack.data["roles"]
        for name in [roles["date_claim"], *roles["lineage_date_claims"]]:
            if name in pred["claims"] and pred["claims"][name] != pred.get(name):
                raise Refusal("input_shape", f"predecessor: claims.{name} is not the value of the header member {name}")


class _Run:
    def __init__(self, ci: Mapping[str, Any], pack: Pack, members: Iterable[str]) -> None:
        self.members = list(members)
        self.ci = ci
        self.pack = pack
        self.p = pack.data
        self.defs = _claim_defs(pack)
        self.classes = {c["id"]: c for c in self.p["document_classes"]}
        self.wf: str = ci["workflow"]
        self.claims: dict[str, dict[str, Any]] = ci["claims"]
        self.docs: dict[str, dict[str, str]] = ci["documents"]
        self.pred = ci["predecessor"]
        self.clock: str = ci["evaluation_clock"]
        self.today = dt.date.fromisoformat(self.clock[:10])
        sets = {s["id"]: s for s in self.p["parameter_sets"]}
        self.set_id: str = ci["parameter_set"]
        self.set = sets[self.set_id]  # the schema refuses any other id
        self.ev = Evaluation(workflow=self.wf, clock=self.clock, frequency=None, parameter_set=self.set_id)
        if self.pred is not None:
            self.ev.parameter_set_changed = self.pred["parameter_set"] != self.set_id
        roles = self.p["roles"]
        self.date_claim: str = roles["date_claim"]
        self.method_claim: str = roles["method_claim"]
        frequency_claim: str | None = roles["frequency_claim"]
        freq = None if frequency_claim is None else self.value(frequency_claim)
        values = [] if frequency_claim is None else self.defs[frequency_claim].get("values", [])
        self.freq = freq if freq in values else None
        self.ev.frequency = self.freq
        self.missing: set[str] = set()
        self.cross: set[str] = set()  # claims that took part in a cross-check that held
        self.conflicted: set[str] = set()  # claims in a conflict, or in a cross-check that failed
        self.catalog = load_reason_codes_catalog()
        # Date claims aligned with the as-of date of a supporting document through an equals_claim date rule.
        self.aligned = {
            rule["claim"]
            for cls in self.classes.values()
            for rule in cls["date_rules"]
            if rule["op"] == "equals_claim"
            and self._rule_applies(rule)
            and cls["id"] in self.defs[rule["claim"]]["supported_by"]
        }

    def value(self, claim: str) -> str | None:
        v = self.claims.get(claim, {}).get("value")
        return v if _non_empty(v) else None

    def _rule_applies(self, rule: Mapping[str, Any]) -> bool:
        return "workflows" not in rule or self.wf in rule["workflows"]

    def holds(self, cond: Mapping[str, Any]) -> bool:
        """A condition of `required_when` (section 11.2). A claim without a valid value makes it hold: fail closed."""

        v = self.value(cond["claim"])
        if v is None or v not in self.defs[cond["claim"]].get("values", []):
            return True
        return v in cond["in"] if "in" in cond else v not in cond["not_in"]

    def applies(self, conds: Iterable[Mapping[str, Any]] | None) -> bool:
        """`applies_when` of a rule: every condition holds, and a missing claim does not make one hold."""

        for cond in conds or ():
            v = self.value(cond["claim"])
            if v is None or not (v in cond["in"] if "in" in cond else v not in cond["not_in"]):
                return False
        return True

    def claim_required(self, claim: str) -> bool:
        return all(self.holds(c) for c in self.defs[claim].get("required_when", []))

    def required_claims(self) -> list[str]:
        return [c for c in self.defs if self.claim_required(c)]

    def key_claims(self) -> list[str]:
        return sorted(c for c, d in self.defs.items() if d.get("key"))

    def vdate(self) -> dt.date | None:
        return parse_date(self.value(self.date_claim))

    def param(self, name: str) -> int | None:
        """The value of a parameter in the selected set; None when the claim that keys it has no valid value."""

        entry = self.set["values"][name]
        keyed = self.p["parameters"][name]["keyed_by"]
        if keyed is None:
            return int(entry["value"])
        key = self.value(keyed)
        leaf = entry["by_key"].get(key) if key is not None else None
        return None if leaf is None else int(leaf["value"])

    def is_required(self, cls: str) -> bool:
        d = self.classes[cls]
        return self.wf in d["required_in"] and all(self.holds(c) for c in d.get("required_when", []))

    def classes_for(self, kind: str) -> list[str]:
        # In the pack's order, so that the summaries read like the pack.
        if kind == "required":
            return [c for c in self.classes if self.is_required(c)]
        return [c for c, d in self.classes.items() if self.wf in d["recommended_in"]]

    def pack_order(self, names: Iterable[str]) -> list[str]:
        order = list(self.classes)
        return sorted(set(names), key=order.index)

    def date_rule_ok(self, doc: str) -> bool:
        """Every date rule of the document's class holds (section 11.3); a rule that cannot be read does not."""

        meta = self.docs[doc]
        rules = [r for r in self.classes[meta["class"]]["date_rules"] if self._rule_applies(r)]
        if not rules:
            return True
        as_of = parse_date(meta["as_of"])
        if as_of is None:
            return False
        for rule in rules:
            op = rule["op"]
            if op == "not_after_clock":
                ok = as_of <= self.today
            else:
                ref = parse_date(self.value(rule["claim"]))
                if ref is None:
                    return False
                if op == "equals_claim":
                    ok = as_of == ref
                elif op == "not_after_claim":
                    ok = as_of <= ref
                elif op == "not_before_claim":
                    ok = as_of >= ref
                else:  # within_days_before_claim
                    days = self.param(rule["parameter"])
                    ok = days is not None and ref - dt.timedelta(days=days) <= as_of <= ref
            if not ok:
                return False
        return True

    def supported(self, claim: str, classes: Iterable[str] | None = None) -> list[dict[str, str]]:
        """Support entries that count: document present, class allowed, date rules met, found agrees with the value
        by the claim's type."""

        value = self.value(claim)
        allowed = set(classes) if classes is not None else set(self.defs[claim]["supported_by"])
        out = []
        for entry in self.claims.get(claim, {}).get("support", []):
            doc = entry["document"]
            if doc in self.docs and self.docs[doc]["class"] in allowed and self.date_rule_ok(doc):
                if value is not None and values_agree(self.defs[claim], entry["found"], value):
                    out.append(entry)
        return out

    def band(self, cls: str) -> tuple[int, int] | None:
        spec = self.classes[cls]["freshness"]
        if spec is None:
            return None
        fresh, stale = self.param(spec["fresh"]), self.param(spec["stale"])
        return None if fresh is None or stale is None else (fresh, stale)

    def rule_applies(self, rule: Mapping[str, Any]) -> bool:
        return self.wf in rule["workflows"]

    def add(self, rule: Mapping[str, Any], result: str, outcomes: Iterable[str] = ()) -> None:
        """Record a rule result citing the codes of the given outcomes, as the pack lists them."""

        codes: set[str] = set()
        for outcome in outcomes:
            if outcome not in rule["cites"]:
                raise Refusal("pack_rule_outcome", f"rule {rule['id']} has no outcome {outcome!r} in the pack")
            codes |= set(rule["cites"][outcome])
        self.ev.rules.append(RuleResult(rule["id"], rule["name"], result, sorted(codes)))

    def ctx(self, code: str, subject: str, observed: str, expected: str) -> None:
        self.ev.contexts.append(Context(code, subject, observed, expected, f"evaluation clock {self.clock}"))

    def ctx_cited(self, subject: str, observed: str, expected: str, codes: Iterable[str] | None = None) -> None:
        """Context for the codes the last rule result cites (or ``codes``), whichever codes the pack lists.

        VG-6 asks for context on every cited code of an actionable severity, so the context follows the codes the
        pack names for the outcome, not a code name fixed here: it goes to the actionable ones, and to every code
        when the outcome cites none of an actionable severity.
        """

        cited = list(self.ev.rules[-1].codes if codes is None else codes)
        actionable = [c for c in cited if self.catalog.get(c).severity in STATUSES_REQUIRING_CONTEXT]
        for code in actionable or cited:
            self.ctx(code, subject, observed, expected)

    def number(self, claim: str) -> tuple[int, int] | None:
        return parse_decimal(self.value(claim))


def evaluate(ci: Mapping[str, Any], pack: Pack, members: Iterable[str] = ()) -> Evaluation:
    """Apply the pack's rules to a canonical input. ``members`` are the bundle's member names."""

    check_shape(ci, pack)
    run = _Run(ci, pack, members)
    ev = run.ev
    ev.required_classes = run.classes_for("required")
    ev.recommended_classes = [c for c in run.classes_for("recommended") if c not in ev.required_classes]
    ev.present_classes = run.pack_order(d["class"] for d in run.docs.values())
    ev.required_claims = run.required_claims()
    handlers = {
        "required_claims": _r_required_claims,
        "date_coherence": _r_date_coherence,
        "required_evidence": _r_required_evidence,
        "support_level": _r_support_level,
        "method_binding": _r_method_binding,
        "source_conflicts": _r_source_conflicts,
        "reconciliation": _r_reconciliation,
        "freshness": _r_freshness,
        "inventory": _r_inventory,
        "lineage": _r_lineage,
        "material_change": _r_material,
        "part_of_whole": _r_part_of_whole,
        "ratio_consistency": _r_ratio,
        "conditional_exclusion": _r_conditional_exclusion,
        "claim_conflict": _r_claim_conflict,
    }
    rules = list(pack.data["rules"])
    for rule in sorted(rules, key=lambda r: FIRST_KINDS.get(r["kind"], len(FIRST_KINDS))):
        kind = rule["kind"]
        if kind not in handlers:
            raise Refusal("pack_rule_kind", f"rule kind {kind!r} is not implemented by this producer")
        if not run.rule_applies(rule):
            run.add(rule, "not_applicable")
            continue
        handlers[kind](run, rule)
    position = {r["id"]: i for i, r in enumerate(rules)}
    ev.rules.sort(key=lambda r: position[r.rule_id])
    required = set(ev.required_claims)
    for claim in run.key_claims():
        if claim in required or run.value(claim) is not None:
            ev.claim_levels[claim] = _level(run, claim)
    return ev


def _level(run: _Run, claim: str) -> str:
    if claim in run.missing or run.value(claim) is None:
        return "asserted"
    sup = run.supported(claim)
    if not sup:
        return "asserted"
    if not any(_non_empty(e["locator"]) for e in sup):
        return "document_supported"
    if (claim in run.cross or claim in run.aligned) and claim not in run.conflicted:
        return "consistent"
    return "located"


def _r_required_claims(run: _Run, rule: Mapping[str, Any]) -> None:
    missing = sorted(c for c in run.ev.required_claims if run.value(c) is None)
    mark_missing = any(run.defs[c]["mark_field"] for c in missing)
    pred_missing = run.wf in predecessor_workflows(run.pack) and run.pred is None
    run.missing |= set(missing)
    run.ev.missing_claims = missing
    if not missing and not pred_missing:
        return run.add(rule, "pass", ["ok"])
    what = ", ".join(missing + (["predecessor"] if pred_missing else []))
    run.add(rule, "review", ["mark_field_missing" if mark_missing else "missing"])
    for code in run.ev.rules[-1].codes:
        run.ctx(
            code,
            "canonical input",
            f"missing: {what}",
            "every required claim declared"
            + (" and a predecessor" if run.wf in predecessor_workflows(run.pack) else ""),
        )
    run.ev.blockers.append("A required claim or the predecessor is missing.")


def _r_date_coherence(run: _Run, rule: Mapping[str, Any]) -> None:
    # The document dates are checked even when a date claim is missing (the first rule reports that claim).
    dates = [d for c in rule["date_claims"] if (d := parse_date(run.value(c))) is not None]
    if not dates and not run.docs:
        return run.add(rule, "not_applicable")
    late = any(d > run.today for d in dates) or any(
        (d := parse_date(m["as_of"])) is not None and d > run.today for m in run.docs.values()
    )
    if not late:
        return run.add(rule, "pass")
    run.add(rule, "review", ["violated"])
    run.ctx_cited(
        "date claims or document dates",
        "a date after the evaluation clock",
        "no date after the evaluation clock",
    )
    run.ev.blockers.append("A date claim or a document date is later than the evaluation clock.")


def _r_required_evidence(run: _Run, rule: Mapping[str, Any]) -> None:
    missing = [c for c in run.ev.required_classes if c not in run.ev.present_classes]
    if not missing:
        return run.add(rule, "pass", ["ok"])
    run.add(rule, "review", ["missing"])
    run.ctx_cited(
        "document classes " + ", ".join(missing),
        "absent from the evidence",
        "every required class present",
    )
    run.ev.blockers.append("A required document class is missing: " + ", ".join(missing) + ".")


def _r_support_level(run: _Run, rule: Mapping[str, Any]) -> None:
    levels = run.p["support_levels"]
    need = levels.index(run.p["required_support_level"])
    required = set(run.ev.required_claims)
    low = [
        c for c in run.key_claims() if c in required and c not in run.missing and levels.index(_level(run, c)) < need
    ]
    if not low:
        return run.add(rule, "pass")
    run.add(rule, "review", ["below_located"])
    run.ctx_cited(
        "claims " + ", ".join(low),
        "not traced to a located place in an allowed document",
        "at least the located level",
    )
    run.ev.blockers.append("A key claim is not traced to a located place in a document.")


def _r_method_binding(run: _Run, rule: Mapping[str, Any]) -> None:
    claim = run.method_claim
    value = run.value(claim)
    if claim in run.missing or value is None:
        return run.add(rule, "not_applicable")
    sup = run.supported(claim, run.p["method_bound_by"])
    if value in run.defs[claim]["values"] and any(_non_empty(e["locator"]) for e in sup):
        return run.add(rule, "pass")
    run.add(rule, "review", ["unbound"])
    run.ctx_cited(
        claim,
        "not a listed method or not located in an allowed document",
        "a listed method located in a document",
    )
    run.ev.blockers.append("The valuation method is not bound to a document.")


def _r_source_conflicts(run: _Run, rule: Mapping[str, Any]) -> None:
    """Every support entry against every entry of another document (section 11.5): the result does not depend on the
    order of the entries, and two entries of one document are not compared with each other."""

    groups = []
    for claim in run.key_claims():
        definition = run.defs[claim]
        entries = [e for e in run.claims.get(claim, {}).get("support", []) if e["document"] in run.docs]
        documents = {e["document"] for e in entries}
        disagree = any(
            a["document"] != b["document"] and differs(definition, a["found"], b["found"])
            for i, a in enumerate(entries)
            for b in entries[i + 1 :]
        )
        value = run.value(claim)
        if disagree:
            classes = sorted({run.docs[d]["class"] for d in documents})
            groups.append({"claim_type": claim, "document_classes": classes})
            run.conflicted.add(claim)
        elif (
            len(documents) >= 2
            and value is not None
            and all(values_agree(definition, e["found"], value) for e in entries)
        ):
            run.cross.add(claim)
    run.ev.conflict_groups = groups
    run.ev.conflicting_classes = run.pack_order(c for g in groups for c in g["document_classes"])
    if not groups:
        return run.add(rule, "pass")
    run.add(rule, "review", ["conflict"])
    run.ctx_cited(
        "claims " + ", ".join(str(g["claim_type"]) for g in groups),
        "documents state different values",
        "all sources agree",
    )
    run.ev.blockers.append("Two documents disagree on a claim.")


def _r_reconciliation(run: _Run, rule: Mapping[str, Any]) -> None:
    spec = run.p["reconciliation"]
    if spec is None or spec["rule"] != rule["id"]:
        raise Refusal("pack_malformed", f"rule {rule['id']}: the pack's reconciliation does not name this rule")
    names = (spec["price_claim"], spec["quantity_claim"], spec["total_claim"])
    when = spec["applies_when"]
    if run.value(when["claim"]) != when["equals"] or any(run.value(n) is None for n in names):
        return run.add(rule, "not_applicable")
    price, quantity, total = (run.number(n) for n in names)
    if price is None or quantity is None or total is None:  # unreachable: the schema refuses non-decimal amounts
        return run.add(rule, "not_applicable")
    # |N * U - T| <= U * h_N + h_T with U exact, times 2 * 10**S (section 11.5)
    s = max(price[1] + quantity[1], total[1])
    lhs = abs(2 * (price[0] * quantity[0] * 10 ** (s - price[1] - quantity[1]) - total[0] * 10 ** (s - total[1])))
    rhs = quantity[0] * 10 ** (s - quantity[1] - price[1]) + 10 ** (s - total[1])
    if lhs <= rhs:
        run.cross |= set(names)
        return run.add(rule, "pass")
    # A failed cross-check: its claims cannot be consistent, whatever else agrees (section 11.1).
    run.conflicted |= set(names)
    run.add(rule, "review", ["mismatch"])
    run.ctx_cited(
        ", ".join(names),
        "the product does not reconcile with the stated net assets",
        "agreement within the rounding of the stated decimals",
    )
    run.ev.blockers.append("Net assets do not reconcile with NAV per unit and units outstanding.")


def _r_part_of_whole(run: _Run, rule: Mapping[str, Any]) -> None:
    applicable = 0
    held: set[str] = set()
    failed: list[tuple[str, str]] = []
    for constraint in rule["constraints"]:
        part, whole = constraint["part"], constraint["whole"]
        p, w = run.number(part["claim"]), run.number(whole["claim"])
        if p is None or w is None:
            continue
        applicable += 1
        if part_holds(p, w, (part["precision"], whole["precision"])):
            held |= {part["claim"], whole["claim"]}
        else:
            failed.append((part["claim"], whole["claim"]))
    if not applicable:
        return run.add(rule, "not_applicable")
    if not failed:
        run.cross |= held
        return run.add(rule, "pass")
    for pair in failed:
        run.conflicted |= set(pair)
    run.add(rule, "review", ["violated"])
    run.ctx_cited(
        "claims " + ", ".join(c for pair in failed for c in pair),
        "a part exceeds its whole in the totals",
        "no part above its whole within the stated precision",
    )
    run.ev.blockers.append("A part exceeds its whole in the totals of a document.")


def _r_ratio(run: _Run, rule: Mapping[str, Any]) -> None:
    if not run.applies(rule["applies_when"]):
        return run.add(rule, "not_applicable")
    select = rule["select_by"]
    key = "all" if select is None else run.value(select)
    case = rule["cases"].get(key) if key is not None else None
    if case is None:
        return run.add(rule, "not_applicable")
    declared, numerator, denominator = rule["declared"], case["numerator"], case["denominator"]
    names = (declared["claim"], numerator["claim"], denominator["claim"])
    currencies = [run.value(c) for c in rule["same_currency"]]
    values = [run.number(n) for n in names]
    if any(v is None for v in values) or any(c is None for c in currencies):
        return run.add(rule, "not_applicable")
    r, n, d = values
    assert r is not None and n is not None and d is not None
    if len(set(currencies)) > 1:
        run.add(rule, "review", ["currency_mismatch"])
        run.ctx_cited(
            ", ".join(rule["same_currency"]), "amounts in different currencies", "one currency, never converted"
        )
        run.ev.blockers.append("The amounts of a ratio are in different currencies.")
        return
    outcome = ratio_holds(
        r, n, d, (declared["precision"], numerator["precision"], denominator["precision"]), rule["scale"]
    )
    if outcome == "pass":
        run.cross |= set(names)
        return run.add(rule, "pass")
    run.add(rule, "review", [outcome])
    if outcome == "mismatch":
        run.conflicted |= set(names)
        run.ctx_cited(
            ", ".join(names),
            "the declared ratio does not follow from its operands within the stated precision",
            "a declared ratio within the rounding of its operands",
        )
        run.ev.blockers.append("A declared ratio does not follow from the totals it is computed from.")
    else:
        run.ctx_cited(
            names[2],
            "the denominator is zero or not distinguishable from zero",
            "a denominator above zero at the written precision",
        )
        run.ev.blockers.append("A ratio cannot be determined: its denominator is not above zero.")


def _r_conditional_exclusion(run: _Run, rule: Mapping[str, Any]) -> None:
    cond = rule["condition"]
    value = run.value(cond["claim"])
    if value is None:
        return run.add(rule, "not_applicable")
    if value in cond["in"]:
        return run.add(rule, "pass")
    present = [c for c in rule["excluded_claims"] if run.value(c) is not None]
    classes = [c for c in rule["excluded_classes"] if c in run.ev.present_classes]
    if not present and not classes:
        return run.add(rule, "pass")
    run.conflicted |= set(present) | {cond["claim"]}
    run.add(rule, "review", ["present_when_excluded"])
    run.ctx_cited(
        "claims "
        + ", ".join([cond["claim"], *present])
        + ("; document classes " + ", ".join(classes) if classes else ""),
        "evidence present that the declaration excludes",
        "no such evidence under the declaration",
    )
    run.ev.blockers.append("Evidence is present that a declaration of the issuer excludes.")


def _r_claim_conflict(run: _Run, rule: Mapping[str, Any]) -> None:
    evaluated = 0
    conflicts: list[list[str]] = []
    for combination in rule["combinations"]:
        values = [run.value(item["claim"]) for item in combination]
        if any(v is None for v in values):
            continue
        evaluated += 1
        if all(v == item["equals"] for v, item in zip(values, combination, strict=True)):
            conflicts.append([item["claim"] for item in combination])
    if not evaluated:
        return run.add(rule, "not_applicable")
    if not conflicts:
        return run.add(rule, "pass")
    for claims in conflicts:
        run.conflicted |= set(claims)
    run.add(rule, "review", ["conflict"])
    run.ctx_cited(
        "claims " + ", ".join(c for claims in conflicts for c in claims),
        "claims of different sources that cannot both hold",
        "claims that can hold together",
    )
    run.ev.blockers.append("Two claims of different sources cannot both hold.")


def _r_freshness(run: _Run, rule: Mapping[str, Any]) -> None:
    outcomes: set[str] = set()
    banded = bad = 0
    stale_cls: set[str] = set()
    warn_cls: set[str] = set()
    # (outcome, subject, observed, expected): the context goes to the codes the pack cites for that outcome
    pending: list[tuple[str, str, str, str]] = []
    for name in sorted(run.docs):
        meta = run.docs[name]
        cls = meta["class"]
        band = run.band(cls)
        if band is None:
            continue
        banded += 1
        required = run.is_required(cls)
        as_of = parse_date(meta["as_of"])
        if as_of is None:
            bad += 1
            outcomes.add("asof_unparseable")
            if required:  # an unparseable as-of in a required class counts as stale
                stale_cls.add(cls)
                if "asof_unparseable_required_class" in rule["cites"]:
                    outcome = "asof_unparseable_required_class"
                else:  # a pack without this outcome cites the stale one for the class
                    outcome = "stale_required_class"
                outcomes.add(outcome)
                pending.append(
                    (outcome, f"document_class={cls}", "an as-of date that does not parse", "a calendar date")
                )
            continue
        age = (run.today - as_of).days
        fresh, stale = band
        if age <= fresh:
            continue
        bad += 1
        if age <= stale:
            outcomes.add("warning_band")
            warn_cls.add(cls)
        else:
            stale_cls.add(cls)
            outcomes.add("stale_required_class" if required else "stale")
            if required:
                pending.append(
                    (
                        "stale_required_class",
                        f"document_class={cls}",
                        "older than the stale band of its class",
                        "within the stale band of the parameter set",
                    )
                )
    if banded and not bad:
        outcomes.add("ok")
    run.ev.stale_classes = run.pack_order(stale_cls)
    run.ev.warning_classes = run.pack_order(warn_cls)
    if warn_cls:
        run.ev.warnings.append("Documents in the warning band: " + ", ".join(run.ev.warning_classes) + ".")
    if stale_cls:
        run.ev.warnings.append("Stale document classes: " + ", ".join(run.ev.stale_classes))
    review = bool(outcomes & {"stale_required_class", "asof_unparseable_required_class"})
    if review:
        run.ev.blockers.append("A required document is stale.")
    warn = bool(outcomes - {"ok"})
    run.ev.freshness_status = "review" if review else ("warning" if warn else "pass")
    result = "review" if review else ("warn" if warn else ("pass" if outcomes else "not_applicable"))
    run.add(rule, result, outcomes)
    for outcome, subject, observed, expected in pending:
        run.ctx_cited(subject, observed, expected, rule["cites"][outcome])


def _r_inventory(run: _Run, rule: Mapping[str, Any]) -> None:
    # The opening of the subject reference hash is a member the producer itself may write on request.
    known = set(run.p["inventory_exempt"]) | set(run.docs) | {"subject_ref_opening.json"}
    extra = sorted(m for m in run.members if m not in known)
    if not extra:
        return run.add(rule, "pass")
    run.add(rule, "warn", ["unclassified"])
    run.ctx_cited(
        "bundle members",
        f"{len(extra)} members outside the evidence index",
        "every member classified",
    )
    run.ev.warnings.append("The bundle carries members outside the evidence index.")


def lineage_date_claim(run: _Run) -> str:
    """The first claim of `roles.lineage_date_claims` that is required in the run (section 11.6)."""

    candidates = run.p["roles"]["lineage_date_claims"]
    return str(next((c for c in candidates if run.claim_required(c)), candidates[-1]))


def _r_lineage(run: _Run, rule: Mapping[str, Any]) -> None:
    if run.pred is None:
        run.ev.lineage_status = "first"
        return run.add(rule, "not_applicable")
    pred = run.pred
    identity = run.p["identity_claim"]
    lineage = lineage_date_claim(run)
    prev_id, cur_id = pred["claims"].get(identity), run.value(identity)
    previous, current = parse_date(pred[lineage]), parse_date(run.value(lineage))
    if cur_id is None or current is None:
        # The first rule reported the claim missing, and no rule raises a code for such a claim: `broken` is
        # another subject or a later predecessor, not a missing value.
        run.ev.lineage_status = None
        return run.add(rule, "not_applicable")
    vd, prev_vd = run.vdate(), parse_date(pred[run.date_claim])
    # The date claim against the predecessor's (section 11.13). When it is the lineage date, an unreadable predecessor
    # date is `broken` below; otherwise that comparison is not evaluable, which is never a reason for `broken`.
    date_unknown = run.date_claim != lineage and vd is not None and prev_vd is None
    older_valuation = vd is not None and prev_vd is not None and vd < prev_vd
    if previous is None or prev_id != cur_id or previous > current or older_valuation:
        status = "broken"
    elif previous == current:
        status = "restated"
    else:
        gap = run.param(rule["gap_parameter"])
        status = "gap" if gap is not None and (current - previous).days > gap else "linked"
    run.ev.lineage_status = status
    outcomes = [status] if status in ("restated", "broken") else []
    if date_unknown:
        outcomes.append("not_evaluable")
    if not outcomes:
        return run.add(rule, "pass")
    run.add(rule, "review", outcomes)
    if status in ("restated", "broken"):
        run.ctx_cited("predecessor", f"lineage is {status}", "the same subject, earlier by date", rule["cites"][status])
        run.ev.blockers.append(f"The predecessor lineage is {status}.")
    if date_unknown:
        run.ctx_cited(
            f"predecessor {run.date_claim}",
            "not a calendar date",
            "a date to compare with the current one",
            rule["cites"]["not_evaluable"],
        )
        run.ev.blockers.append(f"The predecessor's {run.date_claim} cannot be compared.")


def _ratio_to_four_places(now: tuple[int, int], before: tuple[int, int]) -> float:
    """``(now - before) / before`` to four places, as the change summary states it (``mark_delta_pct``).

    A descriptive member, never read by a rule: it is computed exactly and rounded half to even to four places. The
    summary is canonical JSON, whose numbers are binary64 values with integers inside the safe range; a ratio of 2^53
    or more cannot be stated there. Such a ratio comes from the input values, so it is refused as an input, never
    blamed on the pack.
    """

    ratio = (Fraction(now[0], 10 ** now[1]) - Fraction(before[0], 10 ** before[1])) / Fraction(
        before[0], 10 ** before[1]
    )
    if abs(ratio) >= _SAFE_RATIO:
        raise Refusal(
            "input_value_range", "the mark moved by a ratio of 2^53 or more, which the change summary cannot state"
        )
    return float(Fraction(round(ratio * 10000), 10000))


def _points_metric(claim: str) -> str:
    return (claim[: -len("_bps")] if claim.endswith("_bps") else claim) + "_points"


def _previous(run: _Run, claim: str) -> str | None:
    """The predecessor's value of a claim; a value made only of whitespace is missing (section 11.13)."""

    assert run.pred is not None
    v = run.pred["claims"].get(claim)
    return v if _non_empty(v) else None


def _required_before(run: _Run, claim: str) -> bool:
    """Whether a claim was required in the run before, by its `required_when` on the predecessor's values (section
    11.13). A condition whose claim the predecessor does not carry, or carries with a value outside its list, holds:
    fail closed."""

    for cond in run.defs[claim].get("required_when", []):
        v = _previous(run, cond["claim"])
        if v is None or v not in run.defs[cond["claim"]].get("values", []):
            continue
        if not (v in cond["in"] if "in" in cond else v not in cond["not_in"]):
            return False
    return True


def _compare_before(run: _Run, claim: str, unknown: list[str]) -> str | None:
    """The predecessor's value of a comparison that applies, or None: a comparison that does not apply (no current
    value, or a claim newly applicable), or one that is not evaluable, which is added to ``unknown``."""

    if run.value(claim) is None:
        return None
    before = _previous(run, claim)
    if before is None:
        if _required_before(run, claim):
            unknown.append(claim)
        return None
    return before


def _r_material(run: _Run, rule: Mapping[str, Any]) -> None:
    if run.pred is None:
        return run.add(rule, "not_applicable")
    prev = run.pred["claims"]
    ev = run.ev
    mark = run.p["mark_claim"]
    spec = run.p["material_change"]

    def before_number(claim: str) -> tuple[int, int] | None:
        return parse_predecessor_decimal(run.defs[claim], prev.get(claim))

    ev.fields_changed = sorted(
        c
        for c in run.key_claims()
        if c != run.date_claim
        and run.value(c) is not None
        and _previous(run, c) is not None
        and not (run.defs[c]["value_type"] == "decimal" and before_number(c) is None)  # not evaluable
        and differs(run.defs[c], prev[c], run.value(c) or "")
    )
    now_m, prev_m = run.number(mark), before_number(mark)
    ev.mark_changed = (
        None if now_m is None or prev_m is None else now_m[0] * 10 ** prev_m[1] != prev_m[0] * 10 ** now_m[1]
    )
    if now_m is not None and prev_m is not None and prev_m[0] != 0:
        ev.mark_delta_pct = _ratio_to_four_places(now_m, prev_m)
    basis: dict[str, Any] | None = None
    threshold: dict[str, Any] | None = None
    unknown: list[str] = []  # comparisons that apply and are not evaluable, in the pack's order
    for move in spec["moves"]:
        claim, limit = move["claim"], run.param(move["parameter"])
        if limit is None:  # a move without its threshold in the run is skipped (section 11.9)
            continue
        text = _compare_before(run, claim, unknown)
        now = run.number(claim)
        if text is None or now is None:
            continue
        before = before_number(claim)
        if before is None:
            unknown.append(claim)
            continue
        top = max(now[1], before[1])
        diff = abs(_at_scale(now, top) - _at_scale(before, top))
        if move["measure"] == "difference":
            # the absolute difference of two values already in basis points: a move in points
            moved, delta = diff >= limit * 10**top, diff // 10**top
            found = {"claim_type": claim, "delta_points": delta}
            metric, unit = _points_metric(claim), "points"
        else:
            base = abs(_at_scale(before, top))
            if base == 0:
                # basis points of a predecessor of zero: no ratio exists, so any change is material, with delta_bps 0
                moved, delta = diff != 0, 0
            else:
                moved, delta = diff * BPS >= limit * base, diff * BPS // base
            found = {"claim_type": claim, "delta_bps": delta}
            metric, unit = f"{claim}_delta_bps", "bps"
        if moved and basis is None:  # the first material move in the pack's order
            basis = found
            threshold = {"metric": metric, "threshold": limit, "unit": unit, "frequency": run.freq}
    structural: list[str] = []
    for claim in spec["structural"]:
        text = _compare_before(run, claim, unknown)
        if text is None:
            continue
        if run.defs[claim]["value_type"] == "decimal" and before_number(claim) is None:
            unknown.append(claim)
        elif differs(run.defs[claim], text, run.value(claim) or ""):
            structural.append(claim)
    if basis is None and structural:  # a structural change is the basis only when no move is material
        basis = {"claim_type": structural[0]}
        threshold = {
            "metric": "structural_change",
            "threshold": 0,
            "unit": "count",
            "frequency": run.freq or "unknown",
        }
    listed = run.p.get("summaries", {}).get("change_summary", {}).get("materiality_threshold")
    if threshold is not None and listed is not None:  # only the members the pack lists (property has no frequency)
        threshold = {k: v for k, v in threshold.items() if k in listed}
    # Not evaluable and nothing material: whether the change is material is not known (null), never false.
    ev.material_change = True if basis is not None else (None if unknown else False)
    ev.materiality_basis, ev.materiality_threshold = basis, threshold
    if basis is not None:
        run.ev.warnings.append("Material change against the predecessor: " + basis["claim_type"] + ".")
    if not unknown:
        return run.add(rule, "pass") if basis is None else run.add(rule, "warn", ["material"])
    run.add(rule, "review", (["material"] if basis is not None else []) + ["not_evaluable"])
    run.ctx_cited(
        "predecessor claims " + ", ".join(unknown),
        "missing or not readable in the predecessor",
        "the value of the run before, to compare",
        rule["cites"]["not_evaluable"],
    )
    run.ev.blockers.append("The predecessor does not state a comparable value for: " + ", ".join(unknown) + ".")
