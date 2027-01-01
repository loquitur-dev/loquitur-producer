"""From the codes the rules raised to the codes, status and verdict a bundle cites.

The producer adds one code of its own, ``INTEGRITY_OK``, and only when its recomputation of the staged
bundle found no problem; and ``VOCABULARY_VALUE_UNKNOWN``, only when the caller allowed a value its vocabulary
does not register (reason-codes.md section 11), so that the object is a review. It never cites a code of the
verifier layers (``AUTHORIZATION_*``, ``OFFLINE_*``): it evaluates no trust registry and runs no verifier.

VG-1 to VG-4 of verdict-grounds.md are asserted here on the producer's own output. ``verdict_grounds_errors``
of ``loquitur-schemas`` is not used for the receipt and the entry because it also enforces VG-5 to VG-7,
which bind a verification summary; the pipeline applies it to the verification summary it writes.
"""

from __future__ import annotations

from dataclasses import dataclass

from loquitur.schemas import STATUS_TO_REGISTRY_VERDICT, load_reason_codes_catalog, status_for_codes

from .errors import Refusal

PRODUCER_CODE = "INTEGRITY_OK"
VOCABULARY_UNKNOWN_CODE = "VOCABULARY_VALUE_UNKNOWN"
_NEVER = ("AUTHORIZATION_", "OFFLINE_", "COMPLETENESS_OFFLINE_", "INTEGRITY_OFFLINE_", "VOCABULARY_")


@dataclass(frozen=True)
class Verdict:
    codes: tuple[str, ...]
    status: str
    verdict: str


def finalize(rule_codes: set[str], *, integrity_ok: bool, vocabulary_unknown: bool = False) -> Verdict:
    if not integrity_ok:
        raise Refusal("self_check_failed", "the staged bundle does not recompute: INTEGRITY_OK cannot be cited")
    own = {PRODUCER_CODE, VOCABULARY_UNKNOWN_CODE} if vocabulary_unknown else {PRODUCER_CODE}
    codes = sorted(set(rule_codes) | own)
    catalog = load_reason_codes_catalog()
    for code in codes:
        if code in own and code in catalog.entries:
            continue
        if code.startswith(_NEVER) or code not in catalog.entries:
            raise Refusal("code_not_citable", f"{code} cannot be cited by the producer")
    status = status_for_codes(codes)
    if status is None:  # VG-1
        raise Refusal("vg1", "a verdict must cite its grounds")
    if status == "pass" and not any(catalog.get(c).severity == "info" for c in codes):
        raise Refusal("vg4", "a pass cites at least one info code")
    return Verdict(tuple(codes), status, STATUS_TO_REGISTRY_VERDICT[status])
