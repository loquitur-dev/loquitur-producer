"""The stages of the pipeline as functions of explicit inputs.

``build`` reads the evidence set and the pack and returns every byte it would write; nothing here
touches the clock or the system's randomness. ``write_output`` and ``finish`` are the only functions
with effects on the filesystem, and both are atomic and never overwrite.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from loquitur.schemas import load_registered_vocabulary, validate_instance, value_status, verdict_grounds_errors
from loquitur.schemas.validator import is_calendar_instant

from . import __version__, bundle, names
from .archive import zip_bytes
from .bundle import build_manifest, build_p1, recompute_problems, sidecar
from .entropy import RunIds
from .entry import build_unsigned_entry, check_entry, subject_opening, subject_ref_hash
from .envelope import EnvelopeInputs, build_envelope
from .errors import Refusal
from .jsonio import canonical, digest, load_strict
from .pack import Pack, check_provenance, check_release, load_pack
from .receipt import build_receipt
from .rules import Context, Evaluation, check_shape, evaluate
from .signing import accept_signature, build_request
from .summaries import build_change, build_coverage, build_lineage, build_verification
from .verdict import VOCABULARY_UNKNOWN_CODE, Verdict, finalize

PACK_MEMBER = "policy/policy-pack.json"
SUMMARY_MEMBERS = ("coverage_summary.json", "lineage_summary.json", "change_summary.json", "verification_summary.json")
OPENING_MEMBER = "subject_ref_opening.json"
RECORD_SCHEMA = "loquitur.produce.run_record.v1"
# The members the producer writes itself. A document never takes one of these names, in any ASCII case, nor a name
# that one of them would have to be a directory of, nor the directory one of them sits in.
PRODUCER_MEMBERS = frozenset(
    {"canonical_input.json", PACK_MEMBER, "p1.json", "p1.sha256", OPENING_MEMBER, *SUMMARY_MEMBERS, *names.STRUCTURAL}
)


@dataclass(frozen=True)
class BuildInputs:
    evidence_dir: Path
    pack_path: Path
    issuer_id: str
    issuer_key_id: str
    salt_hex: str
    issued_at: str
    ids: RunIds
    disclosure_profile: str = "issuer_controlled_bundle"
    effective_at: str | None = None
    include_opening: bool = False
    expected_pack_sha256: str | None = None
    allow_unknown_vocabulary: bool = False
    release_index: Path | None = None
    evidence_model: Path | None = None
    with_zip: bool = False  # recorded so that a replay writes the same files


@dataclass
class BuildResult:
    files: dict[str, bytes]
    unsigned_entry: dict[str, Any]
    request: dict[str, Any]
    verdict: Verdict
    evaluation: Evaluation
    pack: Pack
    record: dict[str, Any]
    manifest_digest: str = ""
    notes: list[str] = field(default_factory=list)


def check_summary(name: str, data: bytes) -> None:
    """A summary is written only when it validates against its published schema, as the receipt and the entry are."""

    kind = name.removesuffix(".json")
    result = validate_instance(kind, json.loads(data))
    if not result.ok:
        raise Refusal("summary_invalid", f"{name}: " + "; ".join(f"{e.path}:{e.code}" for e in result.errors))


def check_document_names(documents: list[str]) -> None:
    """Refuse a document whose name is, or would collide with, a member the producer writes: it would replace the
    pack, the input or a summary, or be replaced by it, and the bundle would still check."""

    files = {names.fold(n) for n in PRODUCER_MEMBERS}
    dirs = {names.fold(n.rsplit("/", 1)[0]) for n in PRODUCER_MEMBERS if "/" in n}
    for name in documents:
        folded = names.fold(name)
        parts = folded.split("/")
        prefixes = {"/".join(parts[:i]) for i in range(1, len(parts))}
        if folded in files or folded in dirs or prefixes & files:
            raise Refusal("document_name_taken", f"document {name!r} takes the name of a member the producer writes")


INPUT_NAME = "canonical_input.json"


def scan_evidence(evidence_dir: Path) -> dict[str, int]:
    """Every regular file of the evidence tree with its size, from the directory entries alone and before any file is
    read, the canonical input included: links, and anything that is not a directory or a regular file, are refused.
    The size bounds of the bundle (bundle-objects.md section 5) are applied to these sizes, so a file above them is
    never read."""

    if not evidence_dir.is_dir() or evidence_dir.is_symlink():
        raise Refusal("evidence_dir", f"{evidence_dir} is not a directory")
    found: dict[str, int] = {}

    def walk(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as it:
            for entry in sorted(it, key=lambda e: e.name):
                rel = prefix + entry.name
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                    raise Refusal("evidence_link", f"{rel}: links are never followed")
                if stat.S_ISDIR(st.st_mode):
                    walk(Path(entry.path), rel + "/")
                elif stat.S_ISREG(st.st_mode):
                    found[rel] = st.st_size
                else:
                    raise Refusal("evidence_not_regular", f"{rel}: not a regular file")

    walk(evidence_dir, "")
    total = 0
    for rel, size in found.items():
        if size > bundle.MAX_MEMBER_BYTES:
            raise Refusal("member_too_large", f"{rel!r} exceeds {bundle.MAX_MEMBER_BYTES} bytes")
        total += size
        if total > bundle.MAX_TOTAL_BYTES:
            raise Refusal("bundle_too_large", f"the evidence set exceeds {bundle.MAX_TOTAL_BYTES} bytes in total")
    return found


def _read_bounded(path: Path, rel: str, limit: int, code: str) -> bytes:
    """The bytes of a file, never more than ``limit``: one byte more is read only to know that the file grew above
    the bound after the scan, and refuses it."""

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise Refusal("evidence_not_regular", f"{rel}: not a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise Refusal(code, f"{rel!r} would exceed {limit} bytes")
    return data


def read_evidence(evidence_dir: Path, documents: list[str], tree: Mapping[str, int]) -> dict[str, bytes]:
    """Read the listed documents of a scanned tree (``scan_evidence``): unlisted and missing files are refused, and
    each read is bounded by the size bounds, counted with the canonical input as the reads go."""

    wanted = set(documents)
    found = set(tree) - {INPUT_NAME}
    if wanted - found:
        raise Refusal("document_missing", f"documents named in the input but not found: {sorted(wanted - found)}")
    if found - wanted:
        raise Refusal(
            "document_unlisted", f"files in the evidence set not named in the input: {sorted(found - wanted)}"
        )
    total = tree.get(INPUT_NAME, 0)
    out: dict[str, bytes] = {}
    for name in sorted(wanted):
        room = bundle.MAX_TOTAL_BYTES - total
        limit, code = (
            (bundle.MAX_MEMBER_BYTES, "member_too_large")
            if bundle.MAX_MEMBER_BYTES <= room
            else (room, "bundle_too_large")
        )
        data = _read_bounded(evidence_dir / name, name, limit, code)
        total += len(data)
        out[name] = data
    return out


def _vocabulary_checks(pack: Pack, workflow: str, allow_unknown: bool) -> tuple[list[str], list[Context]]:
    """The notes of the vocabulary check, and the context of each unknown value the caller allowed: such a value is
    cited as ``VOCABULARY_VALUE_UNKNOWN`` (reason-codes.md section 11), so the bundle and the entry are a review."""

    notes: list[str] = []
    unknown: list[Context] = []
    for kind, value in (("asset_type", pack.asset_type), ("workflow", workflow)):
        vocabulary = load_registered_vocabulary(kind)
        status = value_status(value, vocabulary)
        if status == "invalid":
            raise Refusal("vocabulary_value_invalid", f"{kind} {value!r} is not an identifier")
        if status == "unknown":
            if not allow_unknown:
                raise Refusal(
                    "vocabulary_value_unknown", f"{kind} {value!r} is not registered; the entry would stay public"
                )
            notes.append(f"{kind} {value!r} is not registered: the run cites {VOCABULARY_UNKNOWN_CODE}")
            unknown.append(Context(VOCABULARY_UNKNOWN_CODE, kind, value, f"{kind}@{vocabulary['version']}"))
    return notes, unknown


def build(inputs: BuildInputs) -> BuildResult:
    for label, instant in (("issued_at", inputs.issued_at), ("effective_at", inputs.effective_at)):
        if instant is not None and not is_calendar_instant(instant):
            raise Refusal("bad_instant", f"{label} must be a calendar instant YYYY-MM-DDTHH:MM:SSZ")
    pack = load_pack(inputs.pack_path, expected_sha256=inputs.expected_pack_sha256)
    check_provenance(pack, pinned=inputs.expected_pack_sha256 is not None or inputs.release_index is not None)
    if inputs.release_index is not None:
        check_release(pack, inputs.release_index, inputs.evidence_model)
    elif inputs.evidence_model is not None:
        raise Refusal("evidence_model", "an evidence model can only be checked together with a release index")
    # The tree is inspected before any file of it is read: a link in place of the canonical input is never followed.
    tree = scan_evidence(inputs.evidence_dir)
    # Its size is checked again as it is read, and the size it has then is the one the total counts.
    input_path = inputs.evidence_dir / INPUT_NAME
    ci = load_strict(input_path, what="canonical input", limit=bundle.MAX_MEMBER_BYTES, code="member_too_large")
    tree = {**tree, INPUT_NAME: input_path.stat().st_size}
    try:
        check_shape(ci, pack)
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
        # Defence in depth, as in stage B: the structure check requires what the shape check reads.
        raise Refusal(
            "pack_malformed", f"the input check cannot apply this pack ({type(exc).__name__}: {exc})"
        ) from exc
    check_document_names(list(ci["documents"]))
    notes, unknown_values = _vocabulary_checks(pack, ci["workflow"], inputs.allow_unknown_vocabulary)
    documents = read_evidence(inputs.evidence_dir, list(ci["documents"]), tree)

    # Stage A: the members the codes do not depend on, and the producer's own recomputation.
    base: dict[str, bytes] = {
        "canonical_input.json": canonical(ci, what="canonical input"),
        PACK_MEMBER: canonical(pack.data),
    }
    base.update(documents)
    p1 = build_p1(ci)
    base["p1.json"], base["p1.sha256"] = canonical(p1), sidecar(p1)
    opening: dict[str, str] | None = None
    if inputs.include_opening:
        opening = subject_opening(ci["subject"]["scheme"], ci["subject"]["id"], inputs.salt_hex)
        base[OPENING_MEMBER] = canonical(opening)
    provisional = build_manifest(inputs.ids.bundle_id, inputs.ids.nonce, base)
    staged = {**base, "manifest.json": canonical(provisional), "manifest.sha256": sidecar(provisional)}
    problems = recompute_problems(staged)
    if problems:
        raise Refusal("self_check_failed", "; ".join(problems))

    # Stage B: rules, verdict, summaries.
    try:
        evaluation = evaluate(ci, pack, [*base, *SUMMARY_MEMBERS])
        evaluation.contexts.extend(unknown_values)
        verdict = finalize(evaluation.codes, integrity_ok=True, vocabulary_unknown=bool(unknown_values))
        members = dict(base)
        members["coverage_summary.json"] = canonical(
            build_coverage(evaluation, pack, inputs.ids.bundle_id, verdict.status, set(verdict.codes))
        )
        members["lineage_summary.json"] = canonical(build_lineage(evaluation, pack, inputs.ids.bundle_id, ci))
        change = build_change(evaluation, pack, inputs.ids.bundle_id, ci, verdict.verdict)
        if change is not None:
            members["change_summary.json"] = canonical(change)
        members["verification_summary.json"] = canonical(
            build_verification(evaluation, pack, inputs.ids.bundle_id, verdict.status, list(verdict.codes))
        )
    except (KeyError, TypeError, ValueError, IndexError, AttributeError, ArithmeticError) as exc:
        # Defence in depth: a pack that passed the structure check but that the rules cannot apply.
        raise Refusal("pack_malformed", f"the rules cannot apply this pack ({type(exc).__name__}: {exc})") from exc
    for name in SUMMARY_MEMBERS:
        if name in members:
            check_summary(name, members[name])
    # VG-5 to VG-7 bind a verification summary (verdict-grounds.md); a pack can make the rules cite a code that the
    # summary then states without the context VG-6 asks for, so the summary is held to all seven rules.
    grounds = verdict_grounds_errors(json.loads(members["verification_summary.json"]))
    if grounds:
        raise Refusal("summary_verdict_grounds", "verification_summary.json: " + "; ".join(grounds))

    # Stage C: manifest, receipt, envelope, entry.
    manifest = build_manifest(inputs.ids.bundle_id, inputs.ids.nonce, members)
    manifest_bytes = canonical(manifest)
    manifest_digest = digest(manifest_bytes)
    p1_digest = digest(canonical(p1))
    receipt = build_receipt(
        bundle_id=inputs.ids.bundle_id,
        pack=pack,
        verified_at=ci["evaluation_clock"],
        verdict=verdict,
        manifest_digest=manifest_digest,
        p1_digest=p1_digest,
    )
    receipt_bytes = canonical(receipt)
    receipt_digest = digest(receipt_bytes)
    subject_hash = subject_ref_hash(ci["subject"]["scheme"], ci["subject"]["id"], inputs.salt_hex)
    entry = build_unsigned_entry(
        pack=pack,
        workflow=ci["workflow"],
        issuer_id=inputs.issuer_id,
        issuer_key_id=inputs.issuer_key_id,
        disclosure_profile=inputs.disclosure_profile,
        registry_entry_id=inputs.ids.registry_entry_id,
        receipt_id=inputs.ids.receipt_id,
        subject_hash=subject_hash,
        manifest_digest=manifest_digest,
        receipt_digest=receipt_digest,
        verdict=verdict,
        issued_at=inputs.issued_at,
        effective_at=inputs.effective_at,
    )
    envelope = build_envelope(EnvelopeInputs(inputs.ids.bundle_id, manifest_digest, p1_digest, receipt_digest, entry))
    files = {
        **members,
        "manifest.json": manifest_bytes,
        "manifest.sha256": sidecar(manifest),
        "verification_receipt.json": receipt_bytes,
        **envelope.members,
    }
    bundle.check_bundle_bounds(files)
    problems = recompute_problems(files)
    if digest(files[PACK_MEMBER]) != pack.sha256:
        problems.append("the pack member is not the pack the receipt cites")
    if any(files.get(name) != data for name, data in documents.items()):
        problems.append("a document member is not the document read")
    if problems:
        raise Refusal("self_check_failed", "; ".join(problems))
    for name in files:
        if names.is_reserved(name):
            raise Refusal("member_name_reserved", name)
    record = _record(inputs, pack, ci, documents, subject_hash, notes, manifest_digest, digest(canonical(entry)))
    return BuildResult(files, entry, build_request(entry), verdict, evaluation, pack, record, manifest_digest, notes)


def input_digest(ci: Mapping[str, Any], documents: Mapping[str, bytes], pack: Pack) -> str:
    """One digest over everything a run reads, so that a replay cannot reuse a nonce for other content."""

    parts = {
        "canonical_input": digest(canonical(ci)),
        "pack": pack.sha256,
        "documents": {n: digest(b) for n, b in sorted(documents.items())},
    }
    return digest(canonical(parts))


def _record(
    inputs: BuildInputs,
    pack: Pack,
    ci: Mapping[str, Any],
    documents: Mapping[str, bytes],
    subject_hash: str,
    notes: list[str],
    manifest_digest: str,
    entry_digest: str,
) -> dict[str, Any]:
    return {
        "record_schema": RECORD_SCHEMA,
        "producer_version": __version__,
        "bundle_id": inputs.ids.bundle_id,
        "nonce": inputs.ids.nonce,
        "registry_entry_id": inputs.ids.registry_entry_id,
        "receipt_id": inputs.ids.receipt_id,
        "issued_at": inputs.issued_at,
        "effective_at": inputs.effective_at,
        "issuer_id": inputs.issuer_id,
        "issuer_key_id": inputs.issuer_key_id,
        "disclosure_profile": inputs.disclosure_profile,
        "include_opening": inputs.include_opening,
        "with_zip": inputs.with_zip,
        "pack_sha256": pack.sha256,
        "input_digest": input_digest(ci, documents, pack),
        "manifest_sha256": manifest_digest,
        "unsigned_entry_sha256": entry_digest,
        "subject_ref_hash": subject_hash,
        "vocabularies": {k: load_registered_vocabulary(k)["version"] for k in ("asset_type", "workflow")},
        "notes": notes,
    }


# The forms of the ids a run draws (entropy.generate_run_ids); a record holding any other value is refused.
RECORD_IDS = {
    "bundle_id": re.compile(r"bundle_[0-9a-f]{32}"),
    "nonce": re.compile(r"[0-9a-f]{64}"),
    "registry_entry_id": re.compile(r"reg_[0-9a-f]{32}"),
    "receipt_id": re.compile(r"vr_[0-9a-f]{32}"),
}


def ids_from_record(record: Mapping[str, Any]) -> RunIds:
    """The ids of a recorded run. A record of another format, or an id of another form, is refused."""

    if record.get("record_schema") != RECORD_SCHEMA:
        raise Refusal("record_malformed", f"the run record is not a {RECORD_SCHEMA} record")
    missing = [name for name in RECORD_IDS if name not in record]
    if missing:
        raise Refusal("record_incomplete", f"the run record lacks {missing}")
    bad = [
        name
        for name, form in RECORD_IDS.items()
        if not (isinstance(record[name], str) and form.fullmatch(record[name]))
    ]
    if bad:
        raise Refusal("record_malformed", f"the run record's {', '.join(bad)} is not of the form a run draws")
    return RunIds(record["bundle_id"], record["nonce"], record["registry_entry_id"], record["receipt_id"])


# What a replay must repeat besides the content: every member the record holds. That is every value that enters
# the entry or the bundle, the packaging options, the pack, the producer and the vocabularies that made the bundle,
# the notes of the run, and the digests of the manifest and of the unsigned entry, which bind the recorded ids and
# nonce to the bytes they were used for. The subject salt is not recorded; `subject_ref_hash` commits to it, and
# the subject is part of the content.
REPLAY_FIELDS = (
    "record_schema",
    "producer_version",
    "vocabularies",
    "bundle_id",
    "nonce",
    "registry_entry_id",
    "receipt_id",
    "issuer_id",
    "issuer_key_id",
    "issued_at",
    "effective_at",
    "disclosure_profile",
    "include_opening",
    "with_zip",
    "pack_sha256",
    "subject_ref_hash",
    "manifest_sha256",
    "unsigned_entry_sha256",
    "notes",
)


def check_replay(record: Mapping[str, Any], result: BuildResult) -> None:
    """Refuse a replay that would reuse the recorded nonce and ids for another run.

    The content (`input_digest`) and every value of `REPLAY_FIELDS` must equal the record's; a different
    `subject_ref_hash` under the same content means a different salt, and a different `manifest_sha256` or
    `unsigned_entry_sha256` means that the same ids would name other bytes (another producer version, or ids
    edited in the record).
    """

    if record.get("input_digest") != result.record["input_digest"]:
        raise Refusal(
            "replay_content_differs",
            "the inputs differ from the recorded run: a nonce is never reused for other content",
        )
    missing = [name for name in REPLAY_FIELDS if name not in record]
    if missing:
        raise Refusal("record_incomplete", f"the run record lacks {missing}")
    extra = sorted(set(record) - set(result.record))
    if extra:
        raise Refusal("record_malformed", f"the run record has members a run does not record: {extra}")
    # Compared as canonical JSON, so that values of different types never compare equal (0 and false, 1 and 1.0).
    differ = [
        name
        for name in REPLAY_FIELDS
        if canonical(record[name], what="run record") != canonical(result.record[name], what="run record")
    ]
    if differ:
        shown = ["salt" if name == "subject_ref_hash" else name for name in differ]
        raise Refusal(
            "replay_run_differs",
            f"{', '.join(shown)} differ from the recorded run: a nonce is never reused for another run",
        )


def write_output(result: BuildResult, out_dir: Path, *, with_zip: bool | None = None) -> None:
    """Write the run atomically: a staging directory, then one rename. An existing path is never overwritten.
    ``bundle.zip`` is written when the run records it (``with_zip`` of the inputs), unless the caller says."""

    if with_zip is None:
        with_zip = bool(result.record["with_zip"])

    if out_dir.exists():
        raise Refusal("output_exists", f"{out_dir} already exists")
    staging = out_dir.with_name(out_dir.name + ".staging-" + result.record["nonce"][:8])
    try:
        staging.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:  # FileExistsError included: a file where the parent directory should be
        raise Refusal("host_failure", f"cannot create the parent directory of {out_dir}: {exc}") from exc
    try:
        # Created here and never reused: a directory left by an interrupted run (a replay has the same nonce, so the
        # same name) would carry its files into the output.
        staging.mkdir(exist_ok=False)
    except FileExistsError as exc:
        raise Refusal(
            "staging_exists", f"{staging} exists, left by an interrupted run: remove it and run again"
        ) from exc
    except OSError as exc:
        raise Refusal("host_failure", str(exc)) from exc
    try:
        for name, data in result.files.items():
            target = staging / "bundle" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        if with_zip:
            (staging / "bundle.zip").write_bytes(zip_bytes(result.files))
        (staging / "registry_entry.unsigned.json").write_bytes(canonical(result.unsigned_entry))
        (staging / "signing-request.json").write_bytes(canonical(result.request))
        (staging / "run-record.json").write_bytes(canonical(result.record))
        os.replace(staging, out_dir)
    except OSError as exc:
        raise Refusal("host_failure", str(exc)) from exc
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def check_saved_request(entry: Any, request: Any) -> None:
    """Refuse a saved signing state that cannot be signed: an unsigned entry that breaks the contract of an entry or
    carries a member `build` never writes (the signature, which `finish` adds, and the anchor, which the signature
    does not cover), or a request that is not, value for value and type for type, the one that entry gives. Such a
    state is a refusal (exit 1), never an internal error."""

    if not isinstance(entry, dict) or "signature" in entry:
        raise Refusal("signature_request_malformed", "registry_entry.unsigned.json is not an unsigned registry entry")
    unsigned = sorted({"anchor", "anchored_at"} & set(entry))
    if unsigned:
        raise Refusal(
            "signature_request_malformed",
            f"registry_entry.unsigned.json carries {', '.join(unsigned)}, which the signature would not cover",
        )
    try:
        expected = build_request(entry)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Refusal(
            "signature_request_malformed", f"registry_entry.unsigned.json is not a well-formed entry: {exc}"
        ) from exc
    if not isinstance(request, dict):
        raise Refusal("signature_request_malformed", "signing-request.json is not a JSON object")
    if canonical(request) != canonical(expected):
        raise Refusal("signature_request_stale", "the signing request is not the one the unsigned entry gives")
    try:
        check_entry(entry)
    except Refusal as exc:
        raise Refusal(
            "signature_request_malformed", f"registry_entry.unsigned.json breaks the contract of an entry: {exc}"
        ) from exc


def finish(out_dir: Path, response_path: Path, *, public_key_hex: str | None) -> tuple[dict[str, Any], list[str]]:
    entry = load_strict(out_dir / "registry_entry.unsigned.json", what="unsigned registry entry")
    request = load_strict(out_dir / "signing-request.json", what="signing request")
    response = load_strict(response_path, what="signature response")
    if not isinstance(response, dict):
        raise Refusal("signature_form", "the signature response must be a JSON object")
    check_saved_request(entry, request)
    signed, notes = accept_signature(entry, request, response, public_key_hex=public_key_hex)
    target = out_dir / "registry_entry.json"
    if target.exists():
        raise Refusal("output_exists", f"{target} already exists")
    tmp = out_dir / ".registry_entry.json.tmp"
    tmp.write_bytes(canonical(signed))
    os.replace(tmp, target)
    return signed, notes
