"""Command line: ``loquitur-produce build | finish | new-salt | pack-digest``.

Exit codes: 0 produced; 1 refused, with nothing written, or, with ``--fail-on``, a verdict at or above
the threshold, with the output written; 3 internal error of the producer, with nothing written; 5 host
failure; 64 malformed invocation. This is the one module
that reads the system clock (once, for a default ``issued_at``) and the operating system's randomness
(through ``entropy``).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from . import __version__, pipeline
from .entropy import generate_run_ids, generate_salt_hex
from .entry import DISCLOSURE_PROFILES
from .errors import Refusal
from .jsonio import load_strict, read_bounded
from .pack import load_pack

EXIT_OK, EXIT_REFUSAL, EXIT_INTERNAL, EXIT_HOST, EXIT_USAGE = 0, 1, 3, 5, 64
_SALT = re.compile(r"[0-9a-f]{64}")
_POSIX = os.name == "posix"
_VERDICT_RANK = {"PASS": 0, "WARN": 1, "REVIEW": 2, "FAIL": 3}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: {message}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="loquitur-produce", allow_abbrev=False)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    b = sub.add_parser("build", allow_abbrev=False, help="build the bundle, the unsigned entry and the signing request")
    b.add_argument("--evidence", type=Path, required=True, help="directory with canonical_input.json and the documents")
    b.add_argument("--pack", type=Path, required=True, help="policy pack, one strict JSON file")
    b.add_argument(
        "--pack-sha256", help="pin: refuse a pack whose digest differs; a pack that is not a known release needs a pin"
    )
    b.add_argument(
        "--release-index",
        type=Path,
        help="pin: the profile release index; refuse a pack that is not its current release",
    )
    b.add_argument(
        "--evidence-model", type=Path, help="with --release-index: check the evidence model bytes against the pack"
    )
    b.add_argument("--out", type=Path, required=True, help="output directory, must not exist")
    b.add_argument("--issuer-id", required=True)
    b.add_argument("--issuer-key-id", required=True)
    b.add_argument(
        "--salt-file", type=Path, required=True, help="file holding the 64 hex characters of the subject salt"
    )
    b.add_argument("--issued-at", help="YYYY-MM-DDTHH:MM:SSZ; default: the clock, floored to the second")
    b.add_argument("--effective-at")
    b.add_argument("--disclosure-profile", choices=DISCLOSURE_PROFILES, default="issuer_controlled_bundle")
    b.add_argument("--include-subject-opening", action="store_true", help="disclose the subject opening in the bundle")
    b.add_argument(
        "--allow-unknown-vocabulary",
        action="store_true",
        help="build for an asset type or workflow the vocabulary does not register; "
        "the run then cites VOCABULARY_VALUE_UNKNOWN and is a review",
    )
    b.add_argument("--replay", type=Path, help="run-record.json of an earlier run: reproduce it byte for byte")
    b.add_argument(
        "--fail-on",
        choices=["none", "WARN", "REVIEW", "FAIL"],
        default="none",
        help="exit 1 when the verdict is this or worse; the output is written all the same (default: none)",
    )
    b.add_argument("--zip", action="store_true", help="also write bundle.zip, a deterministic archive of the bundle")
    b.add_argument("--json", action="store_true", help="print a machine-readable result")

    f = sub.add_parser("finish", allow_abbrev=False, help="accept a signature and write the signed entry")
    f.add_argument("--out", type=Path, required=True, help="the directory `build` wrote")
    f.add_argument("--signature", type=Path, required=True, help="signature response from the signer")
    f.add_argument(
        "--public-key-hex",
        help="uncompressed SEC1 public key; required when the response does not carry it, refused when it differs",
    )

    s = sub.add_parser("new-salt", allow_abbrev=False, help="write a new subject salt (32 random bytes) to a file")
    s.add_argument("--out", type=Path, required=True, help="the file to create; it must not exist")

    d = sub.add_parser("pack-digest", allow_abbrev=False, help="print the digest of a policy pack")
    d.add_argument("pack", type=Path)
    return p


def _read_salt(path: Path) -> str:
    try:
        text = read_bounded(path, what="salt file").decode("ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise Refusal("salt_file", f"cannot read the salt file: {exc}") from exc
    for end in ("\r\n", "\n"):  # at most one line terminator
        if text.endswith(end):
            text = text[: -len(end)]
            break
    if _SALT.fullmatch(text) is None:
        raise Refusal("salt_file", "the salt file must hold exactly 64 lowercase hexadecimal characters")
    return text


def _now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _say(text: str, *, err: bool = False) -> None:
    """Print one line. The work is done when this runs, so the console never changes the exit code: a path it cannot
    encode is written with backslash escapes, and a stream that cannot be written is left alone."""

    stream = sys.stderr if err else sys.stdout
    try:
        print(text, file=stream)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "ascii"
        try:
            print(text.encode(encoding, "backslashreplace").decode(encoding), file=stream)
        except (OSError, UnicodeError, LookupError):
            pass
    except OSError:
        pass


def _build(args: argparse.Namespace) -> int:
    salt = _read_salt(args.salt_file)
    record = None
    if args.replay:
        record = load_strict(args.replay, what="run record")
        if not isinstance(record, dict):
            raise Refusal("record_incomplete", "the run record must be a JSON object")
        ids = pipeline.ids_from_record(record)
        issued_at = args.issued_at if args.issued_at is not None else record.get("issued_at")
    else:
        ids = generate_run_ids()
        issued_at = args.issued_at if args.issued_at is not None else _now()
    inputs = pipeline.BuildInputs(
        evidence_dir=args.evidence,
        pack_path=args.pack,
        issuer_id=args.issuer_id,
        issuer_key_id=args.issuer_key_id,
        salt_hex=salt,
        issued_at=str(issued_at),
        ids=ids,
        disclosure_profile=args.disclosure_profile,
        effective_at=args.effective_at,
        include_opening=args.include_subject_opening,
        expected_pack_sha256=args.pack_sha256,
        release_index=args.release_index,
        evidence_model=args.evidence_model,
        allow_unknown_vocabulary=args.allow_unknown_vocabulary,
        with_zip=args.zip,
    )
    result = pipeline.build(inputs)
    if record is not None:
        pipeline.check_replay(record, result)
    pipeline.write_output(result, args.out)
    summary = {
        "verdict": result.verdict.verdict,
        "reason_codes": list(result.verdict.codes),
        "bundle": str(args.out / "bundle"),
        "signing_request": str(args.out / "signing-request.json"),
        "manifest_hash": result.manifest_digest,
        "notes": result.notes,
    }
    if args.json:
        _say(json.dumps(summary, sort_keys=True))
    else:
        _say(f"verdict {summary['verdict']}: {', '.join(summary['reason_codes'])}")
        _say(f"bundle:          {summary['bundle']}")
        _say(f"signing request: {summary['signing_request']}")
        _say("Signing publishes a commitment that cannot be withdrawn. The key must be authorized in a trust registry.")
    if args.fail_on != "none" and _VERDICT_RANK[result.verdict.verdict] >= _VERDICT_RANK[args.fail_on]:
        _say(
            f"fail-on: verdict {result.verdict.verdict} is at or above {args.fail_on}; the output is written",
            err=True,
        )
        return EXIT_REFUSAL
    return EXIT_OK


def _finish(args: argparse.Namespace) -> int:
    signed, notes = pipeline.finish(args.out, args.signature, public_key_hex=args.public_key_hex)
    for note in notes:
        _say(note)
    _say(f"signed entry: {args.out / 'registry_entry.json'} ({signed['verdict']})")
    return EXIT_OK


def _mode_of(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _new_salt(args: argparse.Namespace) -> int:
    """Create the salt file exclusively and private from the start; the value is never printed.

    The file is opened with mode 0600, so the salt is never in a file others can read, not even for a moment. On a
    POSIX host a file that still ends up readable or writable by others (a file system that ignores the mode) is
    removed and refused. A host without POSIX permissions leaves the protection of the file to the issuer.
    """

    salt = generate_salt_hex()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(args.out, flags, 0o600)
    except FileExistsError as exc:
        raise Refusal("salt_file", f"{args.out} already exists: a salt is never overwritten") from exc
    with os.fdopen(fd, "wb") as handle:
        handle.write((salt + "\n").encode("ascii"))
    if _POSIX and _mode_of(args.out) & 0o077:
        os.unlink(args.out)
        raise Refusal("salt_file", f"{args.out} would be open to other users; it was removed: write it elsewhere")
    _say(f"salt written to {args.out}; keep it secret and keep it for the whole series")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _parser().parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    try:
        if args.command == "build":
            return _build(args)
        if args.command == "finish":
            return _finish(args)
        if args.command == "new-salt":
            return _new_salt(args)
        _say(load_pack(args.pack).sha256)
        return EXIT_OK
    except Refusal as exc:
        _say(f"refused: {exc}", err=True)
        return EXIT_HOST if exc.code == "host_failure" else EXIT_REFUSAL
    except OSError as exc:
        _say(f"host failure: {exc}", err=True)
        return EXIT_HOST
    except Exception as exc:  # a defect of the producer, never a refusal: exit 1 means "refused"
        _say(f"internal error: {type(exc).__name__}: {exc}", err=True)
        return EXIT_INTERNAL


if __name__ == "__main__":
    raise SystemExit(main())
