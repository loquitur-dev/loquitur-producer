"""Check that the path from the evidence to the verdict uses no network and no model.

Three checks, each of which fails closed (a file it cannot read, a run that produced no bundle, is a
failure, never a pass):

  static   every `.py` file of the `loquitur.produce` package is parsed with `ast`; every `import`,
           `from ... import`, `__import__(...)` and `importlib.import_module(...)` is resolved to a module
           name and held to an allow-list: the standard library outside its network, process and native-code
           modules (their private twins such as `_socket` included), `loquitur.produce`, `loquitur.schemas`
           and `cryptography`. `exec`, `eval`, an import whose target is not a string literal, and any other
           use of `__import__` or `import_module` (an alias, an assignment) cannot be checked and are reported.
  runtime  a fresh interpreter imports the package, builds a bundle from the fixtures of the repository,
           writes it, signs the request with a key that exists only in that interpreter's memory and runs
           `finish`. It then reports every module of a refused kind that the run loaded: the network and
           machine-learning libraries in `sys.modules`, and the refused standard-library modules that were not
           loaded before the package was imported. It lists the native extension modules the run loaded and
           reports those outside the standard library, `cryptography` and `_cffi_backend`, the native part
           of `cffi` that `cryptography` loads.
  offline  the same run, with socket creation, name resolution and connection replaced by functions that
           record the attempt and raise, and with a runtime hook that records every socket event, process
           start and `ctypes` library load. Any recorded attempt fails the check.

What this does not cover: the modules of `cryptography` itself are seen by the runtime and offline checks
(what they load) and not by the static one; a native extension module is seen as a module the run loaded,
not by the hook, because the interpreter raises no event of its own for it; and the checks forbid modules
and events, not every conceivable channel.

Usage:
  python tools/check_verdict_path_isolation.py
  python tools/check_verdict_path_isolation.py --source-root DIR   # DIR contains loquitur/produce
Exit status: 0 when all three pass, 1 on any violation.
"""

from __future__ import annotations

import argparse
import ast
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "fund_nav"
# Standard-library modules the verdict path must not import: networking, processes, native code.
REFUSED_STDLIB = frozenset(
    {
        "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "nntplib",
        "xmlrpc", "socketserver", "asyncio", "selectors", "webbrowser", "wsgiref", "subprocess", "multiprocessing",
        "ctypes", "cffi", "pty", "pdb", "code", "idlelib",
        "_socket", "_ssl", "_ctypes", "_posixsubprocess", "_winapi", "_multiprocessing", "_asyncio", "_overlapped",
    }
)  # fmt: skip
ALLOWED_THIRD_PARTY = frozenset({"cryptography"})
# Native modules of the allowed packages' own dependencies: `_cffi_backend`, the native part of cffi, which
# cryptography loads.
ALLOWED_NATIVE = frozenset({"_cffi_backend"})
# Third-party kinds that must not be loaded at run time: networking and machine learning. Some names are
# spelled in pieces, so that the published text names no model vendor or product; the values are whole. The
# static check refuses every third-party import but `cryptography`, so this list is a second line behind it.
REFUSED_RUNTIME = (
    "requests", "urllib3", "httpx", "aiohttp", "websockets", "numpy", "scipy", "pandas", "torch",
    "tensor" + "flow", "jax", "transformers", "open" + "ai", "anthro" + "pic", "onnx", "onnx" + "runtime",
    "xgboost", "lightgbm",
)  # fmt: skip


def package_dir(source_root: Path | None) -> Path:
    if source_root is not None:
        return (source_root / "loquitur" / "produce").resolve()
    return (REPO / "src" / "loquitur" / "produce").resolve()


def _allowed(name: str) -> bool:
    top = name.split(".")[0]
    if top == "loquitur":
        return name.startswith(("loquitur.produce", "loquitur.schemas")) or name == "loquitur"
    if top in sys.stdlib_module_names:
        return top not in REFUSED_STDLIB
    return top in ALLOWED_THIRD_PARTY


def _native_allowed(name: str) -> bool:
    if name in ALLOWED_NATIVE:
        return True
    top = name.split(".")[0]
    if top in sys.stdlib_module_names:
        return top not in REFUSED_STDLIB
    return top in ALLOWED_THIRD_PARTY


def static_check(package: Path) -> list[str]:
    problems: list[str] = []
    files = sorted(package.rglob("*.py"))
    if not files:
        return [f"static: no .py file under {package}"]
    for path in files:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            problems.append(f"static: cannot read {path.name}: {exc}")
            continue
        checked: set[int] = set()  # the function nodes of the import calls whose target is resolved below
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if (isinstance(func, ast.Name) and func.id == "__import__") or (
                    isinstance(func, ast.Attribute) and func.attr == "import_module"
                ):
                    checked.add(id(func))
        for node in ast.walk(tree):
            names: list[str] = []
            # Any other use of the two dynamic importers (an alias, an assignment, a name imported from importlib)
            # would let a call escape the target check below.
            dynamic = (isinstance(node, ast.Name) and node.id == "__import__") or (
                isinstance(node, ast.Attribute) and node.attr == "import_module"
            )
            if dynamic and id(node) not in checked:
                problems.append(f"static: {path.name}:{node.lineno}: a use of a dynamic importer cannot be checked")
            if isinstance(node, ast.ImportFrom) and any(a.name in {"import_module", "__import__"} for a in node.names):
                problems.append(f"static: {path.name}:{node.lineno}: importing a dynamic importer cannot be checked")
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            elif isinstance(node, ast.Call):
                func = node.func
                bare = func.id if isinstance(func, ast.Name) else ""
                attr = func.attr if isinstance(func, ast.Attribute) else ""
                if bare in {"exec", "eval", "compile"}:
                    problems.append(f"static: {path.name}:{node.lineno}: {bare}() cannot be checked")
                if bare == "__import__" or attr == "import_module":
                    arg = node.args[0] if node.args else None
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        names = [arg.value]
                    else:
                        problems.append(f"static: {path.name}:{node.lineno}: a dynamic import cannot be checked")
            for name in names:
                if not _allowed(name):
                    problems.append(
                        f"static: {path.name}:{getattr(node, 'lineno', 0)}: import of {name!r} is not allowed"
                    )
    return problems


# The child run: builds, writes, signs and finishes a bundle with every network-like call replaced and a runtime
# hook on. The signing key is drawn in the child's memory for this run and is never written or printed.
CHILD = r"""
import json, sys, tempfile, pathlib
events = []
def hook(event, args):
    if event.startswith(("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.forkpty", "os.startfile", "ctypes.", "urllib.Request", "webbrowser.")):
        events.append(event)
sys.addaudithook(hook)
import socket
def refuse(*a, **k):
    events.append("socket-call")
    raise OSError("network is closed")
for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname", "socketpair"):
    setattr(socket, name, refuse)
root = pathlib.Path(sys.argv[1]); fixtures = pathlib.Path(sys.argv[2]); source = sys.argv[3]
if source:
    sys.path.insert(0, source)
before = set(sys.modules)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from loquitur.produce import pipeline
from loquitur.produce.entropy import generate_run_ids
loaded_from = pathlib.Path(sys.modules["loquitur.produce"].__file__).parent.resolve()
evidence = root / "set"; evidence.mkdir()
ci = json.loads((fixtures / "e1.canonical_input.json").read_text(encoding="utf-8"))
(evidence / "canonical_input.json").write_text(json.dumps(ci), encoding="utf-8")
for doc in ci["documents"]:
    (evidence / doc).parent.mkdir(parents=True, exist_ok=True)
    (evidence / doc).write_bytes(b"synthetic document")
inputs = pipeline.BuildInputs(evidence_dir=evidence, pack_path=fixtures / "policy-pack.json", issuer_id="issuer_isolation_check",
    issuer_key_id="check-key", salt_hex=bytes(range(32)).hex(),
    issued_at="2026-09-14T10:00:00Z", ids=generate_run_ids())
result = pipeline.build(inputs)
pipeline.write_output(result, root / "out", with_zip=True)
key = ec.generate_private_key(ec.SECP256K1())
request = json.loads((root / "out" / "signing-request.json").read_text(encoding="utf-8"))
r, s = asym_utils.decode_dss_signature(key.sign(bytes.fromhex(request["digest_hex"]), ec.ECDSA(asym_utils.Prehashed(hashes.SHA256()))))
response = {"response_schema": "loquitur.produce.signature_response.v1", "key_id": request["key_id"], "signature_hex": f"{r:064x}{s:064x}",
    "public_key_hex": key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()}
(root / "response.json").write_text(json.dumps(response), encoding="utf-8")
signed, _ = pipeline.finish(root / "out", root / "response.json", public_key_hex=None)
del key
runtime, stdlib = json.loads(sys.argv[4]), json.loads(sys.argv[5])
loaded = set(sys.modules) - before
refused = sorted(m for m in sys.modules if m.split(".")[0] in runtime)
refused += sorted(m for m in loaded if m.split(".")[0] in stdlib)
native = sorted(m for m in loaded if str(getattr(sys.modules[m], "__file__", "") or "").endswith((".so", ".pyd")))
print(json.dumps({"verdict": result.verdict.verdict, "signed": "signature" in signed, "files": len(result.files), "events": events, "refused_modules": refused, "native_modules": native, "loaded_from": str(loaded_from)}))
"""


def runtime_and_offline_check(package: Path, source_root: Path | None) -> list[str]:
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [
            sys.executable,
            "-c",
            CHILD,
            tmp,
            str(FIXTURES),
            str(source_root or ""),
            json.dumps(list(REFUSED_RUNTIME)),
            json.dumps(sorted(REFUSED_STDLIB)),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [f"runtime: the run could not be made: {exc}"]
        if proc.returncode != 0:
            return [f"runtime: the run ended in an error: {proc.stderr.strip()[-400:]}"]
        try:
            report = json.loads(proc.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            return ["runtime: the run produced no report"]
    if report["files"] < 10:
        problems.append("runtime: the run produced too few files to be a bundle")
    if not report["signed"]:
        problems.append("runtime: finish wrote no signed entry")
    if Path(report["loaded_from"]).resolve() != package:
        problems.append(f"runtime: the package was loaded from {report['loaded_from']}, not from {package}")
    problems += [f"runtime: refused module loaded: {m}" for m in report["refused_modules"]]
    problems += [
        f"runtime: native module loaded outside the standard library and cryptography: {m}"
        for m in report["native_modules"]
        if not _native_allowed(m)
    ]
    problems += [f"offline: recorded {e}" for e in report["events"]]
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--source-root", type=Path, help="a directory that contains loquitur/produce (for demonstrations)"
    )
    args = parser.parse_args(argv)
    package = package_dir(args.source_root)
    problems = static_check(package)
    problems += runtime_and_offline_check(package, args.source_root.resolve() if args.source_root else None)
    for problem in problems:
        print(problem)
    print(
        "verdict path isolation: "
        + ("FAILED" if problems else "static, runtime and offline checks passed (build, write and finish)")
    )
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
