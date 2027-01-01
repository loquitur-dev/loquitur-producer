"""Known answers from implementations that are not the producer's.

The producer's canonical bytes, digests, signing message, subject reference hash and signature acceptance
are compared with the TypeScript verifier's own canonicalizer and @noble/curves, with node:crypto
(OpenSSL) and with an implementation of the subject hash written from the specification text in
`tests/support/external.mjs`. A disagreement on any case fails the test and names the case.
"""

from __future__ import annotations

import json
import random
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support import accept
from support.signer import N, TestSigner
from test_pipeline import fixed_ids, inputs, make_set
from test_property_pack import PROP

from loquitur.produce import pipeline
from loquitur.produce.entry import subject_ref_hash
from loquitur.produce.errors import Refusal
from loquitur.produce.jsonio import canonical, load_strict, sha256_hex
from loquitur.produce.signing import accept_signature, signing_message

pytestmark = pytest.mark.acceptance
RUNNER = Path(__file__).with_name("support") / "external.mjs"
FUND = Path(__file__).parent / "fixtures" / "fund_nav"
External = Callable[[list[dict[str, Any]]], list[Any]]


@pytest.fixture(scope="module")
def external(ref_dir: Path, tmp_path_factory: pytest.TempPathFactory) -> External:
    dist = ref_dir / "loquitur-verify-ts" / "dist"
    if not accept.node_available() or not (dist / "src" / "index.js").exists():
        pytest.skip("loquitur-verify-ts is not built in the reference copy, or node is missing")
    work = tmp_path_factory.mktemp("external")

    def run(requests: list[dict[str, Any]]) -> list[Any]:
        path = work / "requests.json"
        path.write_text(json.dumps(requests), encoding="utf-8")
        proc = subprocess.run(["node", str(RUNNER), str(dist), str(path)], capture_output=True, text=True, timeout=300)
        assert proc.returncode == 0, proc.stderr[:600]
        result: list[Any] = json.loads(proc.stdout)
        return result

    return run


POOL = [
    "",
    "a",
    "é",
    "€",
    "\U0001f600",
    "\u2028",
    "\u007f",
    "\x00",
    "\x1f",
    '"',
    "\\",
    "/",
    "\ufeff",
    "key with space",
    "ı",
    "Z",
]
FLOATS = [
    "0.1",
    "1.5",
    "100.0",
    "1e21",
    "1e-7",
    "0.000001",
    "123456789.123",
    "-0.0",
    "4.9e-324",
    "1.7976931348623157e308",
    "2.5e-5",
    "5e-324",
]
INTS = [0, 1, -1, 42, 2**53 - 1, -(2**53 - 1), 2**53, 10**20, 123456789012]


def _json_text(rng: random.Random, depth: int = 0) -> str:
    """A random JSON text: unicode, escapes, empty containers, numbers at the edge of the allowed range."""

    kinds = ["str", "int", "float", "bool", "null", "arr", "obj"] if depth < 3 else ["str", "int", "bool", "null"]
    kind = rng.choice(kinds)
    if kind == "str":
        text = "".join(rng.choice(POOL) for _ in range(rng.randint(0, 4)))
        return json.dumps(text, ensure_ascii=rng.random() < 0.5)
    if kind == "int":
        return str(rng.choice(INTS))
    if kind == "float":
        return rng.choice(FLOATS)
    if kind == "bool":
        return rng.choice(["true", "false"])
    if kind == "null":
        return "null"
    if kind == "arr":
        return "[" + ",".join(_json_text(rng, depth + 1) for _ in range(rng.randint(0, 4))) + "]"
    keys = [k for k in {rng.choice(POOL + ["b", "a", "aa", "A", "10", "9"]) for _ in range(rng.randint(0, 4))}]
    rng.shuffle(keys)
    return "{" + ",".join(json.dumps(k) + ":" + _json_text(rng, depth + 1) for k in keys) + "}"


def test_canonical_bytes_and_digests_agree_with_the_typescript_verifier_and_node(
    external: External, tmp_path: Path
) -> None:
    """The producer reads a document through its strict loader, so that is the path compared here."""

    rng = random.Random(8785)
    texts = [_json_text(rng) for _ in range(400)]
    answers = external([{"op": "canon", "text": t} for t in texts])
    agreed = refused = 0
    produced: list[str] = []
    for text, theirs in zip(texts, answers, strict=True):
        path = tmp_path / "doc.json"
        path.write_text(text, encoding="utf-8")
        try:
            ours: str | None = canonical(load_strict(path, what="case")).hex()
        except (Refusal, UnicodeEncodeError):
            ours = None
        if ours is None:
            assert theirs == "refused", (text, theirs)
            refused += 1
        else:
            assert ours == theirs, (text, ours, theirs)
            produced.append(ours)
            agreed += 1
    assert agreed >= 200 and refused >= 10  # neither side of the comparison is vacuous
    hashes = external([{"op": "sha256", "hex": h} for h in produced])
    assert [sha256_hex(bytes.fromhex(h)) for h in produced] == hashes


def test_subject_reference_hash_agrees_with_a_second_implementation(external: External) -> None:
    rng = random.Random(4)
    alphabet = ["a", "Z", "9", "-", "_", "é", "\U0001f600", '"', "\\", "\u2028", " "]
    cases = []
    for _ in range(200):
        salt = bytes(rng.randrange(256) for _ in range(32)).hex()
        ident = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 20)))
        scheme = rng.choice(["isin", "issuer_class_ref", "cadastral_ref", "xü"])
        cases.append({"op": "subject_hash", "scheme": scheme, "id": ident, "salt": salt})
    theirs = external(cases)
    for case, answer in zip(cases, theirs, strict=True):
        assert subject_ref_hash(case["scheme"], case["id"], case["salt"]) == answer, case


def _entries(tmp_path: Path) -> list[tuple[dict[str, Any], pipeline.BuildResult, TestSigner]]:
    out = []
    plan = [("e1", FUND), ("e2", FUND), ("p1", PROP), ("p2", PROP), ("p3", PROP)]
    for i, (name, fixtures) in enumerate(plan):
        signer = TestSigner(f"key-{i}")
        root = make_set(tmp_path / name, name, fixtures=fixtures)
        res = pipeline.build(inputs(root, signer, ids=fixed_ids(i + 1), pack_path=fixtures / "policy-pack.json"))
        signed, _ = accept_signature(res.unsigned_entry, res.request, signer.respond(res.request))
        out.append((signed, res, signer))
    return out


def test_signing_message_and_signature_agree_with_noble_and_openssl(external: External, tmp_path: Path) -> None:
    built = _entries(tmp_path)
    unsigned = [{k: v for k, v in signed.items() if k != "signature"} for signed, _, _ in built]
    theirs = external([{"op": "signing_msg", "entry": e} for e in unsigned])
    for entry, answer in zip(unsigned, theirs, strict=True):
        assert signing_message(entry).hex() == answer
    requests = []
    for (signed, _, signer), message in zip(built, unsigned, strict=True):
        msg = signing_message(message).hex()
        sig = signed["signature"]["signature"]
        base = {"op": "ecdsa", "message_hex": msg, "public_key_hex": signer.public_key_hex}
        flipped = sig[:-1] + ("0" if sig[-1] != "0" else "1")
        high = f"{int(sig[:64], 16):064x}{N - int(sig[64:], 16):064x}"
        requests += [
            {**base, "signature_hex": sig},
            {**base, "signature_hex": flipped},
            {**base, "signature_hex": high},
        ]
    results = external(requests)
    for i in range(0, len(results), 3):
        assert results[i] == {"openssl": True, "noble": True}, i
        assert results[i + 1] == {"openssl": False, "noble": False}, i
        # the high-S twin: OpenSSL accepts it, the protocol's verifiers refuse it; the producer writes the low one
        assert results[i + 2]["openssl"] is True and results[i + 2]["noble"] is False, results[i + 2]
    for signed, _, _ in built:
        assert int(signed["signature"]["signature"][64:], 16) <= N // 2


def test_the_digest_the_producer_asks_a_signer_to_sign_is_the_one_a_second_implementation_computes(
    external: External, tmp_path: Path
) -> None:
    built = _entries(tmp_path)
    digests = [res.request["digest_hex"] for _, res, _ in built]
    theirs = external([{"op": "sha256", "hex": res.request["message_hex"]} for _, res, _ in built])
    assert digests == theirs
