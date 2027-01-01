"""The bundle envelope: the only module that knows it exists.

0.1.0 content is the three links and nothing else. The envelope is authenticated by nothing in this
version, so the producer writes no embedded entry and no unauthenticated metadata member.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .bundle import sidecar
from .jsonio import canonical


@dataclass(frozen=True)
class EnvelopeInputs:
    bundle_id: str
    manifest_digest: str  # "sha256:<hex>"
    p1_digest: str  # "sha256:<hex>"
    receipt_digest: str
    entry: Mapping[str, Any] | None = None  # unused in 0.1.0; kept so a later version needs no new call shape


@dataclass(frozen=True)
class EnvelopeMembers:
    members: Mapping[str, bytes]  # bundle-relative name -> bytes
    structural: frozenset[str]  # names exempt from manifest.files


def build_envelope(inputs: EnvelopeInputs) -> EnvelopeMembers:
    envelope = {
        "s": "env1",
        "v": 1,
        "bundle_id": inputs.bundle_id,
        "bundle_manifest_sha256": inputs.manifest_digest,
        "p1_sha256": inputs.p1_digest,
    }
    return EnvelopeMembers(
        members={"envelope_env1.json": canonical(envelope), "envelope.sha256": sidecar(envelope)},
        structural=frozenset({"envelope_env1.json", "envelope.sha256"}),
    )
