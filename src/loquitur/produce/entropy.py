"""The only module of the producer that draws randomness.

A static test fails the build if any other module imports ``secrets``, ``random`` or reads
``os.urandom``. Randomness enters a run as explicit values (``RunIds``), is recorded in the run
record, and is replayed from it, so that a run is reproducible and a nonce is never invented twice.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass

TokenBytes = Callable[[int], bytes]


@dataclass(frozen=True)
class RunIds:
    bundle_id: str
    nonce: str  # 64 lowercase hex: 32 bytes
    registry_entry_id: str
    receipt_id: str


def generate_salt_hex(token_bytes: TokenBytes = secrets.token_bytes) -> str:
    """A subject salt: 32 bytes from the operating system's CSPRNG, as 64 lowercase hex characters.

    The salt is the issuer's secret (registry-entry.md section 4). It is drawn here and written by
    ``cli.new-salt`` to a file the issuer chooses; it is never derived, printed or logged.
    """

    return token_bytes(32).hex()


def generate_run_ids(token_bytes: TokenBytes = secrets.token_bytes) -> RunIds:
    """Draw fresh identifiers. The default source is the operating system's CSPRNG.

    Each value is an independent draw: no identifier is derived from another, and none from the bundle.
    """

    return RunIds(
        bundle_id="bundle_" + token_bytes(16).hex(),
        nonce=token_bytes(32).hex(),
        registry_entry_id="reg_" + token_bytes(16).hex(),
        receipt_id="vr_" + token_bytes(16).hex(),
    )
