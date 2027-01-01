"""The one exception a run can end in on purpose."""

from __future__ import annotations


class Refusal(Exception):
    """The producer cannot make objects the verifiers would accept as well formed.

    ``code`` is a stable machine-readable cause. It is never written into a published object.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
