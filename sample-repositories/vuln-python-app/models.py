"""Models module (clean dataclass definitions)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class UserSummary:
    user_id: int
    username: str
    role: str = "viewer"
