"""Result types shared by every check."""

from dataclasses import dataclass
from enum import StrEnum

__all__ = ["Finding", "Level", "ToolError", "has_failures"]


class Level(StrEnum):
    """How a finding affects the check's exit code."""

    FAIL = "FAIL"
    WARN = "WARN"
    EXPLAINED = "EXPL"
    INFO = "INFO"


@dataclass(frozen=True, slots=True)
class Finding:
    """One result of a check.

    `rule` is the process rule ID from the enforcement map (for example `PRC-20`);
    `location` is a path, `path:line` or commit SHA.
    """

    level: Level
    rule: str
    location: str
    message: str

    def render(self) -> str:
        """Return the one-line form printed by the command line."""
        return f"{self.level:<5} {self.rule} {self.location}: {self.message}"


class ToolError(Exception):
    """A check could not run (missing input, missing git, malformed brief)."""


def has_failures(findings: list[Finding]) -> bool:
    """Return True if any finding fails the check."""
    return any(finding.level is Level.FAIL for finding in findings)
