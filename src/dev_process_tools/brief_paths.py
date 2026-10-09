"""PRC-03: a branch changes only the paths its task brief allows."""

import fnmatch
import re
from pathlib import Path

from dev_process_tools.findings import Finding, Level, ToolError
from dev_process_tools.git import diff_names

__all__ = [
    "ALWAYS_ALLOWED",
    "RULE",
    "AllowedPathsEmptyError",
    "AllowedPathsRowMissingError",
    "BriefFormatError",
    "allowed_globs",
    "check",
    "paths_outside",
]

RULE = "PRC-03"
ALWAYS_ALLOWED = ("docs/INDEX.md",)
_ALLOWED_ROW = re.compile(
    r"^\|\s*(?:Repository and allowed paths|Allowed paths)\s*\|(.*)\|\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_BACKTICKED = re.compile(r"`([^`]+)`")


class BriefFormatError(ToolError):
    """The brief has no usable "Allowed paths" row."""


class AllowedPathsRowMissingError(BriefFormatError):
    """The brief has no "Allowed paths" row."""

    def __init__(self) -> None:
        super().__init__("brief has no 'Allowed paths' row")


class AllowedPathsEmptyError(BriefFormatError):
    """The "Allowed paths" row names no backticked path."""

    def __init__(self) -> None:
        super().__init__("brief's 'Allowed paths' row lists no backticked paths")


def allowed_globs(brief_text: str) -> list[str]:
    """Return the backticked globs of the brief's "Allowed paths" row.

    A path ending in `/` is widened to everything below it.
    Raises BriefFormatError when the row or its paths are missing.
    """
    row = _ALLOWED_ROW.search(brief_text)
    if row is None:
        raise AllowedPathsRowMissingError
    globs = _BACKTICKED.findall(row.group(1))
    if not globs:
        raise AllowedPathsEmptyError
    return [f"{glob.rstrip('/')}/**" if glob.endswith("/") else glob for glob in globs]


def _is_allowed(path: str, globs: list[str]) -> bool:
    for glob in [*globs, *ALWAYS_ALLOWED]:
        if fnmatch.fnmatchcase(path, glob):
            return True
        if glob.endswith("/**") and path.startswith(glob.removesuffix("**")):
            return True
    return False


def paths_outside(changed: list[str], globs: list[str]) -> list[str]:
    """Return the changed paths that no allowed glob covers."""
    return [path for path in changed if not _is_allowed(path, globs)]


def check(brief: Path, base: str, head: str, repository: Path) -> list[Finding]:
    """Return a failure for every path changed between `base` and `head` outside the brief."""
    globs = allowed_globs(brief.read_text(encoding="utf-8"))
    brief_path = brief.resolve().relative_to(repository.resolve()).as_posix()
    changed = [path for path in diff_names(base, head, repository) if path != brief_path]
    return [
        Finding(Level.FAIL, RULE, path, "outside the brief's allowed paths")
        for path in paths_outside(changed, globs)
    ]
