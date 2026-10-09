"""PRC-11: flag changes that delete, skip or thin out tests."""

import re
from dataclasses import dataclass
from pathlib import Path

from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import diff_status, diff_text

__all__ = ["RULE", "AssertionBalance", "check", "is_test_file", "scan_diff"]

RULE = "PRC-11"
_TEST_FILE = re.compile(
    r"(^|/)(tests?|__tests__|spec)/|_test\.(go|py|c|cc|cpp)$|\.(test|spec)\.[jt]sx?$"
    r"|(^|/)test_[^/]+\.py$|Tests?\.(cs|java|kt)$",
    re.IGNORECASE,
)
_SKIP_MARKER = re.compile(
    r"\bt\.Skip(Now|f)?\(|@pytest\.mark\.(skip|xfail)|pytest\.skip\(|\b(it|describe|test)\.(skip|only|todo)\("
    r"|\bx(it|describe)\(|@(Disabled|Ignore)\b|\[(Ignore|Skip)[\]\(]|GTEST_SKIP|DISABLED_|#\[ignore\]"
    r"|unittest\.skip"
)
_ASSERTION = re.compile(
    r"\b(assert\w*|expect|require\.\w+|EXPECT_\w+|ASSERT_\w+|t\.(Error|Fatal)\w*|should\.)\b"
)
_NEW_FILE_PREFIX = "+++ b/"


@dataclass(frozen=True, slots=True)
class AssertionBalance:
    """Assertions added and removed in test files by a diff."""

    added: int
    removed: int


def is_test_file(path: str) -> bool:
    """Return True if `path` follows a test-file naming convention."""
    return _TEST_FILE.search(path) is not None


def _test_file_lines(diff: str) -> list[tuple[str, str]]:
    lines = []
    current_file = ""
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current_file = (
                line.removeprefix(_NEW_FILE_PREFIX) if line.startswith(_NEW_FILE_PREFIX) else ""
            )
        elif current_file and is_test_file(current_file) and not line.startswith("---"):
            lines.append((current_file, line))
    return lines


def scan_diff(diff: str) -> tuple[list[Finding], AssertionBalance]:
    """Return skip-marker findings and the assertion balance of a `-U0` diff."""
    findings = []
    added = removed = 0
    for path, line in _test_file_lines(diff):
        if line.startswith("+"):
            added += len(_ASSERTION.findall(line))
            if _SKIP_MARKER.search(line):
                findings.append(
                    Finding(
                        Level.FAIL,
                        RULE,
                        path,
                        f"skip or focus marker added: {line[1:].strip()[:100]}",
                    )
                )
        elif line.startswith("-"):
            removed += len(_ASSERTION.findall(line))
    return findings, AssertionBalance(added, removed)


def check(base: str, head: str, repository: Path) -> list[Finding]:
    """Return failures for deleted test files, added skip markers and fewer assertions."""
    findings = [
        Finding(Level.FAIL, RULE, path, "test file deleted")
        for status, path in diff_status(base, head, repository)
        if status == "D" and is_test_file(path)
    ]
    skip_findings, balance = scan_diff(diff_text(base, head, repository))
    findings += skip_findings
    if balance.removed > balance.added:
        findings.append(
            Finding(
                Level.FAIL,
                RULE,
                f"{base}...{head}",
                f"assertions in test files fell by {balance.removed - balance.added} "
                f"({balance.removed} removed, {balance.added} added)",
            )
        )
    return findings
