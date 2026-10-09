"""PRC-21: document size limits (software-development-guidelines, document-size-limits.md)."""

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath

from dev_process_tools.findings import Finding, Level

__all__ = [
    "FILE_LIMITS",
    "ITEM_LIMITS",
    "REQUIREMENT_ROW_LIMIT",
    "RULE",
    "TOKENS_PER_WORD",
    "FileLimit",
    "ItemLimit",
    "Tier",
    "check_text",
    "check_tree",
    "prose_words",
    "size_report",
]

RULE = "PRC-21"
TOKENS_PER_WORD = 1.4
REQUIREMENT_ROW_LIMIT = 60
_PROSE_CELL_MIN_WORDS = 8
_EXPLANATION_LINES = 5
_SKIPPED_DIRECTORIES = frozenset(
    {".git", "node_modules", ".worktrees", "templates", ".venv", ".dev-process-tools"}
)
_EXPLAINED = re.compile(r"Over \d[\d,]* words:")
_REQUIREMENT_ROW = re.compile(r"^\|\s*(FR-[A-Z]+-\d+|NFR-[A-Z]+-\d+|R-\d+)\s*\|")
_WORD = re.compile(r"[A-Za-z0-9][\w'\u2019.-]*")


class Tier(StrEnum):
    """Process tier of the repository being checked."""

    LITE = "lite"
    FULL = "full"


@dataclass(frozen=True, slots=True)
class FileLimit:
    """Soft and hard word limits for files matching `glob`."""

    glob: str
    soft: int
    hard: int
    fail_on_soft_in: frozenset[Tier] = frozenset()


@dataclass(frozen=True, slots=True)
class ItemLimit:
    """Word limit for one kind of text, matched by a regex on the relative path."""

    path_pattern: str
    limit: int


FILE_LIMITS = (
    FileLimit("AGENTS.md", 600, 800, frozenset({Tier.LITE, Tier.FULL})),
    FileLimit("*operating-rules.md", 1500, 2000, frozenset({Tier.FULL})),
    FileLimit("INDEX.md", int(15000 / TOKENS_PER_WORD), int(20000 / TOKENS_PER_WORD)),
    FileLimit("requirements/*.md", 5000, 8000),
    FileLimit("*.md", 5000, 10000),
)
ITEM_LIMITS = (
    ItemLimit(r"(^|/)briefs?/|task-brief", 400),
    ItemLimit(r"(^|/)ADR-\d", 600),
    ItemLimit(r"design[-_]note", 2500),
    ItemLimit(r"one-pager", 1200),
)


def _table_prose_words(line: str) -> int:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    return sum(len(cell.split()) for cell in cells if len(cell.split()) >= _PROSE_CELL_MIN_WORDS)


def prose_words(text: str) -> int:
    """Count words of prose: code blocks are skipped; in tables only prose-length cells count."""
    words = 0
    in_code_block = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_code_block = not in_code_block
        elif in_code_block:
            continue
        elif line.lstrip().startswith("|"):
            words += _table_prose_words(line)
        else:
            words += len(_WORD.findall(line))
    return words


def _is_explained(text: str) -> bool:
    return _EXPLAINED.search("\n".join(text.splitlines()[:_EXPLANATION_LINES])) is not None


def _file_limit_for(relative_path: str) -> FileLimit:
    path = PurePosixPath(relative_path)
    return next(limit for limit in FILE_LIMITS if path.match(limit.glob))


def _over_limit(message: str, location: str, *, explained: bool, fails: bool) -> Finding:
    if explained:
        return Finding(Level.EXPLAINED, RULE, location, message)
    return Finding(Level.FAIL if fails else Level.WARN, RULE, location, message)


def _file_findings(relative_path: str, words: int, *, explained: bool, tier: Tier) -> list[Finding]:
    limit = _file_limit_for(relative_path)
    if words > limit.hard:
        return [
            Finding(
                Level.FAIL,
                RULE,
                relative_path,
                f"{words} words > hard limit {limit.hard}; split the file",
            )
        ]
    if words > limit.soft:
        message = f"{words} words > soft limit {limit.soft}"
        return [
            _over_limit(
                message, relative_path, explained=explained, fails=tier in limit.fail_on_soft_in
            )
        ]
    return []


def _item_findings(relative_path: str, words: int, *, explained: bool) -> list[Finding]:
    return [
        _over_limit(
            f"{words} words > item limit {item.limit}",
            relative_path,
            explained=explained,
            fails=False,
        )
        for item in ITEM_LIMITS
        if re.search(item.path_pattern, relative_path, re.IGNORECASE) and words > item.limit
    ]


def _requirement_row_findings(relative_path: str, text: str) -> list[Finding]:
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        row = _REQUIREMENT_ROW.match(line)
        if row is None:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        statement = cells[1] if len(cells) > 1 else ""
        if len(statement.split()) > REQUIREMENT_ROW_LIMIT:
            message = f"{row.group(1)} has {len(statement.split())} words > {REQUIREMENT_ROW_LIMIT}"
            location = f"{relative_path}:{number}"
            findings.append(
                _over_limit(
                    message, location, explained=bool(_EXPLAINED.search(statement)), fails=True
                )
            )
    return findings


def check_text(relative_path: str, text: str, tier: Tier) -> list[Finding]:
    """Return the size findings for one Markdown document."""
    words = prose_words(text)
    explained = _is_explained(text)
    return [
        *_file_findings(relative_path, words, explained=explained, tier=tier),
        *_item_findings(relative_path, words, explained=explained),
        *_requirement_row_findings(relative_path, text),
    ]


def _markdown_files(root: Path) -> list[Path]:
    return [
        path
        for path in sorted(root.rglob("*.md"))
        if not _SKIPPED_DIRECTORIES.intersection(path.relative_to(root).parts)
    ]


def check_tree(root: Path, tier: Tier) -> list[Finding]:
    """Return the size findings for every Markdown file under `root`."""
    findings = []
    for path in _markdown_files(root):
        findings += check_text(
            path.relative_to(root).as_posix(), path.read_text(encoding="utf-8"), tier
        )
    return findings


def size_report(root: Path) -> list[Finding]:
    """Return one INFO finding per Markdown file with words and estimated tokens, largest first."""
    sizes = [
        (prose_words(path.read_text(encoding="utf-8")), path.relative_to(root).as_posix())
        for path in _markdown_files(root)
    ]
    return [
        Finding(
            Level.INFO,
            RULE,
            relative_path,
            f"{words} words, ~{int(words * TOKENS_PER_WORD)} tokens",
        )
        for words, relative_path in sorted(sizes, reverse=True)
    ]
