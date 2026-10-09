"""PRC-21: relative Markdown links and `§` section references resolve.

Text inside fenced code blocks and inline code spans is an example, not a link,
so it is removed before links, references and headings are read.
"""

import re
from pathlib import Path

from dev_process_tools.findings import Finding, Level

__all__ = ["RULE", "check_tree", "section_numbers", "without_code"]

RULE = "PRC-21"
_SKIPPED_DIRECTORIES = frozenset(
    {".git", "node_modules", ".worktrees", ".venv", ".dev-process-tools"}
)
_RELATIVE_LINK = re.compile(r"\]\(([^)#<>\s]+)(?:#[^)]*)?\)")
_SECTION_REFERENCE = re.compile(r"\]\(([^)#\s]+\.md)\)\s*§\s*(\d+(?:\.\d+)?)")
_NUMBERED_HEADING = re.compile(r"^#+\s+(\d+(?:\.\d+)?)\.?\s", re.MULTILINE)
_EXTERNAL_PREFIXES = ("http://", "https://", "mailto:")
_FENCE = re.compile(r"^\s*(```|~~~)")
_INLINE_CODE = re.compile(r"(`+)(?:(?!\1).)+?\1")


def without_code(markdown: str) -> str:
    """Return `markdown` with fenced code blocks and inline code spans blanked out.

    Line count is kept, so line numbers stay valid.
    """
    lines = []
    in_fence = False
    for line in markdown.splitlines():
        if _FENCE.match(line):
            in_fence = not in_fence
            lines.append("")
        elif in_fence:
            lines.append("")
        else:
            lines.append(_INLINE_CODE.sub("", line))
    return "\n".join(lines)


def section_numbers(markdown: str) -> set[str]:
    """Return the section numbers of the numbered headings in `markdown`, outside code."""
    return set(_NUMBERED_HEADING.findall(without_code(markdown)))


def _link_findings(document: Path, root: Path, text: str) -> list[Finding]:
    location = document.relative_to(root).as_posix()
    return [
        Finding(Level.FAIL, RULE, location, f"broken link: {target}")
        for target in _RELATIVE_LINK.findall(text)
        if not target.startswith(_EXTERNAL_PREFIXES) and not (document.parent / target).exists()
    ]


def _section_findings(document: Path, root: Path, text: str) -> list[Finding]:
    findings = []
    for target, section in _SECTION_REFERENCE.findall(text):
        target_path = document.parent / target
        if target_path.exists() and section not in section_numbers(
            target_path.read_text(encoding="utf-8")
        ):
            location = document.relative_to(root).as_posix()
            findings.append(
                Finding(Level.FAIL, RULE, location, f"no section {section} in {target}")
            )
    return findings


def check_tree(root: Path) -> list[Finding]:
    """Return a failure for every broken relative link or section reference under `root`."""
    findings = []
    for document in sorted(root.rglob("*.md")):
        if _SKIPPED_DIRECTORIES.intersection(document.relative_to(root).parts):
            continue
        text = without_code(document.read_text(encoding="utf-8"))
        findings += _link_findings(document, root, text) + _section_findings(document, root, text)
    return findings
