"""PRC-20: no AI attribution in commit messages or pull-request text."""

import re
from pathlib import Path

from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import commit_messages

__all__ = ["RULE", "check_commits", "check_text"]

RULE = "PRC-20"
_AI_NAMES = "claude|anthropic|gpt|openai|chatgpt|copilot|gemini|codex|cursor|devin"
_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        rf"^\s*co-authored-by:.*\b({_AI_NAMES}|bot)\b",
        r"^\s*co-authored-by:.*noreply@(anthropic|openai)\.com",
        rf"generated (with|by) .*\b({_AI_NAMES}|ai)\b",
        rf"\b(written|created|authored) (with|by) (an )?(ai|{_AI_NAMES})\b",
        "\U0001f916",
        r"claude\.com/claude-code|chatgpt\.com|copilot\.github\.com",
    )
)


def _attribution_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if not line.lstrip().startswith("#") and any(p.search(line) for p in _PATTERNS)
    ]


def check_text(text: str, source: str) -> list[Finding]:
    """Return a failure for every line of `text` that attributes work to an AI.

    Lines starting with `#` are git comment lines and are ignored.
    """
    return [
        Finding(Level.FAIL, RULE, source, f"AI attribution: {line}")
        for line in _attribution_lines(text)
    ]


def check_commits(revision_range: str, repository: Path) -> list[Finding]:
    """Return a failure for every attribution line in the commits of `revision_range`."""
    findings = []
    for sha, message in commit_messages(revision_range, repository):
        findings += check_text(message, sha[:10])
    return findings
