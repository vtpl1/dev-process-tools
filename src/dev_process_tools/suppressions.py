"""GEN-7 and coding-guidelines §6: lint exceptions are registered, complete and unexpired."""

import datetime
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from dev_process_tools.findings import Finding, Level

__all__ = [
    "REGISTER",
    "REQUIRED_FIELDS",
    "RULE",
    "Suppression",
    "check",
    "expired_entries",
    "parse_suppressions",
    "unregistered_ruff_ignores",
]

RULE = "GEN-7"
REGISTER = "lint-suppressions.yaml"
REQUIRED_FIELDS = ("path", "linter", "owner", "reason", "expires")
_ENTRY_START = re.compile(r"^-\s+(\w+):\s*(.*)$")
_ENTRY_FIELD = re.compile(r"^\s+(\w+):\s*(.*)$")


@dataclass(frozen=True, slots=True)
class Suppression:
    """One entry of `lint-suppressions.yaml`, with the line it starts on."""

    line: int
    fields: dict[str, str]


def _unquote(value: str) -> str:
    return value.strip().strip("\"'")


def parse_suppressions(text: str) -> list[Suppression]:
    """Parse the flat list-of-mappings form used by `lint-suppressions.yaml`."""
    entries: list[Suppression] = []
    for number, line in enumerate(text.splitlines(), start=1):
        start = _ENTRY_START.match(line)
        field = _ENTRY_FIELD.match(line)
        if start:
            entries.append(Suppression(number, {start.group(1): _unquote(start.group(2))}))
        elif field and entries:
            entries[-1].fields[field.group(1)] = _unquote(field.group(2))
    return entries


def _entry_findings(entry: Suppression, repository: Path, today: datetime.date) -> list[Finding]:
    location = f"lint-suppressions.yaml:{entry.line}"
    missing = [name for name in REQUIRED_FIELDS if not entry.fields.get(name)]
    if missing:
        return [Finding(Level.FAIL, RULE, location, f"missing {', '.join(missing)}")]
    findings = []
    if datetime.date.fromisoformat(entry.fields["expires"]) < today:
        findings.append(Finding(Level.FAIL, RULE, location, f"expired {entry.fields['expires']}"))
    if not (repository / entry.fields["path"]).exists():
        findings.append(
            Finding(Level.FAIL, RULE, location, f"unused: {entry.fields['path']} does not exist")
        )
    return findings


def expired_entries(text: str, today: datetime.date) -> list[str]:
    """Return `line N: expires D` for each entry of register `text` expired on `today`.

    An entry whose expiry date is missing or not an ISO date counts as expired.
    """
    expired = []
    for entry in parse_suppressions(text):
        expires = entry.fields.get("expires", "")
        try:
            current = datetime.date.fromisoformat(expires) >= today
        except ValueError:
            current = False
        if not current:
            expired.append(f"line {entry.line}: expires {expires!r}")
    return expired


def _per_file_ignores(ruff_config: str) -> set[tuple[str, str]]:
    table = tomllib.loads(ruff_config).get("lint", {}).get("per-file-ignores", {})
    return {(path, rule) for path, rules in table.items() for rule in rules}


def unregistered_ruff_ignores(
    project_config: str, baseline_config: str, entries: list[Suppression]
) -> list[str]:
    """Return `path: rule` for each project per-file ignore that loosens the baseline.

    An ignore the baseline already has is not a loosening. Any other ignore needs a
    suppression entry with the same path and `linter: ruff <rule>`.
    """
    registered = {(entry.fields.get("path"), entry.fields.get("linter")) for entry in entries}
    loosening = _per_file_ignores(project_config) - _per_file_ignores(baseline_config)
    return [
        f"{path}: {rule}"
        for path, rule in sorted(loosening)
        if (path, f"ruff {rule}") not in registered
    ]


def _ruff_findings(repository: Path, entries: list[Suppression]) -> list[Finding]:
    project_path = repository / "ruff.toml"
    if not project_path.exists():
        return []
    project_config = project_path.read_text(encoding="utf-8")
    baseline_name = tomllib.loads(project_config).get("extend")
    baseline_path = repository / baseline_name if baseline_name else None
    baseline_config = (
        baseline_path.read_text(encoding="utf-8")
        if baseline_path and baseline_path.exists()
        else ""
    )
    return [
        Finding(Level.FAIL, RULE, "ruff.toml", f"per-file ignore not in the register: {ignore}")
        for ignore in unregistered_ruff_ignores(project_config, baseline_config, entries)
    ]


def check(repository: Path, today: datetime.date) -> list[Finding]:
    """Return failures for incomplete, expired or unused entries and unregistered ruff ignores."""
    register = repository / REGISTER
    entries = parse_suppressions(register.read_text(encoding="utf-8")) if register.exists() else []
    findings = []
    for entry in entries:
        findings += _entry_findings(entry, repository, today)
    return findings + _ruff_findings(repository, entries)
