"""`ci`: every process check of a pull request in one command, the same locally and in CI.

The reusable workflow `process-checks.yml` calls this command, so a local run and a CI run
execute the same steps with the same skip rules.
"""

import datetime
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from dev_process_tools import attribution, brief_paths, links, size, suppressions, weakening
from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import merged_worktree, resolve_commit

__all__ = [
    "APPROVED_TEST_CHANGE_REASON",
    "BRIEF_PATHS",
    "COMMIT_ATTRIBUTION",
    "LINKS",
    "PR_TEXT_ATTRIBUTION",
    "RULE",
    "STEPS",
    "SUPPRESSIONS",
    "TEST_WEAKENING",
    "CiOptions",
    "CiReport",
    "StepResult",
    "document_size_name",
    "no_brief_reason",
    "report",
    "run",
    "step_names",
    "task_id",
]

RULE = "CI"
_TASK_ID = re.compile(r"^[a-z]+/([A-Z]+[0-9]*-[0-9]+)-")

COMMIT_ATTRIBUTION = "No AI attribution in commits"
PR_TEXT_ATTRIBUTION = "No AI attribution in PR text"
BRIEF_PATHS = "Changes inside the brief's allowed paths"
TEST_WEAKENING = "No weakened tests"
LINKS = "Links and section references"
SUPPRESSIONS = "Lint exceptions registered and unexpired"
APPROVED_TEST_CHANGE_REASON = "test change approved by a human"


@dataclass(frozen=True, slots=True)
class CiOptions:
    """What to check and how; mirrors the inputs of `process-checks.yml`."""

    base: str
    head: str = "HEAD"
    head_ref: str = ""
    pr_text: Path | None = None
    tier: size.Tier = size.Tier.FULL
    docs_root: str = "."
    brief_dir: str = "docs/briefs"
    skip_test_weakening: bool = False
    today: datetime.date = datetime.date.min


@dataclass(frozen=True, slots=True)
class StepResult:
    """Outcome of one step: its findings, or why it was skipped."""

    name: str
    rule: str
    findings: list[Finding]
    skipped: str = ""


@dataclass(frozen=True, slots=True)
class CiReport:
    """A whole run: the commits checked, every finding, and each step's verdict."""

    base: str
    head: str
    findings: list[Finding]
    options: CiOptions
    verdicts: list[tuple[str, str, str]]
    """(step name, PASS, FAIL or SKIP, the skip reason or an empty string), in run order."""


type Step = Callable[[Path, CiOptions, str], StepResult]


def task_id(head_ref: str) -> str:
    """Return the task ID of a branch named `<prefix>/<task-id>-<slug>`, or an empty string."""
    match = _TASK_ID.match(head_ref)
    return match.group(1) if match else ""


def document_size_name(tier: size.Tier) -> str:
    """Return the name of the document size step for `tier`."""
    return f"Document size, tier {tier}"


def step_names(tier: size.Tier) -> list[str]:
    """Return the name of every step `ci` runs for `tier`, in run order."""
    return [
        COMMIT_ATTRIBUTION,
        PR_TEXT_ATTRIBUTION,
        BRIEF_PATHS,
        TEST_WEAKENING,
        document_size_name(tier),
        LINKS,
        SUPPRESSIONS,
    ]


def no_brief_reason(head_ref: str) -> str:
    """Return the skip reason of the brief-paths step when `head_ref` has no task brief."""
    return f"no brief for branch {head_ref!r}"


def _commit_attribution(root: Path, options: CiOptions, base: str) -> StepResult:
    findings = attribution.check_commits(f"{base}..HEAD", root)
    return StepResult(COMMIT_ATTRIBUTION, attribution.RULE, findings)


def _text_attribution(root: Path, options: CiOptions, base: str) -> StepResult:
    name = PR_TEXT_ATTRIBUTION
    if options.pr_text is None:
        return StepResult(name, attribution.RULE, [], "no PR text given")
    text = options.pr_text.read_text(encoding="utf-8")
    return StepResult(name, attribution.RULE, attribution.check_text(text, "PR text"))


def _brief_paths(root: Path, options: CiOptions, base: str) -> StepResult:
    name = BRIEF_PATHS
    brief = root / options.brief_dir / f"{task_id(options.head_ref)}.md"
    if not task_id(options.head_ref) or not brief.is_file():
        return StepResult(name, brief_paths.RULE, [], no_brief_reason(options.head_ref))
    return StepResult(name, brief_paths.RULE, brief_paths.check(brief, base, "HEAD", root))


def _test_weakening(root: Path, options: CiOptions, base: str) -> StepResult:
    name = TEST_WEAKENING
    if options.skip_test_weakening:
        return StepResult(name, weakening.RULE, [], APPROVED_TEST_CHANGE_REASON)
    return StepResult(name, weakening.RULE, weakening.check(base, "HEAD", root))


def _document_size(root: Path, options: CiOptions, base: str) -> StepResult:
    findings = size.check_tree(root / options.docs_root, options.tier)
    failures = [finding for finding in findings if finding.level is Level.FAIL]
    return StepResult(document_size_name(options.tier), size.RULE, failures)


def _links(root: Path, options: CiOptions, base: str) -> StepResult:
    findings = links.check_tree(root / options.docs_root)
    return StepResult(LINKS, links.RULE, findings)


def _suppressions(root: Path, options: CiOptions, base: str) -> StepResult:
    findings = suppressions.check(root, options.today)
    return StepResult(SUPPRESSIONS, suppressions.RULE, findings)


STEPS: tuple[Step, ...] = (
    _commit_attribution,
    _text_attribution,
    _brief_paths,
    _test_weakening,
    _document_size,
    _links,
    _suppressions,
)


def _verdict(result: StepResult) -> str:
    if result.skipped:
        return "SKIP"
    return "FAIL" if any(f.level is Level.FAIL for f in result.findings) else "PASS"


def _summary(result: StepResult) -> list[Finding]:
    verdict = _verdict(result)
    if result.skipped:
        return [
            Finding(Level.INFO, result.rule, "ci", f"{verdict} {result.name}: {result.skipped}")
        ]
    return [*result.findings, Finding(Level.INFO, result.rule, "ci", f"{verdict} {result.name}")]


def _run_steps(root: Path, options: CiOptions, base: str, head: str) -> CiReport:
    checked = resolve_commit("HEAD", root)
    header = Finding(Level.INFO, RULE, "ci", f"checked {checked} against base {base}")
    findings = [header]
    verdicts = []
    for step in STEPS:
        result = step(root, options, base)
        findings += _summary(result)
        verdicts.append((result.name, _verdict(result), result.skipped))
    return CiReport(base, head, findings, options, verdicts)


def report(repository: Path, options: CiOptions, *, merge: bool) -> CiReport:
    """Run every step and return the commits checked, all findings and each step's verdict.

    With `merge`, the steps run on a temporary merge of `options.head` into `options.base`,
    as a pull-request CI run does; otherwise they run on `repository` as it is, and the
    head is its `HEAD`.
    """
    base = resolve_commit(options.base, repository)
    if not merge:
        return _run_steps(repository, options, base, resolve_commit("HEAD", repository))
    head = resolve_commit(options.head, repository)
    with merged_worktree(repository, base, head) as worktree:
        return _run_steps(worktree, options, base, head)


def run(repository: Path, options: CiOptions, *, merge: bool) -> list[Finding]:
    """Run every step and return all findings plus one INFO line per step (see `report`)."""
    return report(repository, options, merge=merge).findings
