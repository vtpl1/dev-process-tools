import datetime
import tempfile
import unittest
from pathlib import Path

from dev_process_tools import ci, size
from dev_process_tools.findings import Finding, Level
from tests.git_fixture import GitFixture

TODAY = datetime.date(2026, 10, 10)
BRIEF = "| Field | Value |\n|---|---|\n| Allowed paths | `docs/guide.md` |\n"


def _verdicts(findings: list[Finding]) -> list[str]:
    return [
        finding.message.split(":")[0]
        for finding in findings
        if finding.location == "ci" and finding.rule != ci.RULE
    ]


def _repository_with_pr(repository: GitFixture, message: str, branch: str) -> None:
    repository.write("README.md", "# Project\n\nSee [guide](docs/guide.md).\n")
    repository.write("docs/guide.md", "# Guide\n")
    repository.commit("Initial")
    repository.git("switch", "-q", "-c", branch)
    repository.write("docs/guide.md", "# Guide\n\n## 1. Start\n")
    repository.commit(message)
    repository.git("switch", "-q", "main")


class TaskIdTest(unittest.TestCase):
    def test_reads_the_task_id_from_the_branch_name(self) -> None:
        self.assertEqual(ci.task_id("docs/WS2-014-retry-policy"), "WS2-014")
        self.assertEqual(ci.task_id("impl/T-001-alarms"), "T-001")

    def test_branch_without_task_id_gives_empty(self) -> None:
        self.assertEqual(ci.task_id("ci/dev-process-tools-v0.1.1"), "")


class RunTest(unittest.TestCase):
    def test_clean_pull_request_passes_every_step(self) -> None:
        with GitFixture() as repository:
            _repository_with_pr(repository, "Add start section", "docs/T-001-start")
            options = ci.CiOptions(
                base="main", head="docs/T-001-start", head_ref="docs/T-001-start", today=TODAY
            )
            findings = ci.run(repository.root, options, merge=True)
        self.assertNotIn(Level.FAIL, [finding.level for finding in findings])
        self.assertEqual(
            _verdicts(findings),
            [
                "PASS No AI attribution in commits",
                "SKIP No AI attribution in PR text",
                "SKIP Changes inside the brief's allowed paths",
                "PASS No weakened tests",
                "PASS Document size, tier full",
                "PASS Links and section references",
                "PASS Lint exceptions registered and unexpired",
            ],
        )

    def test_step_names_are_the_steps_run(self) -> None:
        for tier in size.Tier:
            with self.subTest(tier=tier), GitFixture() as repository:
                _repository_with_pr(repository, "Add start section", "docs/T-006-start")
                options = ci.CiOptions(base="main", head="docs/T-006-start", tier=tier, today=TODAY)
                report = ci.report(repository.root, options, merge=True)
                names = [name for name, _verdict, _reason in report.verdicts]
                self.assertEqual(names, ci.step_names(tier))

    def test_attribution_in_a_pr_commit_fails(self) -> None:
        with GitFixture() as repository:
            _repository_with_pr(
                repository,
                "Add start\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
                "docs/T-002-x",
            )
            options = ci.CiOptions(base="main", head="docs/T-002-x", today=TODAY)
            findings = ci.run(repository.root, options, merge=True)
        self.assertIn("FAIL No AI attribution in commits", _verdicts(findings))

    def test_brief_is_enforced_when_the_branch_names_one(self) -> None:
        with GitFixture() as repository:
            repository.write("docs/briefs/T-003.md", BRIEF.replace("docs/guide.md", "src/x.py"))
            _repository_with_pr(repository, "Add start section", "docs/T-003-start")
            options = ci.CiOptions(
                base="main", head="docs/T-003-start", head_ref="docs/T-003-start", today=TODAY
            )
            findings = ci.run(repository.root, options, merge=True)
        self.assertIn("FAIL Changes inside the brief's allowed paths", _verdicts(findings))

    def test_pr_text_and_human_skip_label_are_honoured(self) -> None:
        with GitFixture() as repository, tempfile.TemporaryDirectory() as directory:
            _repository_with_pr(repository, "Add start section", "docs/T-004-start")
            pr_text = Path(directory) / "pr.txt"
            pr_text.write_text("Add start\n\nGenerated with ChatGPT\n", encoding="utf-8")
            options = ci.CiOptions(
                base="main",
                head="docs/T-004-start",
                pr_text=pr_text,
                skip_test_weakening=True,
                today=TODAY,
            )
            verdicts = _verdicts(ci.run(repository.root, options, merge=True))
        self.assertIn("FAIL No AI attribution in PR text", verdicts)
        self.assertIn("SKIP No weakened tests", verdicts)

    def test_merge_worktree_is_removed_afterwards(self) -> None:
        with GitFixture() as repository:
            _repository_with_pr(repository, "Add start section", "docs/T-005-start")
            ci.run(
                repository.root,
                ci.CiOptions(base="main", head="docs/T-005-start", today=TODAY),
                merge=True,
            )
            worktrees = repository.git("worktree", "list", "--porcelain").count("worktree ")
        self.assertEqual(worktrees, 1)

    def test_without_merge_checks_the_repository_as_it_is(self) -> None:
        with GitFixture() as repository:
            _repository_with_pr(repository, "Add start section", "docs/T-006-start")
            repository.git("switch", "-q", "docs/T-006-start")
            findings = ci.run(repository.root, ci.CiOptions(base="main", today=TODAY), merge=False)
        self.assertNotIn(Level.FAIL, [finding.level for finding in findings])


if __name__ == "__main__":
    unittest.main()
