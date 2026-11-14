import contextlib
import io
import json
import unittest
from pathlib import Path
from unittest import mock

from dev_process_tools import attest, ci, merge_gate, size
from dev_process_tools.__main__ import main
from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import resolve_commit
from dev_process_tools.github import GhCli, MergeState, PullRequest, Review
from tests.git_fixture import GitFixture
from tests.test_attest import ALLOWED_SIGNERS, NOW, PR_TEXT, SIGNER, TODAY, FakeGitHub, Keys

BRANCH = "impl/T-002-gate"
AUTHOR = "agent-bot"
VERIFIER = "verifier-bot"
CODEOWNERS = "* @alice\n/docs/ @org/docs\n"
MERGE_BRIEF = (
    "| Field | Value |\n|---|---|\n| Allowed paths | `docs/` |\n"
    "| Commit authority | commit and open PR; merge agent merges after human approval |\n"
)


class FakeMergeGitHub(FakeGitHub):
    """An in-memory GitHub that also answers the merge gate's questions and records merges."""

    def __init__(self, pull_request: PullRequest) -> None:
        super().__init__(pull_request)
        self.author = AUTHOR
        self.mergeable = "MERGEABLE"
        self.submitted: list[Review] = []
        self.teams: dict[tuple[str, str], list[str]] = {("org", "docs"): [SIGNER]}
        self.merged: list[tuple[int, str, str]] = []

    def merge_state(self, number: int) -> MergeState:
        return MergeState(self.author, self.mergeable)

    def reviews(self, number: int) -> list[Review]:
        return list(self.submitted)

    def team_members(self, organisation: str, team: str) -> list[str]:
        return self.teams.get((organisation, team), [])

    def merge(self, number: int, head_sha: str, body: str) -> None:
        self.merged.append((number, head_sha, body))

    def approve(self, login: str = SIGNER, commit: str = "") -> None:
        """Add an approving review by `login` of `commit` (default the head)."""
        self.submitted.append(Review(login, "APPROVED", commit or self.pr.head_sha))

    def verifier_report(self, verdict: str = "Pass", head: str = "") -> None:
        """Post a verification report naming `head` (default the current head)."""
        sha = head or self.pr.head_sha
        self.post_as(VERIFIER, f"**Verdict:** {verdict}\n\n| Head commit verified | {sha} |\n")


def _repository(
    repository: GitFixture,
    allowed_signers: str,
    brief: str = MERGE_BRIEF,
    branch: str = BRANCH,
) -> None:
    """Commit the signers, code owners and brief on main, then branch the PR from it."""
    repository.write("README.md", "# Project\n")
    repository.write(ALLOWED_SIGNERS, allowed_signers)
    repository.write(".github/CODEOWNERS", CODEOWNERS)
    if brief:
        repository.write("docs/briefs/T-002.md", brief)
    repository.commit("Initial")
    repository.git("switch", "-q", "-c", branch)
    repository.write("docs/guide.md", "# Guide\n")
    repository.commit("Add guide")
    repository.git("switch", "-q", "main")


def _current(repository: GitFixture, branch: str = BRANCH) -> PullRequest:
    base = resolve_commit("main", repository.root)
    head = resolve_commit(branch, repository.root)
    return PullRequest(7, "main", base, head, branch, PR_TEXT, ())


def _attest(repository: GitFixture, github: FakeMergeGitHub, key: str) -> None:
    request = attest.AttestRequest(7, key, "", NOW)
    flags = ci.CiOptions(base="main", head=github.pr.head_ref, today=TODAY)
    with attest.pr_options(github.pr, flags) as options:
        report = ci.report(repository.root, options, merge=True)
        attest.attest(report, request, github, repository.root)


def _ready(repository: GitFixture, keys: Keys, branch: str = BRANCH) -> FakeMergeGitHub:
    """Return a PR that passes every check: attested, approved by alice, verified."""
    key = keys.generate("alice")
    _repository(repository, keys.allowed_signers({SIGNER: key}), branch=branch)
    github = FakeMergeGitHub(_current(repository, branch))
    _attest(repository, github, key)
    github.approve()
    github.verifier_report()
    return github


def _gate(repository: GitFixture, github: FakeMergeGitHub, *, merge: bool = False) -> list[Finding]:
    verify = attest.VerifyRequest(7, ALLOWED_SIGNERS, size.Tier.FULL, today=TODAY)
    return merge_gate.check(merge_gate.GateRequest(verify, merge=merge), github, repository.root)


def _failures(findings: list[Finding]) -> list[str]:
    return [finding.message for finding in findings if finding.level is Level.FAIL]


def _failed_checks(findings: list[Finding]) -> list[str]:
    return [message.split(":", 1)[0] for message in _failures(findings)]


class MergeGatePassTest(unittest.TestCase):
    def test_every_check_passes_and_nothing_is_merged_without_merge(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            findings = _gate(repository, github)
        self.assertEqual(_failures(findings), [])
        self.assertTrue(all(finding.rule == merge_gate.RULE for finding in findings))
        passed = [finding.message for finding in findings[:6]]
        self.assertEqual(
            passed,
            [
                f"{name}: pass"
                for name in (
                    merge_gate.HUMAN_APPROVAL,
                    merge_gate.CODE_OWNERS,
                    merge_gate.ATTESTATION,
                    merge_gate.VERIFIER,
                    merge_gate.UP_TO_DATE,
                    merge_gate.BRIEF,
                )
            ],
        )
        self.assertIn("not merged (no --merge)", findings[-1].message)
        self.assertEqual(github.merged, [])

    def test_merge_merges_the_head_naming_approver_and_attestation(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            findings = _gate(repository, github, merge=True)
        attestation_url = github.posted[0].url
        body = f"Approved-by: {SIGNER}\nAttestation: {attestation_url}"
        self.assertEqual(_failures(findings), [])
        self.assertEqual(github.merged, [(7, github.pr.head_sha, body)])
        self.assertIn("merged head", findings[-1].message)

    def test_pass_with_minor_findings_counts(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.verifier_report("Pass with minor findings")
            findings = _gate(repository, github)
        self.assertEqual(_failures(findings), [])


class HumanApprovalTest(unittest.TestCase):
    def _approval_failure(self, change: str) -> list[str]:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.submitted.clear()
            if change == "old commit":
                github.approve(commit=resolve_commit("main", repository.root))
            elif change == "author":
                github.author = SIGNER
                github.approve()
            elif change == "not a signer":
                github.approve("mallory")
                github.teams[("org", "docs")] = ["mallory"]
            elif change == "changes requested after":
                github.approve()
                github.submitted.append(Review(SIGNER, "CHANGES_REQUESTED", github.pr.head_sha))
            findings = _gate(repository, github, merge=True)
        self.assertEqual(github.merged, [])
        return [m for m in _failures(findings) if m.startswith(merge_gate.HUMAN_APPROVAL)]

    def test_no_approval_fails(self) -> None:
        failures = self._approval_failure("none")
        self.assertEqual(len(failures), 1)
        self.assertIn("no human approved head", failures[0])

    def test_approval_of_an_old_commit_fails(self) -> None:
        failures = self._approval_failure("old commit")
        self.assertIn("not the head", failures[0])

    def test_approval_by_the_pr_author_fails(self) -> None:
        failures = self._approval_failure("author")
        self.assertIn("alice (is the PR author)", failures[0])

    def test_approval_by_a_login_not_in_allowed_signers_fails(self) -> None:
        failures = self._approval_failure("not a signer")
        self.assertIn("mallory (is not in the allowed signers file)", failures[0])

    def test_newest_review_decides(self) -> None:
        failures = self._approval_failure("changes requested after")
        self.assertIn("newest review is CHANGES_REQUESTED", failures[0])

    def test_wildcard_principal_makes_no_one_human(self) -> None:
        text = "alice,* ssh-ed25519 AAAA\n# bob ssh-ed25519 AAAA\n\ncarol,dave ssh-ed25519 AAAA\n"
        self.assertEqual(merge_gate.human_logins(text), {"alice", "carol", "dave"})


class CodeOwnersTest(unittest.TestCase):
    def test_team_owner_who_did_not_approve_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.teams[("org", "docs")] = ["carol"]
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.CODE_OWNERS])
        self.assertIn("docs/guide.md (@org/docs)", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_last_matching_rule_wins(self) -> None:
        text = "* @alice\n/docs/ @org/docs\n*.md @bob\ndocs/* @carol # direct only\n"
        self.assertEqual(merge_gate.code_owners(text, "docs/guide.md"), ("@carol",))
        self.assertEqual(merge_gate.code_owners(text, "docs/a/b.md"), ("@bob",))
        self.assertEqual(merge_gate.code_owners(text, "docs/a/b.txt"), ("@org/docs",))
        self.assertEqual(merge_gate.code_owners(text, "src/x.py"), ("@alice",))
        self.assertIsNone(merge_gate.code_owners("/src/ @a\n", "docs/x.md"))

    def test_patterns_follow_gitignore_anchoring(self) -> None:
        cases = {
            ("apps/", "x/apps/y.py"): True,
            ("/apps/", "x/apps/y.py"): False,
            ("**/logs", "a/b/logs/z.txt"): True,
            ("docs/**", "docs/a/b.md"): True,
            ("/build/logs/", "build/logs/x"): True,
            ("*.js", "a/b.js"): True,
            ("*.js", "a/b.jsx"): False,
        }
        for (pattern, path), owned in cases.items():
            with self.subTest(pattern=pattern, path=path):
                result = merge_gate.code_owners(f"{pattern} @o\n", path)
                self.assertEqual(result is not None, owned)


class AttestationCheckTest(unittest.TestCase):
    def test_missing_attestation_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.posted = [c for c in github.posted if c.author == VERIFIER]
            findings = _gate(repository, github, merge=True)
        self.assertIn(merge_gate.ATTESTATION, _failed_checks(findings))
        self.assertEqual(github.merged, [])


class VerifierTest(unittest.TestCase):
    def _verifier_failures(self, verdict: str, *, old_head: bool = False) -> list[str]:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.posted = [c for c in github.posted if c.author != VERIFIER]
            if verdict:
                head = resolve_commit("main", repository.root) if old_head else ""
                github.verifier_report(verdict, head)
            findings = _gate(repository, github, merge=True)
        self.assertEqual(github.merged, [])
        self.assertEqual(_failed_checks(findings), [merge_gate.VERIFIER])
        return _failures(findings)

    def test_no_report_fails(self) -> None:
        self.assertIn("no verification report names head", self._verifier_failures("")[0])

    def test_fail_verdict_fails(self) -> None:
        self.assertIn("records '**Verdict:** Fail'", self._verifier_failures("Fail")[0])

    def test_pass_for_another_commit_fails(self) -> None:
        failures = self._verifier_failures("Pass", old_head=True)
        self.assertIn("no verification report names head", failures[0])

    def test_newer_fail_overrides_an_earlier_pass(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.verifier_report("Fail")
            findings = _gate(repository, github)
        self.assertEqual(_failed_checks(findings), [merge_gate.VERIFIER])


class UpToDateTest(unittest.TestCase):
    def test_conflicting_pr_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.mergeable = "CONFLICTING"
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.UP_TO_DATE])
        self.assertIn("CONFLICTING", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_moved_base_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            repository.write("CHANGELOG.md", "# Changelog\n")
            repository.commit("Add changelog")
            github.pr = _current(repository)
            findings = _gate(repository, github, merge=True)
        up_to_date = [m for m in _failures(findings) if m.startswith(merge_gate.UP_TO_DATE)]
        self.assertEqual(len(up_to_date), 1)
        self.assertIn("is not the current base", up_to_date[0])
        self.assertEqual(github.merged, [])


class BriefTest(unittest.TestCase):
    def test_missing_brief_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, branch="impl/T-099-gate")
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.BRIEF])
        self.assertIn("docs/briefs/T-099.md is not in the base commit", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_brief_without_merge_authority_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            brief = MERGE_BRIEF.replace("merge agent merges after human approval", "never merge")
            _repository(repository, keys.allowed_signers({SIGNER: key}), brief=brief)
            github = FakeMergeGitHub(_current(repository))
            _attest(repository, github, key)
            github.approve()
            github.verifier_report()
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.BRIEF])
        self.assertIn("does not grant merge", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_merge_authority_added_by_the_pr_itself_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            brief = MERGE_BRIEF.replace("merge agent merges after human approval", "never merge")
            _repository(repository, keys.allowed_signers({SIGNER: key}), brief=brief)
            repository.git("switch", "-q", BRANCH)
            repository.write("docs/briefs/T-002.md", MERGE_BRIEF)
            repository.commit("Grant merge")
            repository.git("switch", "-q", "main")
            github = FakeMergeGitHub(_current(repository))
            _attest(repository, github, key)
            github.approve()
            github.verifier_report()
            findings = _gate(repository, github, merge=True)
        self.assertIn(merge_gate.BRIEF, _failed_checks(findings))
        self.assertEqual(github.merged, [])


class MergeGateCliTest(unittest.TestCase):
    def test_cli_exits_one_and_does_not_merge_on_a_failure(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.mergeable = "CONFLICTING"
            arguments = ["merge-gate", "--pr", "7", "--tier", "full", "--merge"]
            arguments += ["--repository", str(repository.root)]
            gh_cli = mock.patch("dev_process_tools.__main__.GhCli", return_value=github)
            with gh_cli, contextlib.redirect_stdout(io.StringIO()) as output:
                exit_code = main(arguments)
        self.assertEqual(exit_code, 1)
        self.assertIn(f"FAIL  {merge_gate.RULE}", output.getvalue())
        self.assertEqual(github.merged, [])

    def test_cli_merges_when_every_check_passes(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            arguments = ["merge-gate", "--pr", "7", "--tier", "full", "--merge"]
            arguments += ["--repository", str(repository.root)]
            gh_cli = mock.patch("dev_process_tools.__main__.GhCli", return_value=github)
            today = mock.patch("dev_process_tools.__main__._today", return_value=TODAY)
            with gh_cli, today, contextlib.redirect_stdout(io.StringIO()):
                exit_code = main(arguments)
        self.assertEqual(exit_code, 0)
        self.assertEqual(len(github.merged), 1)


class GhCliTest(unittest.TestCase):
    def test_merge_runs_gh_pr_merge_pinned_to_the_head(self) -> None:
        with mock.patch("dev_process_tools.github.run_program", return_value="") as run:
            GhCli(Path()).merge(7, "a" * 40, "Approved-by: alice")
        program, arguments = run.call_args.args[:2]
        self.assertEqual(program, "gh")
        expected = ["pr", "merge", "7", "--merge", "--match-head-commit", "a" * 40]
        self.assertEqual(arguments, [*expected, "--body", "Approved-by: alice"])

    def test_reviews_skip_deleted_users(self) -> None:
        page = [
            {"user": {"login": "alice"}, "state": "APPROVED", "commit_id": "abc"},
            {"user": None, "state": "APPROVED", "commit_id": "abc"},
        ]
        answers = {"repo": "org/repo", "api": json.dumps([page])}

        def gh(program: str, arguments: list[str], *rest: object) -> str:
            return answers["repo" if arguments[0] == "repo" else "api"]

        with mock.patch("dev_process_tools.github.run_program", side_effect=gh):
            reviews = GhCli(Path()).reviews(7)
        self.assertEqual(reviews, [Review("alice", "APPROVED", "abc")])


if __name__ == "__main__":
    unittest.main()
