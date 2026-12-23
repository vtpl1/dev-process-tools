import contextlib
import io
import json
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from unittest import mock

from dev_process_tools import attest, ci, merge_gate, size
from dev_process_tools.__main__ import main
from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import GitError, first_commit, resolve_commit
from dev_process_tools.github import GhCli, MergeState, PullRequest, Review
from tests.git_fixture import GitFixture
from tests.test_attest import ALLOWED_SIGNERS, NOW, PR_TEXT, SIGNER, TODAY, FakeGitHub, Keys

BRANCH = "impl/T-002-gate"
AUTHOR = "agent-bot"
VERIFIER = "verifier-bot"
SECOND = "bob"
BRIEF_OWNER = "owner"
CODEOWNERS = "* @alice\n/docs/ @org/docs\n"
MERGE_BRIEF = (
    "| Field | Value |\n|---|---|\n| Allowed paths | `docs/` |\n"
    "| Commit authority | commit and open PR; merge agent merges after human approval |\n"
)
CRITICAL_BRIEF = MERGE_BRIEF + "| Critical change | yes: CA-10 |\n"


class FakeMergeGitHub(FakeGitHub):
    """An in-memory GitHub that also answers the merge gate's questions and records merges.

    `tip` overrides the base tip read just before merging; `brief_author` is the login
    GitHub links to every commit.
    """

    def __init__(self, pull_request: PullRequest) -> None:
        super().__init__(pull_request)
        self.author = AUTHOR
        self.mergeable = "MERGEABLE"
        self.submitted: list[Review] = []
        self.teams: dict[tuple[str, str], list[str]] = {("org", "docs"): [SIGNER]}
        self.merged: list[tuple[int, str, str]] = []
        self.default = "main"
        self.tip = ""
        self.brief_author = BRIEF_OWNER

    def merge_state(self, number: int) -> MergeState:
        return MergeState(self.author, self.mergeable)

    def reviews(self, number: int) -> list[Review]:
        return list(self.submitted)

    def team_members(self, organisation: str, team: str) -> list[str]:
        return self.teams.get((organisation, team), [])

    def default_branch(self) -> str:
        return self.default

    def base_tip(self, base_ref: str) -> str:
        return self.tip or self.pr.base_sha

    def commit_author(self, sha: str) -> str:
        return self.brief_author

    def merge(self, number: int, head_sha: str, body: str) -> None:
        self.merged.append((number, head_sha, body))

    def approve(self, login: str = SIGNER, commit: str = "") -> None:
        """Add an approving review by `login` of `commit` (default the head)."""
        self.submitted.append(Review(login, "APPROVED", commit or self.pr.head_sha))

    def verifier_report(self, verdict: str = "Pass", head: str = "") -> None:
        """Post a verification report naming `head` (default the current head)."""
        sha = head or self.pr.head_sha
        self.post_as(VERIFIER, f"**Verdict:** {verdict}\n\n| Head commit verified | {sha} |\n")


def _add_guide(repository: GitFixture) -> None:
    repository.write("docs/guide.md", "# Guide\n")


@dataclass(frozen=True, slots=True)
class Setup:
    """The base commit's authority files and the PR's change.

    `verifiers` is None for no `.github/verifiers` file; `base_files` are committed on main
    before the PR branches; `change` edits the work tree on the PR branch.
    """

    brief: str = MERGE_BRIEF
    branch: str = BRANCH
    codeowners: str = CODEOWNERS
    verifiers: str | None = f"{VERIFIER}\n"
    base_files: dict[str, str] = field(default_factory=dict)
    change: Callable[[GitFixture], None] = _add_guide


def _repository(repository: GitFixture, allowed_signers: str, setup: Setup) -> None:
    """Commit the signers, verifiers, code owners and brief on main, then branch the PR."""
    repository.write("README.md", "# Project\n")
    repository.write(ALLOWED_SIGNERS, allowed_signers)
    repository.write(".github/CODEOWNERS", setup.codeowners)
    if setup.verifiers is not None:
        repository.write(merge_gate.VERIFIERS_PATH, setup.verifiers)
    if setup.brief:
        repository.write("docs/briefs/T-002.md", setup.brief)
    for path, text in setup.base_files.items():
        repository.write(path, text)
    repository.commit("Initial")
    repository.git("switch", "-q", "-c", setup.branch)
    setup.change(repository)
    repository.commit("Change")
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


def _ready(repository: GitFixture, keys: Keys, setup: Setup | None = None) -> FakeMergeGitHub:
    """Return a PR that passes every check unless critical: attested, approved by alice, verified.

    Alice and bob are listed signers with keys in `keys`; only alice has attested.
    """
    setup = setup or Setup()
    signers = {SIGNER: keys.generate(SIGNER), SECOND: keys.generate(SECOND)}
    _repository(repository, keys.allowed_signers(signers), setup)
    github = FakeMergeGitHub(_current(repository, setup.branch))
    _attest(repository, github, signers[SIGNER])
    github.approve()
    github.verifier_report()
    return github


def _second_human_attests(repository: GitFixture, keys: Keys, github: FakeMergeGitHub) -> None:
    """Bob approves the head and posts his own attestation."""
    github.approve(SECOND)
    github.user = SECOND
    _attest(repository, github, str(keys.root / SECOND))
    github.user = SIGNER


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
        passed = [finding.message for finding in findings[:8]]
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
                    merge_gate.CRITICAL,
                    merge_gate.BASE,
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


SECURE_OWNERS = "* @alice\n/docs/secure/ @bob\n/docs/open/ @alice\n"


def _move_secure_key(repository: GitFixture) -> None:
    repository.move("docs/secure/key.md", "docs/open/key.md")


def _add_non_ascii(repository: GitFixture) -> None:
    repository.write("docs/secure/é.md", "# Accent\n")


class ChangedPathsTest(unittest.TestCase):
    """Findings 2 and 3: every changed path, renamed or non-ASCII, needs its owner."""

    def test_rename_out_of_an_owned_directory_needs_the_old_owner(self) -> None:
        setup = Setup(
            codeowners=SECURE_OWNERS,
            base_files={"docs/secure/key.md": "# Key\n"},
            change=_move_secure_key,
        )
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, setup)
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.CODE_OWNERS])
        self.assertIn("docs/secure/key.md (@bob)", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_non_ascii_path_needs_its_owner(self) -> None:
        brief = MERGE_BRIEF.replace("`docs/`", "`*`")
        setup = Setup(brief=brief, codeowners=SECURE_OWNERS, change=_add_non_ascii)
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, setup)
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.CODE_OWNERS])
        self.assertIn("docs/secure/é.md (@bob)", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_rename_passes_once_both_owners_approve(self) -> None:
        setup = Setup(
            codeowners=SECURE_OWNERS,
            base_files={"docs/secure/key.md": "# Key\n"},
            change=_move_secure_key,
        )
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, setup)
            github.approve(SECOND)
            findings = _gate(repository, github)
        self.assertEqual(_failures(findings), [])


class CriticalChangeTest(unittest.TestCase):
    """Finding 4: a critical change needs a second human, not the brief's author, who attested."""

    def _critical_failure(self, setup: Setup, prepare: Callable[[FakeMergeGitHub], None]) -> str:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, setup)
            prepare(github)
            findings = _gate(repository, github, merge=True)
        self.assertEqual(github.merged, [])
        self.assertEqual(_failed_checks(findings), [merge_gate.CRITICAL])
        return _failures(findings)[0]

    def test_critical_by_brief_row_with_one_approver_fails(self) -> None:
        failure = self._critical_failure(Setup(brief=CRITICAL_BRIEF), lambda github: None)
        self.assertIn("brief docs/briefs/T-002.md marks it critical", failure)
        self.assertIn("needs a second human's approval of the head", failure)

    def test_critical_by_codeowners_comment_with_one_approver_fails(self) -> None:
        codeowners = "* @alice\n# CA-10: documentation pipeline\n/docs/ @org/docs\n"
        failure = self._critical_failure(Setup(codeowners=codeowners), lambda github: None)
        self.assertIn("docs/guide.md is under CA-10 rule /docs/", failure)
        self.assertIn("needs a second human's approval", failure)

    def test_byte_order_mark_does_not_hide_a_critical_area(self) -> None:
        setup = Setup(codeowners="\ufeff# CA-10\n* @alice\n")
        failure = self._critical_failure(setup, lambda github: None)
        self.assertIn("is under CA-10 rule *", failure)

    def test_second_approver_without_an_own_attestation_fails(self) -> None:
        def prepare(github: FakeMergeGitHub) -> None:
            github.approve(SECOND)
            github.brief_author = SIGNER

        failure = self._critical_failure(Setup(brief=CRITICAL_BRIEF), prepare)
        self.assertIn(f"no approver other than the brief's author {SIGNER}", failure)
        self.assertIn(f"{SECOND}: attest-verify fails: no attestation for head", failure)

    def test_only_the_brief_author_attested_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, Setup(brief=CRITICAL_BRIEF))
            github.approve(SECOND)
            github.brief_author = SIGNER.upper()
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.CRITICAL])
        self.assertEqual(github.merged, [])

    def test_unknown_brief_author_fails(self) -> None:
        def prepare(github: FakeMergeGitHub) -> None:
            github.approve(SECOND)
            github.brief_author = ""

        failure = self._critical_failure(Setup(brief=CRITICAL_BRIEF), prepare)
        self.assertIn("GitHub links no login to the first commit of docs/briefs/T-002.md", failure)

    def test_second_human_who_attested_lets_it_merge(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, Setup(brief=CRITICAL_BRIEF))
            github.brief_author = SIGNER
            _second_human_attests(repository, keys, github)
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failures(findings), [])
        self.assertEqual(len(github.merged), 1)

    def test_brief_row_no_is_not_critical(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            brief = MERGE_BRIEF + "| Critical change | no |\n"
            github = _ready(repository, keys, Setup(brief=brief))
            findings = _gate(repository, github)
        self.assertEqual(_failures(findings), [])

    def test_any_critical_row_not_saying_no_is_critical(self) -> None:
        template = (
            "| Critical change ([critical areas](../../process/review-and-verification.md) §2.1)"
            " | yes (CA-10) |\n"
        )
        linked = {"process/review-and-verification.md": "# Review\n\n### 2.1 Critical areas\n"}
        rows = (
            template,
            "| **Critical change** | **yes** |\n",
            "  | Critical change | yes |\n",
            "| Critical change | yes\n",
            "Critical change | yes\n",
            "| Critical change reviewer | no one |\n| Critical change | yes |\n",
            "| Critical change | no |\n| Critical change | yes |\n",
            "| Critical change | CA-10 |\n",
            "| Critical  change | yes |\n",
            "| Critical **change** | yes |\n",
            "| Critical change | yes (CA-…) / no |\n",
        )
        for row in rows:
            with self.subTest(row=row):
                setup = Setup(brief=MERGE_BRIEF + row, base_files=linked)
                failure = self._critical_failure(setup, lambda github: None)
                self.assertIn("marks it critical", failure)

    def test_only_the_second_human_attested_fails(self) -> None:
        def prepare(github: FakeMergeGitHub) -> None:
            github.approve(SECOND)  # alice, not the brief's author, made the only attestation

        failure = self._critical_failure(Setup(brief=CRITICAL_BRIEF), prepare)
        self.assertIn(f"own attestations by two humans; only {SIGNER} attested", failure)

    def test_shallow_clone_cannot_name_the_brief_author(self) -> None:
        with GitFixture() as origin, tempfile.TemporaryDirectory() as directory:
            origin.write("docs/briefs/T-002.md", "one\n")
            origin.commit("Brief")
            origin.write("README.md", "two\n")
            origin.commit("Later")
            clone = Path(directory) / "clone"
            origin.git("clone", "-q", "--depth", "1", origin.root.as_uri(), str(clone))
            with self.assertRaisesRegex(GitError, "history is incomplete"):
                first_commit("HEAD", "docs/briefs/T-002.md", clone)

    def test_critical_rules_follow_the_comment_block_and_the_own_line(self) -> None:
        text = (
            "* @alice\n"
            "# CA-2 signing\n"
            "/keys/ @bob\n"
            "/sign/ @bob # inline comments do not end the block\n"
            "\n"
            "/after-blank/ @bob\n"
            "# CA-10\n"
            "# plain note\n"
            "/noted/ @bob\n"
            "# plain block\n"
            "/plain/ @bob\n"
            "/own/ @bob # CA-4 billing\n"
            "/next/ @bob\n"
            "# area CA-11, public API\n"
            "/api/ @carol\n"
            "# ca-7 updater\n"
            "/upd/ @c\n"
            "# NOCA-3 is not an area\n"
            "/x/ @d\n"
        )
        self.assertEqual(
            merge_gate.critical_rules(text),
            [
                ("/keys/", "CA-2"),
                ("/sign/", "CA-2"),
                ("/noted/", "CA-10"),
                ("/own/", "CA-4"),
                ("/api/", "CA-11"),
                ("/upd/", "CA-7"),
            ],
        )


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
        failures = self._verifier_failures("")
        self.assertIn("no listed verifier recorded a pass for head", failures[0])

    def test_fail_verdict_fails(self) -> None:
        failures = self._verifier_failures("Fail")
        self.assertIn(f"{VERIFIER} recorded '**Verdict:** Fail' for head", failures[0])

    def test_pass_for_another_commit_fails(self) -> None:
        failures = self._verifier_failures("Pass", old_head=True)
        self.assertIn("no listed verifier recorded a pass for head", failures[0])

    def test_newer_fail_overrides_an_earlier_pass(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.verifier_report("Fail")
            findings = _gate(repository, github)
        self.assertEqual(_failed_checks(findings), [merge_gate.VERIFIER])


class VerifierIdentityTest(unittest.TestCase):
    """Finding 1: only a listed verifier's pass counts; a fail from anyone blocks."""

    def _gate_with(
        self, setup: Setup, post: Callable[[FakeMergeGitHub], None]
    ) -> tuple[list[Finding], FakeMergeGitHub]:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, setup)
            post(github)
            findings = _gate(repository, github, merge=True)
        self.assertEqual(github.merged, [])
        self.assertEqual(_failed_checks(findings), [merge_gate.VERIFIER])
        return findings, github

    @staticmethod
    def _report(github: FakeMergeGitHub, author: str, verdict: str) -> None:
        github.post_as(author, f"**Verdict:** {verdict}\n\nHead: {github.pr.head_sha}\n")

    def test_pass_by_the_pr_author_after_a_verifier_fail_blocks(self) -> None:
        def post(github: FakeMergeGitHub) -> None:
            github.posted = [c for c in github.posted if c.author != VERIFIER]
            github.verifier_report("Fail")
            self._report(github, AUTHOR, "Pass")

        findings, _ = self._gate_with(Setup(), post)
        self.assertIn(f"{VERIFIER} recorded '**Verdict:** Fail'", _failures(findings)[0])

    def test_fail_from_any_author_after_a_verifier_pass_blocks(self) -> None:
        findings, _ = self._gate_with(
            Setup(), lambda github: self._report(github, "mallory", "Fail")
        )
        self.assertIn("mallory recorded '**Verdict:** Fail'", _failures(findings)[0])

    def test_fail_in_any_layout_or_short_sha_blocks(self) -> None:
        layouts = {
            "short SHA": lambda head: f"**Verdict:** Fail\n\nHead: {head[:7]}\n",
            "upper-case SHA": lambda head: f"**Verdict:** Fail\n\nHead: {head.upper()}\n",
            "colon outside bold": lambda head: f"**Verdict**: Fail\n\nHead: {head}\n",
            "table cell": lambda head: f"| Head | {head} |\n| Verdict | **Fail** |\n",
            "heading": lambda head: f"## Verdict: FAIL\n\n{head}\n",
            "no colon": lambda head: f"Verdict - fail\n\n{head}\n",
            "numbered list": lambda head: f"1. Verdict: Fail\n2. Head {head}\n",
            "heading, value below": lambda head: f"## Verdict\n\nFail\n\n{head}\n",
            "table column": lambda head: f"| Verdict |\n|---|\n| Fail |\n\n{head}\n",
            "named verdict": lambda head: f"**Final verdict:** Fail\n\n{head}\n",
            "round in the label": lambda head: f"**Verdict (round 2):** Fail\n\n{head}\n",
            "sentence": lambda head: f"Verdict is Fail\n\n{head}\n",
            "numbered table row": lambda head: f"| 1 | Verdict | Fail |\n\n{head}\n",
            "symbol first": lambda head: f"\u274c Verdict: Fail\n\n{head}\n",
            "real failures": lambda head: f"**Verdict:** Pass (10 failures)\n\n{head}\n",
            "unfilled": lambda head: f"**Verdict:** Pass / Fail\n\n{head}\n",
            "hedged": lambda head: f"**Verdict:** Pass (two checks fail)\n\n{head}\n",
        }
        for name, layout in layouts.items():
            with self.subTest(layout=name):

                def post(github: FakeMergeGitHub, layout: Callable[[str], str] = layout) -> None:
                    github.post_as("mallory", layout(github.pr.head_sha))

                findings, _ = self._gate_with(Setup(), post)
                self.assertIn("mallory recorded", _failures(findings)[0])

    def test_report_from_the_template_counts_and_a_quoted_fail_does_not_block(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.posted = [c for c in github.posted if c.author != VERIFIER]
            head = github.pr.head_sha
            report = (
                f"# Verification report: T-002, PR #7\n\n**Verdict:** Pass\n\n| Head | {head} |\n"
            )
            github.post_as(VERIFIER, report)
            github.post_as(AUTHOR, f"Fixed in {head}:\n\n> **Verdict:** Fail\n")
            for verdict in ("Pass (round 2)", "Pass (0 failures)", "Pass, round 2"):
                github.post_as(AUTHOR, f"**Verdict:** {verdict}\n\n{head}\n")
            findings = _gate(repository, github)
        self.assertEqual(_failures(findings), [])

    def test_pass_in_a_code_block_does_not_count(self) -> None:
        blocks = (
            "```\n**Verdict:** Pass\n```\n",
            "~~~~text\n~~~\n**Verdict:** Pass\n~~~~\n",
            "```\n**Verdict:** Pass\n",
            "    **Verdict:** Pass\n",
        )
        for block in blocks:
            with self.subTest(block=block):

                def post(github: FakeMergeGitHub, block: str = block) -> None:
                    github.posted = [c for c in github.posted if c.author != VERIFIER]
                    head = github.pr.head_sha
                    github.post_as(VERIFIER, f"Not verified {head} yet, will post:\n\n{block}")

                findings, _ = self._gate_with(Setup(), post)
                self.assertIn("no listed verifier recorded a pass", _failures(findings)[0])

    def test_loosely_written_pass_neither_blocks_nor_counts(self) -> None:
        def post(github: FakeMergeGitHub) -> None:
            github.posted = [c for c in github.posted if c.author != VERIFIER]
            head = github.pr.head_sha
            github.post_as(VERIFIER, f"**Verdict**: Pass\n\nHead: {head}\n")
            github.post_as(VERIFIER, f"**Verdict:** Pass\n\nHead: {head[:12]}\n")

        findings, _ = self._gate_with(Setup(), post)
        self.assertIn("no listed verifier recorded a pass", _failures(findings)[0])

    def test_pass_from_an_unlisted_login_does_not_count(self) -> None:
        def post(github: FakeMergeGitHub) -> None:
            github.posted = [c for c in github.posted if c.author != VERIFIER]
            self._report(github, "mallory", "Pass")

        findings, _ = self._gate_with(Setup(), post)
        self.assertIn(f"mallory (is not in {merge_gate.VERIFIERS_PATH})", _failures(findings)[0])

    def test_pass_from_a_listed_pr_author_does_not_count(self) -> None:
        def post(github: FakeMergeGitHub) -> None:
            github.posted = [c for c in github.posted if c.author != VERIFIER]
            self._report(github, AUTHOR, "Pass")

        setup = Setup(verifiers=f"{VERIFIER}\n{AUTHOR}\n")
        findings, _ = self._gate_with(setup, post)
        self.assertIn(f"{AUTHOR} (is the PR author)", _failures(findings)[0])

    def test_pass_from_a_listed_counted_approver_does_not_count(self) -> None:
        def post(github: FakeMergeGitHub) -> None:
            github.posted = [c for c in github.posted if c.author != VERIFIER]
            self._report(github, SIGNER, "Pass")

        setup = Setup(verifiers=f"{VERIFIER}\n{SIGNER}\n")
        findings, _ = self._gate_with(setup, post)
        self.assertIn(f"{SIGNER} (is a counted approver)", _failures(findings)[0])

    def test_missing_verifiers_file_fails(self) -> None:
        findings, _ = self._gate_with(Setup(verifiers=None), lambda github: None)
        self.assertIn(f"{merge_gate.VERIFIERS_PATH} is missing", _failures(findings)[0])

    def test_verifiers_file_with_only_comments_fails(self) -> None:
        setup = Setup(verifiers=f"# {VERIFIER}\n\n   # none yet\n")
        findings, _ = self._gate_with(setup, lambda github: None)
        self.assertIn("lists no login", _failures(findings)[0])

    def test_verifiers_file_added_by_the_pr_does_not_count(self) -> None:
        def change(repository: GitFixture) -> None:
            _add_guide(repository)
            repository.write(merge_gate.VERIFIERS_PATH, f"{VERIFIER}\n")

        brief = MERGE_BRIEF.replace("`docs/`", "`docs/` `.github/`")
        setup = Setup(brief=brief, verifiers=None, change=change)
        findings, _ = self._gate_with(setup, lambda github: None)
        self.assertIn("is missing", _failures(findings)[0])

    def test_verifier_logins_skip_comments_and_blank_lines(self) -> None:
        text = "# verifiers\nVerifier-Bot  # the bot\n\n  other\n#gone\n"
        self.assertEqual(merge_gate.verifier_logins(text), {"verifier-bot", "other"})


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
    def test_only_the_template_phrase_grants_merge(self) -> None:
        phrase = "merge agent merges after human approval"
        refused = (
            f"no {phrase}",
            f"open PR, never {phrase}",
            f"{phrase} (not yet)",
            "open PR, merge agent merges",
        )
        for authority in refused:
            with self.subTest(refused=authority), GitFixture() as repository, Keys() as keys:
                row = f"commit and open PR; {phrase}"
                brief = MERGE_BRIEF.replace(row, authority)
                github = _ready(repository, keys, Setup(brief=brief))
                findings = _gate(repository, github, merge=True)
                self.assertEqual(github.merged, [])
                self.assertIn("does not grant merge", _failures(findings)[0])
        for authority in (f"open PR, {phrase}", f"commit; the {phrase.upper()}"):
            with self.subTest(granted=authority), GitFixture() as repository, Keys() as keys:
                brief = MERGE_BRIEF.replace(f"commit and open PR; {phrase}", authority)
                github = _ready(repository, keys, Setup(brief=brief))
                self.assertEqual(_failures(_gate(repository, github)), [])

    def test_unfilled_template_authority_does_not_grant_merge(self) -> None:
        row = "none / commit to branch / open PR, merge agent merges after human approval"
        with GitFixture() as repository, Keys() as keys:
            brief = f"| Allowed paths | `docs/` |\n| Commit authority | {row} |\n"
            github = _ready(repository, keys, Setup(brief=brief))
            findings = _gate(repository, github, merge=True)
        self.assertEqual(github.merged, [])
        self.assertIn("leaves its commit authority unfilled", _failures(findings)[0])

    def test_missing_brief_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys, Setup(branch="impl/T-099-gate"))
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.BRIEF])
        self.assertIn("docs/briefs/T-099.md is not in the base commit", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_brief_without_merge_authority_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            brief = MERGE_BRIEF.replace("merge agent merges after human approval", "never merge")
            github = _ready(repository, keys, Setup(brief=brief))
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.BRIEF])
        self.assertIn("does not grant merge", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_merge_authority_added_by_the_pr_itself_fails(self) -> None:
        def change(repository: GitFixture) -> None:
            _add_guide(repository)
            repository.write("docs/briefs/T-002.md", MERGE_BRIEF)

        with GitFixture() as repository, Keys() as keys:
            brief = MERGE_BRIEF.replace("merge agent merges after human approval", "never merge")
            github = _ready(repository, keys, Setup(brief=brief, change=change))
            findings = _gate(repository, github, merge=True)
        self.assertIn(merge_gate.BRIEF, _failed_checks(findings))
        self.assertEqual(github.merged, [])


class BaseTest(unittest.TestCase):
    """Findings 5 and 6: authority only from the default branch, and a base pinned to the merge."""

    def test_base_other_than_the_default_branch_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            github.pr = replace(github.pr, base_ref="release")
            findings = _gate(repository, github, merge=True)
        self.assertEqual(_failed_checks(findings), [merge_gate.BASE])
        self.assertIn("targets 'release', not the default branch 'main'", _failures(findings)[0])
        self.assertEqual(github.merged, [])

    def test_base_moved_after_the_checks_is_not_merged(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _ready(repository, keys)
            old = github.pr.base_sha
            repository.write("CHANGELOG.md", "# Changelog\n")
            repository.commit("Add changelog")
            github.tip = resolve_commit("main", repository.root)
            findings = _gate(repository, github, merge=True)
        self.assertEqual(github.merged, [])
        self.assertEqual([f.level for f in findings[:8]], [Level.INFO] * 8)
        self.assertEqual(findings[-1].level, Level.FAIL)
        self.assertEqual(findings[-1].rule, merge_gate.RULE)
        self.assertIn(f"main moved from {old} to {github.tip}", findings[-1].message)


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


class ChangedAfterTheChecksTest(unittest.TestCase):
    """What the checks judged must still hold when the merge call is made."""

    def test_a_pr_that_changes_after_the_checks_is_not_merged(self) -> None:
        def retarget(github: FakeMergeGitHub) -> None:
            github.pr = replace(github.pr, base_ref="release")

        def dismiss(github: FakeMergeGitHub) -> None:
            github.submitted[0] = replace(github.submitted[0], state="DISMISSED")

        changes: dict[str, Callable[[FakeMergeGitHub], None]] = {
            "pull request": retarget,
            "reviews": dismiss,
            "comments": lambda github: github.verifier_report("Fail"),
        }
        for name, change in changes.items():
            with self.subTest(changed=name), GitFixture() as repository, Keys() as keys:
                github = _ready(repository, keys)
                read = github.default_branch
                reads: list[str] = []

                def default_branch(
                    github: FakeMergeGitHub = github,
                    change: Callable[[FakeMergeGitHub], None] = change,
                    read: Callable[[], str] = read,
                    reads: list[str] = reads,
                ) -> str:
                    reads.append("read")
                    if len(reads) == 1:  # the last thing the first read asks for
                        change(github)
                    return read()

                with mock.patch.object(github, "default_branch", default_branch):
                    findings = _gate(repository, github, merge=True)
                self.assertEqual(github.merged, [])
                self.assertIn(f"changed after the checks ({name})", _failures(findings)[0])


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
        second = [{"user": {"login": "bob"}, "state": "COMMENTED", "commit_id": "def"}]
        answers = {"repo": "org/repo", "api": json.dumps(page) + json.dumps(second)}

        def gh(program: str, arguments: list[str], *rest: object) -> str:
            return answers["repo" if arguments[0] == "repo" else "api"]

        with mock.patch("dev_process_tools.github.run_program", side_effect=gh):
            reviews = GhCli(Path()).reviews(7)
        expected = [Review("alice", "APPROVED", "abc"), Review("bob", "COMMENTED", "def")]
        self.assertEqual(reviews, expected)

    def test_author_of_an_app_has_the_name_comments_use(self) -> None:
        def gh(program: str, arguments: list[str], *rest: object) -> str:
            if arguments[0] == "repo":
                return "org/repo\n"
            if arguments[0] == "pr":
                return json.dumps({"author": {"login": "app/x"}, "mergeable": "MERGEABLE"})
            return "x[bot]\n"

        with mock.patch("dev_process_tools.github.run_program", side_effect=gh):
            state = GhCli(Path()).merge_state(7)
        self.assertEqual(state, MergeState("x[bot]", "MERGEABLE"))

    def test_default_branch_base_tip_and_commit_author_ask_gh(self) -> None:
        calls: list[list[str]] = []

        def gh(program: str, arguments: list[str], *rest: object) -> str:
            calls.append(arguments)
            return "org/repo\n" if "nameWithOwner" in arguments else "x\n"

        with mock.patch("dev_process_tools.github.run_program", side_effect=gh):
            cli = GhCli(Path())
            self.assertEqual(cli.default_branch(), "x")
            cli.base_tip("main")
            cli.commit_author("abc")
        jq = ".defaultBranchRef.name"
        self.assertEqual(calls[0], ["repo", "view", "--json", "defaultBranchRef", "--jq", jq])
        self.assertEqual(calls[2], ["api", "repos/org/repo/commits/heads/main", "--jq", ".sha"])
        author = ["api", "repos/org/repo/commits/abc", "--jq", '.author.login // ""']
        self.assertEqual(calls[4], author)


if __name__ == "__main__":
    unittest.main()
