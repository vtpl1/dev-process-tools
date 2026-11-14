import contextlib
import datetime
import io
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import TracebackType
from typing import Self
from unittest import mock

from dev_process_tools import attest, ci
from dev_process_tools.__main__ import main
from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import resolve_commit, run_program
from dev_process_tools.github import Comment, PullRequest
from tests.git_fixture import GitFixture

TODAY = datetime.date(2026, 10, 10)
NOW = datetime.datetime(2026, 10, 10, 12, 0, tzinfo=datetime.UTC)
BRANCH = "impl/T-001-x"
SIGNER = "alice"
ALLOWED_SIGNERS = ".github/allowed_signers"


class FakeGitHub:
    """An in-memory GitHub holding one pull request of `org/repo`."""

    def __init__(self, pull_request: PullRequest, login: str = SIGNER) -> None:
        self.pr = pull_request
        self.user = login
        self.posted: list[Comment] = []
        self.statuses: list[tuple[str, str, str]] = []

    def repository(self) -> str:
        return "org/repo"

    def login(self) -> str:
        return self.user

    def pull_request(self, number: int) -> PullRequest:
        return self.pr

    def comments(self, number: int) -> list[Comment]:
        return list(self.posted)

    def post_comment(self, number: int, body: str) -> str:
        return self.post_as(self.user, body)

    def post_as(self, author: str, body: str) -> str:
        """Add a comment by `author` and return its URL."""
        url = f"https://example.com/org/repo/pull/7#comment-{len(self.posted) + 1}"
        self.posted.append(Comment(url, body, author))
        return url

    def set_status(self, sha: str, context: str, target_url: str, description: str) -> None:
        self.statuses.append((sha, context, target_url))


class Keys:
    """Throwaway SSH keys in a temporary directory, removed on exit."""

    def __init__(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._directory.cleanup()

    def generate(self, name: str) -> str:
        """Create a key pair without a passphrase and return the private key path."""
        key = self.root / name
        arguments = ["-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)]
        run_program("ssh-keygen", arguments, self.root)
        return str(key)

    def allowed_signers(self, entries: dict[str, str]) -> str:
        """Return allowed signers text mapping each principal to a private key's public key."""
        lines = [
            f"{principal} {Path(key + '.pub').read_text(encoding='utf-8').strip()}"
            for principal, key in entries.items()
        ]
        return "\n".join(lines) + "\n"


def _pull_request(repository: GitFixture, allowed_signers: str) -> None:
    """Commit `allowed_signers` on main, then branch the PR from it."""
    repository.write("README.md", "# Project\n")
    repository.write(ALLOWED_SIGNERS, allowed_signers)
    repository.commit("Initial")
    repository.git("switch", "-q", "-c", BRANCH)
    repository.write("docs/guide.md", "# Guide\n")
    repository.commit("Add guide")
    repository.git("switch", "-q", "main")


def _current(repository: GitFixture) -> PullRequest:
    return PullRequest(
        7, "main", resolve_commit("main", repository.root), resolve_commit(BRANCH, repository.root)
    )


def _report(repository: GitFixture) -> ci.CiReport:
    options = ci.CiOptions(base="main", head=BRANCH, head_ref=BRANCH, today=TODAY)
    return ci.report(repository.root, options, merge=True)


def _attest(repository: GitFixture, github: FakeGitHub, key: str) -> list[Finding]:
    request = attest.AttestRequest(7, "full", key, "", NOW)
    return attest.attest(_report(repository), request, github, repository.root)


def _verify(repository: GitFixture, github: FakeGitHub) -> list[Finding]:
    return attest.verify(attest.VerifyRequest(7, ALLOWED_SIGNERS), github, repository.root)


def _repost(github: FakeGitHub, key: str, changes: dict[str, object | None]) -> None:
    """Post, as the signer, a validly signed copy of the first attestation with `changes`.

    A change to None removes the field.
    """
    first = attest.parse_comment(github.posted[0])
    assert first is not None
    merged = {**first.payload, **changes}
    payload_text = attest.canonical({k: v for k, v in merged.items() if v is not None})
    signature = attest.sign(payload_text, key, Path())
    github.post_as(SIGNER, attest.comment_body(payload_text, signature))


def _failures(findings: list[Finding]) -> list[str]:
    return [finding.message for finding in findings if finding.level is Level.FAIL]


class AttestTest(unittest.TestCase):
    def test_passing_run_posts_a_signed_comment_and_sets_the_status(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            findings = _attest(repository, github, key)
            head = github.pr.head_sha
        self.assertEqual(len(github.posted), 1)
        attestation = attest.parse_comment(github.posted[0])
        assert attestation is not None
        self.assertTrue(github.posted[0].body.startswith(attest.MARKER))
        self.assertEqual(attestation.payload["head"], head)
        self.assertEqual(attestation.payload["container_digest"], "none")
        self.assertEqual(attestation.payload["time"], "2026-10-10T12:00:00Z")
        self.assertEqual(attestation.payload_text, attest.canonical(attestation.payload))
        self.assertEqual(github.statuses, [(head, "process", github.posted[0].url)])
        self.assertEqual([finding.level for finding in findings], [Level.INFO])

    def test_failing_run_is_not_attested(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            failure = Finding(Level.FAIL, "PRC-20", "abc", "attribution")
            report = _report(repository)
            report = replace(report, findings=[*report.findings, failure])
            request = attest.AttestRequest(7, "full", key, "", NOW)
            findings = attest.attest(report, request, github, repository.root)
        self.assertEqual(github.posted, [])
        self.assertEqual(github.statuses, [])
        self.assertIn("not attested", findings[0].message)

    def test_head_other_than_the_pr_head_is_refused(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(replace(_current(repository), head_sha="0" * 40))
            with self.assertRaises(attest.AttestationRefusedError):
                _attest(repository, github, key)
        self.assertEqual(github.posted, [])

    def test_stale_base_is_refused(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(replace(_current(repository), base_sha="0" * 40))
            with self.assertRaisesRegex(attest.AttestationRefusedError, "fetch first"):
                _attest(repository, github, key)
        self.assertEqual(github.posted, [])
        self.assertEqual(github.statuses, [])


class VerifyTest(unittest.TestCase):
    def test_valid_attestation_passes(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            findings = _verify(repository, github)
        self.assertEqual(_failures(findings), [])
        self.assertIn("verified", findings[0].message)

    def test_tampered_payload_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            posted = github.posted[0]
            body = posted.body.replace('"PASS"', '"SKIP"', 1)
            github.posted[0] = Comment(posted.url, body, posted.author)
            findings = _verify(repository, github)
        self.assertEqual(len(_failures(findings)), 1)
        self.assertIn("signature", _failures(findings)[0])

    def test_unknown_signer_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            _pull_request(repository, keys.allowed_signers({SIGNER: keys.generate("alice")}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, keys.generate("mallory"))
            findings = _verify(repository, github)
        self.assertIn("signature", _failures(findings)[0])

    def test_signer_added_by_the_pr_itself_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            _pull_request(repository, keys.allowed_signers({SIGNER: keys.generate("alice")}))
            mallory = keys.generate("mallory")
            repository.git("switch", "-q", BRANCH)
            trusted = keys.allowed_signers({"mallory": mallory})
            repository.write(
                ALLOWED_SIGNERS,
                (repository.root / ALLOWED_SIGNERS).read_text(encoding="utf-8") + trusted,
            )
            repository.commit("Trust mallory")
            github = FakeGitHub(_current(repository), login="mallory")
            _attest(repository, github, mallory)
            findings = _verify(repository, github)
        self.assertEqual(len(github.posted), 1)
        self.assertIn("signature by 'mallory'", _failures(findings)[0])

    def test_newer_comment_by_another_author_is_ignored(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            forged = github.posted[0].body.replace('"PASS"', '"FAIL"', 1)
            github.post_as("mallory", forged)
            findings = _verify(repository, github)
        self.assertEqual(_failures(findings), [])
        self.assertEqual(findings[0].location, github.posted[0].url)

    def test_attestation_posted_by_another_author_is_not_counted(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            posted = github.posted[0]
            github.posted[0] = Comment(posted.url, posted.body, "mallory")
            findings = _verify(repository, github)
        self.assertIn("no attestation for head", _failures(findings)[0])

    def test_failed_step_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            _repost(github, key, {"steps": [{"name": "No weakened tests", "result": "FAIL"}]})
            findings = _verify(repository, github)
        self.assertEqual(_failures(findings), ["step 'No weakened tests' is 'FAIL', not a pass"])

    def test_missing_steps_fail(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            _repost(github, key, {"steps": None})
            findings = _verify(repository, github)
        self.assertEqual(_failures(findings), ["the attestation records no steps"])

    def test_missing_or_unknown_tier_fails(self) -> None:
        for tier in (None, "none"):
            with self.subTest(tier=tier), GitFixture() as repository, Keys() as keys:
                key = keys.generate("alice")
                _pull_request(repository, keys.allowed_signers({SIGNER: key}))
                github = FakeGitHub(_current(repository))
                _attest(repository, github, key)
                _repost(github, key, {"tier": tier})
                failures = _failures(_verify(repository, github))
                self.assertEqual(len(failures), 1)
                self.assertTrue(failures[0].startswith(f"tier is {tier!r}"))

    def test_new_commit_invalidates_the_attestation(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            repository.git("switch", "-q", BRANCH)
            repository.write("docs/guide.md", "# Guide\n\nMore.\n")
            repository.commit("Extend guide")
            repository.git("switch", "-q", "main")
            github.pr = _current(repository)
            findings = _verify(repository, github)
        self.assertIn("no attestation for head", _failures(findings)[0])

    def test_moved_base_invalidates_the_attestation(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            repository.write("CHANGELOG.md", "# Changelog\n")
            repository.commit("Add changelog")
            github.pr = _current(repository)
            failures = _failures(_verify(repository, github))
        self.assertEqual([message.split()[0] for message in failures], ["base", "merge_tree"])

    def test_tools_version_mismatch_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            with mock.patch.object(attest, "__version__", "9.9.9"):
                findings = _verify(repository, github)
        self.assertEqual(len(_failures(findings)), 1)
        self.assertIn("tools_version", _failures(findings)[0])

    def test_container_digest_is_checked_when_given(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            request = attest.VerifyRequest(7, ALLOWED_SIGNERS, "sha256:abc")
            findings = attest.verify(request, github, repository.root)
        self.assertIn("container_digest", _failures(findings)[0])

    def test_no_attestation_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            _pull_request(repository, keys.allowed_signers({SIGNER: keys.generate("alice")}))
            github = FakeGitHub(_current(repository))
            github.post_as(SIGNER, "Looks good.")
            findings = _verify(repository, github)
        self.assertIn("no attestation for head", _failures(findings)[0])


class CommandLineTest(unittest.TestCase):
    def test_attest_without_merge_and_pr_cannot_run(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            exit_code = main(["ci", "--base", "main", "--attest"])
        self.assertEqual(exit_code, 2)
        self.assertIn("--attest needs --merge and --pr", errors.getvalue())

    def test_verify_without_allowed_signers_cannot_run(self) -> None:
        with GitFixture() as repository:
            repository.write("README.md", "# Project\n")
            repository.commit("Initial")
            repository.git("switch", "-q", "-c", BRANCH)
            repository.write(ALLOWED_SIGNERS, "alice ssh-ed25519 AAAA\n")
            repository.commit("Add allowed signers on the PR branch only")
            github = FakeGitHub(_current(repository))
            arguments = ["attest-verify", "--pr", "7", "--repository", str(repository.root)]
            with (
                mock.patch("dev_process_tools.__main__.GhCli", return_value=github),
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                exit_code = main(arguments)
        self.assertEqual(exit_code, 2)
        self.assertIn("allowed signers file", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
