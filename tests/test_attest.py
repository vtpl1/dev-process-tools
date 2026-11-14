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

from dev_process_tools import __version__, attest, ci, size, suppressions
from dev_process_tools.__main__ import main
from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import merge_tree, resolve_commit, run_program
from dev_process_tools.github import Comment, PullRequest
from tests.git_fixture import GitFixture

TODAY = datetime.date(2026, 10, 10)
NOW = datetime.datetime(2026, 10, 10, 12, 0, tzinfo=datetime.UTC)
BRANCH = "impl/T-001-x"
SIGNER = "alice"
ALLOWED_SIGNERS = ".github/allowed_signers"
PR_TEXT = "Add guide\n\nA short guide.\n"
BRIEF = "| Field | Value |\n|---|---|\n| Allowed paths | `src/` |\n"


class FakeGitHub:
    """An in-memory GitHub holding one pull request of `org/repo`."""

    def __init__(self, pull_request: PullRequest, login: str = SIGNER) -> None:
        self.pr = pull_request
        self.user = login
        self.name = "org/repo"
        self.posted: list[Comment] = []
        self.statuses: list[tuple[str, str, str]] = []

    def repository(self) -> str:
        return self.name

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


def _pull_request(repository: GitFixture, allowed_signers: str, brief: str = "") -> None:
    """Commit `allowed_signers` and any `brief` of T-001 on main, then branch the PR from it."""
    repository.write("README.md", "# Project\n")
    repository.write(ALLOWED_SIGNERS, allowed_signers)
    if brief:
        repository.write("docs/briefs/T-001.md", brief)
    repository.commit("Initial")
    repository.git("switch", "-q", "-c", BRANCH)
    repository.write("docs/guide.md", "# Guide\n")
    repository.commit("Add guide")
    repository.git("switch", "-q", "main")


def _current(repository: GitFixture) -> PullRequest:
    base = resolve_commit("main", repository.root)
    head = resolve_commit(BRANCH, repository.root)
    return PullRequest(7, "main", base, head, BRANCH, PR_TEXT, ())


def _options() -> ci.CiOptions:
    """Return options as flags give them; under `ci --attest` the PR fills in the rest."""
    return ci.CiOptions(base="main", head=BRANCH, today=TODAY)


def _attest(repository: GitFixture, github: FakeGitHub, key: str) -> list[Finding]:
    request = attest.AttestRequest(7, key, "", NOW)
    with attest.pr_options(github.pr, _options()) as options:
        report = ci.report(repository.root, options, merge=True)
        return attest.attest(report, request, github, repository.root)


def _verify(
    repository: GitFixture,
    github: FakeGitHub,
    tier: size.Tier = size.Tier.FULL,
    today: datetime.date = TODAY,
) -> list[Finding]:
    request = attest.VerifyRequest(7, ALLOWED_SIGNERS, tier, today=today)
    return attest.verify(request, github, repository.root)


def _sign_run(repository: GitFixture, github: FakeGitHub, key: str, options: ci.CiOptions) -> None:
    """Post, as the signer, a signed attestation of a `ci` run with `options`.

    This stands in for a run made without `ci --attest`, whose inputs did not come from the
    PR; `attest` itself refuses such a run.
    """
    report = ci.report(repository.root, options, merge=True)
    steps = [
        {"name": name, "result": verdict, **({"reason": reason} if verdict == "SKIP" else {})}
        for name, verdict, reason in report.verdicts
    ]
    payload: dict[str, object] = {
        "version": attest.PAYLOAD_VERSION,
        "repository": "org/repo",
        "pr": 7,
        "base": report.base,
        "head": report.head,
        "head_ref": options.head_ref,
        "docs_root": options.docs_root,
        "brief_dir": options.brief_dir,
        "test_change_approved": options.skip_test_weakening,
        "pr_text_sha256": attest.text_digest(github.pr.text),
        "date": options.today.isoformat(),
        "tools_version": __version__,
        "tier": options.tier.value,
        "steps": steps,
        "signer": SIGNER,
        "merge_tree": merge_tree(report.base, report.head, repository.root),
        "container_digest": attest.NO_DIGEST,
        "time": "2026-10-10T12:00:00Z",
    }
    payload_text = attest.canonical(payload)
    github.post_as(
        SIGNER, attest.comment_body(payload_text, attest.sign(payload_text, key, Path()))
    )


def _steps_with(github: FakeGitHub, name: str, **step: str) -> list[dict[str, object]]:
    """Return the first attestation's steps with step `name` replaced by `step`."""
    first = attest.parse_comment(github.posted[0])
    assert first is not None
    steps = first.payload["steps"]
    assert isinstance(steps, list)
    return [{"name": name, **step} if item["name"] == name else item for item in steps]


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


def _brief_exists(where: str) -> str:
    """Return the failure for a brief-paths SKIP when the T-001 brief exists in `where`."""
    return f"step {ci.BRIEF_PATHS!r} is skipped but docs/briefs/T-001.md exists in the {where}"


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
            request = attest.AttestRequest(7, key, "", NOW)
            with attest.pr_options(github.pr, _options()) as options:
                report = ci.report(repository.root, options, merge=True)
                report = replace(report, findings=[*report.findings, failure])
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
            body = posted.body.replace("12:00:00Z", "12:00:01Z", 1)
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
        self.assertIn("no attestation for head", _failures(findings)[0])
        self.assertIn("ignored 1 comment(s)", _failures(findings)[0])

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
            _repost(github, key, {"steps": _steps_with(github, ci.TEST_WEAKENING, result="FAIL")})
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
            request = attest.VerifyRequest(
                7, ALLOWED_SIGNERS, size.Tier.FULL, "sha256:abc", today=TODAY
            )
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
            arguments = ["attest-verify", "--pr", "7", "--tier", "full"]
            arguments += ["--repository", str(repository.root)]
            with (
                mock.patch("dev_process_tools.__main__.GhCli", return_value=github),
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                exit_code = main(arguments)
        self.assertEqual(exit_code, 2)
        self.assertIn("allowed signers file", errors.getvalue())


class PullRequestInputsTest(unittest.TestCase):
    """Under `ci --attest`, head ref, PR text and approval come from the PR (finding 1)."""

    def test_payload_records_the_inputs_and_skip_reasons(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
        attestation = attest.parse_comment(github.posted[0])
        assert attestation is not None
        payload = attestation.payload
        self.assertEqual(payload["head_ref"], BRANCH)
        self.assertEqual(payload["docs_root"], ".")
        self.assertEqual(payload["brief_dir"], "docs/briefs")
        self.assertIs(payload["test_change_approved"], False)
        self.assertEqual(payload["tier"], "full")
        self.assertEqual(
            payload["steps"],
            [
                {"name": ci.COMMIT_ATTRIBUTION, "result": "PASS"},
                {"name": ci.PR_TEXT_ATTRIBUTION, "result": "PASS"},
                {
                    "name": ci.BRIEF_PATHS,
                    "result": "SKIP",
                    "reason": ci.no_brief_reason(BRANCH),
                },
                {"name": ci.TEST_WEAKENING, "result": "PASS"},
                {"name": ci.document_size_name(size.Tier.FULL), "result": "PASS"},
                {"name": ci.LINKS, "result": "PASS"},
                {"name": ci.SUPPRESSIONS, "result": "PASS"},
            ],
        )

    def test_pr_options_take_head_ref_text_and_label_from_the_pr(self) -> None:
        pull_request = PullRequest(
            7, "main", "a" * 40, "b" * 40, BRANCH, PR_TEXT, (attest.APPROVAL_LABEL,)
        )
        with attest.pr_options(pull_request, _options()) as options:
            self.assertEqual(options.head_ref, BRANCH)
            assert options.pr_text is not None
            self.assertEqual(options.pr_text.read_text(encoding="utf-8"), PR_TEXT)
            self.assertTrue(options.skip_test_weakening)

    def test_run_whose_inputs_are_not_the_prs_is_refused(self) -> None:
        cases = {
            "head ref": replace(_options(), head_ref=""),
            "PR text": replace(_options(), head_ref=BRANCH),
            "label": replace(_options(), head_ref=BRANCH, skip_test_weakening=True),
        }
        for problem, flags in cases.items():
            with self.subTest(problem), GitFixture() as repository, Keys() as keys:
                key = keys.generate("alice")
                _pull_request(repository, keys.allowed_signers({SIGNER: key}))
                github = FakeGitHub(_current(repository))
                with tempfile.TemporaryDirectory() as directory:
                    text = Path(directory) / "pr.txt"
                    text.write_text(PR_TEXT, encoding="utf-8")
                    options = flags if problem == "PR text" else replace(flags, pr_text=text)
                    report = ci.report(repository.root, options, merge=True)
                    request = attest.AttestRequest(7, key, "", NOW)
                    with self.assertRaisesRegex(attest.AttestationRefusedError, problem):
                        attest.attest(report, request, github, repository.root)
                self.assertEqual(github.posted, [])

    def test_approval_label_skips_test_weakening_only_while_the_pr_carries_it(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(replace(_current(repository), labels=(attest.APPROVAL_LABEL,)))
            _attest(repository, github, key)
            labelled = _failures(_verify(repository, github))
            github.pr = replace(github.pr, labels=())
            unlabelled = _failures(_verify(repository, github))
        attestation = attest.parse_comment(github.posted[0])
        assert attestation is not None
        self.assertIs(attestation.payload["test_change_approved"], True)
        self.assertEqual(labelled, [])
        message = f"step {ci.TEST_WEAKENING!r} is skipped but the PR has no "
        self.assertEqual(
            unlabelled,
            [
                "test_change_approved is True in the attestation, expected False",
                message + "'test-change-approved' label",
            ],
        )

    def test_brief_failure_cannot_be_attested(self) -> None:
        """Probe: the head ref comes from the PR, so the brief's FAIL is found and not attested."""
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}), BRIEF)
            github = FakeGitHub(_current(repository))
            arguments = ["ci", "--merge", "--base", "main", "--head", BRANCH, "--tier", "full"]
            arguments += ["--attest", "--pr", "7", "--key", key]
            arguments += ["--repository", str(repository.root)]
            with (
                mock.patch("dev_process_tools.__main__.GhCli", return_value=github),
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                exit_code = main(arguments)
        self.assertEqual(exit_code, 1)
        self.assertIn(f"FAIL {ci.BRIEF_PATHS}", output.getvalue())
        self.assertIn("not attested", output.getvalue())
        self.assertEqual(github.posted, [])
        self.assertEqual(github.statuses, [])

    def test_attribution_in_the_pr_text_cannot_be_attested(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            text = "Add guide\n\nGenerated with ChatGPT\n"
            github = FakeGitHub(replace(_current(repository), text=text))
            with attest.pr_options(github.pr, _options()) as options:
                report = ci.report(repository.root, options, merge=True)
                request = attest.AttestRequest(7, key, "", NOW)
                findings = attest.attest(report, request, github, repository.root)
        self.assertIn((ci.PR_TEXT_ATTRIBUTION, "FAIL", ""), report.verdicts)
        self.assertIn("not attested", findings[0].message)
        self.assertEqual(github.posted, [])


class SkipVerifyTest(unittest.TestCase):
    """`attest-verify` accepts only the skips `ci --attest` can make (finding 1)."""

    def test_dropping_the_head_ref_does_not_hide_a_brief_failure(self) -> None:
        """Probe: a brief-paths FAIL turned into a SKIP by leaving out the head ref fails."""
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}), BRIEF)
            github = FakeGitHub(_current(repository))
            with_head_ref = ci.report(
                repository.root, replace(_options(), head_ref=BRANCH), merge=True
            )
            with attest.pr_options(github.pr, _options()) as options:
                _sign_run(repository, github, key, replace(options, head_ref=""))
            failures = _failures(_verify(repository, github))
        self.assertIn((ci.BRIEF_PATHS, "FAIL", ""), with_head_ref.verdicts)
        self.assertEqual(
            failures,
            [
                f"head_ref is '' in the attestation, expected {BRANCH!r}",
                f"step {ci.BRIEF_PATHS!r} is skipped for \"no brief for branch ''\", "
                "not for a missing brief",
            ],
        )

    def test_brief_skip_fails_when_the_brief_exists(self) -> None:
        """A forged no-brief reason for the right head ref still fails against the base."""
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}), BRIEF)
            github = FakeGitHub(_current(repository))
            with attest.pr_options(github.pr, _options()) as options:
                _sign_run(repository, github, key, replace(options, brief_dir="elsewhere"))
            moved = _failures(_verify(repository, github))
            _repost(github, key, {"brief_dir": "docs/briefs"})
            github.posted.pop(0)
            restored = _failures(_verify(repository, github))
        exists = _brief_exists("base commit")
        self.assertEqual(
            moved, ["brief_dir is 'elsewhere' in the attestation, expected 'docs/briefs'", exists]
        )
        self.assertEqual(restored, [exists])

    def test_brief_skip_fails_when_the_pr_adds_the_brief(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            repository.git("switch", "-q", BRANCH)
            repository.write("docs/briefs/T-001.md", BRIEF.replace("src/", "docs/"))
            repository.commit("Add brief")
            repository.git("switch", "-q", "main")
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            reason = ci.no_brief_reason(BRANCH)
            steps = _steps_with(github, ci.BRIEF_PATHS, result="SKIP", reason=reason)
            _repost(github, key, {"steps": steps})
            github.posted.pop(0)
            failures = _failures(_verify(repository, github))
        self.assertEqual(failures, [_brief_exists("merge tree")])

    def test_branch_without_a_task_id_is_attestable(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}), BRIEF)
            github = FakeGitHub(replace(_current(repository), head_ref="chore/tidy"))
            _attest(repository, github, key)
            findings = _verify(repository, github)
        self.assertEqual(_failures(findings), [])
        self.assertIn("verified", findings[0].message)

    def test_pr_text_skip_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _sign_run(repository, github, key, replace(_options(), head_ref=BRANCH))
            failures = _failures(_verify(repository, github))
        self.assertEqual(
            failures,
            [
                f"step {ci.PR_TEXT_ATTRIBUTION!r} is skipped ('no PR text given'); "
                "that step may not skip"
            ],
        )

    def test_any_other_skip_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            steps = _steps_with(github, ci.LINKS, result="SKIP", reason="no docs")
            _repost(github, key, {"steps": steps})
            failures = _failures(_verify(repository, github))
        self.assertEqual(
            failures, [f"step {ci.LINKS!r} is skipped ('no docs'); that step may not skip"]
        )

    def test_other_docs_root_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            _repost(github, key, {"docs_root": "src"})
            failures = _failures(_verify(repository, github))
        self.assertEqual(failures, ["docs_root is 'src' in the attestation, expected '.'"])

    def test_docs_root_and_brief_dir_given_to_the_verifier_are_used(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            request = attest.VerifyRequest(
                7,
                ALLOWED_SIGNERS,
                size.Tier.FULL,
                docs_root="docs",
                brief_dir="briefs",
                today=TODAY,
            )
            failures = _failures(attest.verify(request, github, repository.root))
        self.assertEqual(
            failures,
            [
                "docs_root is '.' in the attestation, expected 'docs'",
                "brief_dir is 'docs/briefs' in the attestation, expected 'briefs'",
            ],
        )


class StepsAndTierVerifyTest(unittest.TestCase):
    """`attest-verify` requires the tier asked for and the steps `ci` runs (finding 2)."""

    def test_other_tier_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            failures = _failures(_verify(repository, github, size.Tier.LITE))
        self.assertEqual(failures[0], "tier is 'full' in the attestation, expected 'lite'")
        self.assertTrue(failures[1].startswith("steps are "))
        self.assertEqual(len(failures), 2)

    def test_steps_other_than_cis_fail(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            first = attest.parse_comment(github.posted[0])
            assert first is not None
            steps = first.payload["steps"]
            assert isinstance(steps, list)
            variants = {"reordered": steps[::-1], "missing": steps[:-1]}
            results = {}
            for variant, changed in variants.items():
                _repost(github, key, {"steps": changed})
                results[variant] = _failures(_verify(repository, github))
        for variant, failures in results.items():
            with self.subTest(variant):
                self.assertEqual(len(failures), 1)
                self.assertTrue(failures[0].startswith("steps are "))


def _attested(repository: GitFixture, keys: Keys, register: str = "") -> FakeGitHub:
    """Attest a clean PR, with `register` as `lint-suppressions.yaml` on main, and return it."""
    key = keys.generate("alice")
    if register:
        repository.write(suppressions.REGISTER, register)
    _pull_request(repository, keys.allowed_signers({SIGNER: key}))
    github = FakeGitHub(_current(repository))
    _attest(repository, github, key)
    return github


class BindingTest(unittest.TestCase):
    """Each input bound by the brief's binding rule, changed after attesting, fails verify.

    Base, head, tier, tools version, docs root, brief dir and the container digest given
    to the verifier are covered in `VerifyTest`, `SkipVerifyTest` and
    `StepsAndTierVerifyTest`.
    """

    def test_valid_attestation_records_the_pr_text_and_date(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _attested(repository, keys)
            failures = _failures(_verify(repository, github))
        attestation = attest.parse_comment(github.posted[0])
        assert attestation is not None
        self.assertEqual(failures, [])
        self.assertEqual(attestation.payload["pr_text_sha256"], attest.text_digest(PR_TEXT))
        self.assertEqual(attestation.payload["date"], "2026-10-10")

    def test_changed_repository_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _attested(repository, keys)
            github.name = "org/fork"
            failures = _failures(_verify(repository, github))
        self.assertEqual(
            failures, ["repository is 'org/repo' in the attestation, expected 'org/fork'"]
        )

    def test_other_pr_number_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _attested(repository, keys)
            request = attest.VerifyRequest(8, ALLOWED_SIGNERS, size.Tier.FULL, today=TODAY)
            failures = _failures(attest.verify(request, github, repository.root))
        self.assertEqual(failures, ["pr is 7 in the attestation, expected 8"])

    def test_other_merge_tree_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            _repost(github, key, {"merge_tree": "0" * 40})
            failures = _failures(_verify(repository, github))
        self.assertEqual(len(failures), 1)
        self.assertTrue(failures[0].startswith(f"merge_tree is {'0' * 40!r}"))

    def test_changed_head_ref_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _attested(repository, keys)
            github.pr = replace(github.pr, head_ref="impl/T-001-y")
            failures = _failures(_verify(repository, github))
        self.assertEqual(
            failures[0], f"head_ref is {BRANCH!r} in the attestation, expected 'impl/T-001-y'"
        )

    def test_changed_pr_text_fails(self) -> None:
        """Round-3 probe: an AI co-author line added to the body after attesting fails."""
        with GitFixture() as repository, Keys() as keys:
            github = _attested(repository, keys)
            text = PR_TEXT + "\nCo-Authored-By: Claude <noreply@anthropic.com>\n"
            github.pr = replace(github.pr, text=text)
            findings = _verify(repository, github)
            with attest.pr_options(github.pr, _options()) as options:
                now = ci.report(repository.root, options, merge=True)
        self.assertIn((ci.PR_TEXT_ATTRIBUTION, "FAIL", ""), now.verdicts)
        self.assertEqual(
            _failures(findings),
            [
                f"pr_text_sha256 is {attest.text_digest(PR_TEXT)!r} in the attestation, "
                f"expected {attest.text_digest(text)!r}"
            ],
        )

    def test_label_added_after_attesting_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            github = _attested(repository, keys)
            github.pr = replace(github.pr, labels=(attest.APPROVAL_LABEL,))
            failures = _failures(_verify(repository, github))
        self.assertEqual(
            failures,
            [
                "test_change_approved is False in the attestation, expected True",
                f"step {ci.TEST_WEAKENING!r} is 'PASS', but the 'test-change-approved' label "
                "skips it",
            ],
        )

    def test_container_digest_left_out_by_the_verifier_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            with attest.pr_options(github.pr, _options()) as options:
                report = ci.report(repository.root, options, merge=True)
                request = attest.AttestRequest(7, key, "sha256:abc", NOW)
                attest.attest(report, request, github, repository.root)
            failures = _failures(_verify(repository, github))
        self.assertEqual(
            failures, ["container_digest is 'sha256:abc' in the attestation, expected 'none'"]
        )

    def test_changed_skip_reason_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(replace(_current(repository), labels=(attest.APPROVAL_LABEL,)))
            _attest(repository, github, key)
            steps = _steps_with(github, ci.TEST_WEAKENING, result="SKIP", reason="trust me")
            _repost(github, key, {"steps": steps})
            failures = _failures(_verify(repository, github))
        self.assertEqual(
            failures,
            [
                f"step {ci.TEST_WEAKENING!r} is skipped for 'trust me', "
                "not for an approved test change"
            ],
        )

    def test_skip_reason_on_a_pass_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            steps = _steps_with(github, ci.LINKS, result="PASS", reason="no docs")
            _repost(github, key, {"steps": steps})
            failures = _failures(_verify(repository, github))
        self.assertEqual(failures, [f"step {ci.LINKS!r} is 'PASS' but records a skip reason"])

    def test_lint_exception_expired_after_attesting_fails(self) -> None:
        """The date is an input of the lint-exception step that the brief did not list."""
        register = (
            "- path: README.md\n  linter: ruff S603\n  owner: process owner\n"
            "  reason: synthetic\n  expires: 2026-10-15\n"
        )
        with GitFixture() as repository, Keys() as keys:
            github = _attested(repository, keys, register)
            before = _failures(_verify(repository, github, today=datetime.date(2026, 10, 15)))
            after = _failures(_verify(repository, github, today=datetime.date(2026, 10, 16)))
        attestation = attest.parse_comment(github.posted[0])
        assert attestation is not None
        steps = attestation.payload["steps"]
        assert isinstance(steps, list)
        self.assertIn({"name": ci.SUPPRESSIONS, "result": "PASS"}, steps)
        self.assertEqual(before, [])
        self.assertEqual(
            after,
            [
                "lint-suppressions.yaml line 1: expires '2026-10-15' has expired by 2026-10-16; "
                "the run was on 2026-10-10"
            ],
        )

    def test_missing_date_fails(self) -> None:
        with GitFixture() as repository, Keys() as keys:
            key = keys.generate("alice")
            _pull_request(repository, keys.allowed_signers({SIGNER: key}))
            github = FakeGitHub(_current(repository))
            _attest(repository, github, key)
            _repost(github, key, {"date": None})
            failures = _failures(_verify(repository, github))
        self.assertEqual(failures, ["date is None in the attestation, not an ISO date"])


def _foreign_comment(github: FakeGitHub, keys: Keys, kind: str) -> tuple[str, str]:
    """Return (author, body) of a comment that must not count, made from the first one."""
    first = attest.parse_comment(github.posted[0])
    assert first is not None
    as_mallory = attest.canonical({**first.payload, "signer": "mallory"})
    if kind == "forged":
        failed = first.payload_text.replace('"PASS"', '"FAIL"', 1)
        return "mallory", attest.comment_body(failed.replace(SIGNER, "mallory"), first.signature)
    if kind == "copied":
        return "mallory", github.posted[0].body
    if kind == "unsigned":
        return SIGNER, attest.comment_body(first.payload_text, "")
    signature = attest.sign(as_mallory, keys.generate("mallory"), Path())
    return "mallory", attest.comment_body(as_mallory, signature)


class ForeignCommentTest(unittest.TestCase):
    """Comments that fail rule 2 neither pass nor block a valid attestation (round-3 #2)."""

    KINDS = ("forged", "copied", "unsigned", "unknown signer")

    def test_foreign_comment_does_not_block_a_valid_attestation(self) -> None:
        for kind in self.KINDS:
            with self.subTest(kind), GitFixture() as repository, Keys() as keys:
                github = _attested(repository, keys)
                github.post_as(*_foreign_comment(github, keys, kind))
                findings = _verify(repository, github)
                self.assertEqual(_failures(findings), [])
                self.assertEqual(findings[0].location, github.posted[0].url)
                self.assertEqual(len(github.posted), 2)

    def test_foreign_comment_alone_does_not_pass(self) -> None:
        for kind in self.KINDS:
            with self.subTest(kind), GitFixture() as repository, Keys() as keys:
                github = _attested(repository, keys)
                author, body = _foreign_comment(github, keys, kind)
                github.posted = []
                github.post_as(author, body)
                failures = _failures(_verify(repository, github))
                self.assertEqual(len(failures), 1)
                self.assertTrue(failures[0].startswith("no attestation for head"))
                self.assertIn("ignored 1 comment(s)", failures[0])


class AttestCommandLineTest(unittest.TestCase):
    def test_inputs_the_pr_decides_cannot_be_passed_with_attest(self) -> None:
        for flag in (["--head-ref", BRANCH], ["--pr-text", "pr.txt"], ["--skip-test-weakening"]):
            with self.subTest(flag[0]):
                arguments = ["ci", "--merge", "--base", "main", "--attest", "--pr", "7", *flag]
                with (
                    mock.patch("dev_process_tools.__main__.GhCli") as gh_cli,
                    contextlib.redirect_stderr(io.StringIO()) as errors,
                ):
                    exit_code = main(arguments)
                self.assertEqual(exit_code, 2)
                self.assertIn(f"takes {flag[0]} from the PR", errors.getvalue())
                gh_cli.assert_not_called()

    def test_verify_needs_a_tier(self) -> None:
        with (
            contextlib.redirect_stderr(io.StringIO()) as errors,
            self.assertRaises(SystemExit) as exit_,
        ):
            main(["attest-verify", "--pr", "7"])
        self.assertEqual(exit_.exception.code, 2)
        self.assertIn("--tier", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
