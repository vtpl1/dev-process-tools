"""PRC-06: attest a passing local `ci --merge` run, and verify that attestation before merging.

The attestation binds the run to every input that can change a step's result, signed with
the human's SSH key (guidelines `process/source-control-and-release.md` §3.1). `verify`
re-reads each input from the repository and the PR and fails on any difference, so it
passes only if the same checks on the same inputs would give the same results now.
"""

import datetime
import hashlib
import json
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from dev_process_tools import __version__, ci, size, suppressions
from dev_process_tools.ci import CiOptions, CiReport
from dev_process_tools.findings import Finding, Level, ToolError
from dev_process_tools.git import ProgramError, config_value, file_at, merge_tree, run_program
from dev_process_tools.github import Comment, GitHub, PullRequest

__all__ = [
    "APPROVAL_LABEL",
    "MARKER",
    "NAMESPACE",
    "NO_DIGEST",
    "PAYLOAD_VERSION",
    "RULE",
    "STATUS_CONTEXT",
    "AllowedSignersMissingError",
    "AttestRequest",
    "Attestation",
    "AttestationRefusedError",
    "SigningKeyMissingError",
    "Verification",
    "VerifyRequest",
    "attest",
    "canonical",
    "comment_body",
    "parse_comment",
    "pr_options",
    "sign",
    "signature_verifies",
    "text_digest",
    "verification",
    "verify",
]

RULE = "PRC-06"
MARKER = "<!-- dev-process-tools attestation v1 -->"
NAMESPACE = "dev-process-tools"
PAYLOAD_VERSION = 1
STATUS_CONTEXT = "process"
NO_DIGEST = "none"
APPROVAL_LABEL = "test-change-approved"
_BLOCK = re.compile(r"^```(json|sshsig)[ \t]*\r?\n(.*?)\r?\n```[ \t]*$", re.MULTILINE | re.DOTALL)


class SigningKeyMissingError(ToolError):
    """Neither `--key` nor `git config user.signingkey` names a key."""

    def __init__(self) -> None:
        super().__init__("no signing key: pass --key or set git config user.signingkey")


class AttestationRefusedError(ToolError):
    """The run cannot be attested: it does not match the pull request as it is now."""


class AllowedSignersMissingError(ToolError):
    """The base commit has no allowed signers file."""

    def __init__(self, path: str, commit: str) -> None:
        super().__init__(f"allowed signers file {path} not found in base commit {commit}")


@dataclass(frozen=True, slots=True)
class Attestation:
    """A posted attestation: its author, the signed payload text, its parsed form and signature."""

    url: str
    author: str
    payload_text: str
    payload: dict[str, object]
    signature: str


def canonical(payload: dict[str, object]) -> str:
    """Return the canonical JSON form that is signed: sorted keys, no spaces."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def text_digest(text: str) -> str:
    """Return the SHA-256 of `text` as UTF-8, in hex; the payload binds the PR text by it."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _key_file(key: str, directory: Path) -> Path:
    if key.startswith("key::"):
        public = directory / "signing-key.pub"
        public.write_text(key.removeprefix("key::") + "\n", encoding="utf-8")
        return public
    return Path(key).expanduser()


def sign(payload_text: str, key: str, repository: Path) -> str:
    """Return the armoured SSH signature of `payload_text` in the attestation namespace.

    `key` is a key file path or a git `key::` literal; a public key needs its private key
    in the SSH agent.
    """
    with tempfile.TemporaryDirectory(prefix="dev-process-tools-") as directory:
        key_file = _key_file(key, Path(directory))
        arguments = ["-Y", "sign", "-q", "-f", str(key_file), "-n", NAMESPACE]
        return run_program("ssh-keygen", arguments, repository, payload_text).strip()


def signature_verifies(
    payload_text: str, signature: str, signer: str, allowed_signers: Path
) -> bool:
    """Return True if `signer` made `signature` over `payload_text` and is an allowed signer."""
    with tempfile.TemporaryDirectory(prefix="dev-process-tools-") as directory:
        signature_file = Path(directory) / "payload.sig"
        signature_file.write_text(signature + "\n", encoding="utf-8", newline="\n")
        arguments = ["-Y", "verify", "-f", str(allowed_signers.resolve()), "-I", signer]
        arguments += ["-n", NAMESPACE, "-s", str(signature_file)]
        try:
            run_program("ssh-keygen", arguments, Path(directory), payload_text)
        except ProgramError:
            return False
    return True


def comment_body(payload_text: str, signature: str) -> str:
    """Return the PR comment that carries an attestation."""
    return f"{MARKER}\n\n```json\n{payload_text}\n```\n\n```sshsig\n{signature}\n```\n"


def parse_comment(comment: Comment) -> Attestation | None:
    """Return the attestation a comment carries, or None if it carries none or is malformed."""
    if not comment.body.lstrip().startswith(MARKER):
        return None
    blocks = {kind: text.strip() for kind, text in _BLOCK.findall(comment.body)}
    if "json" not in blocks or "sshsig" not in blocks:
        return None
    try:
        payload = json.loads(blocks["json"])
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    signature = "\n".join(line.strip() for line in blocks["sshsig"].splitlines())
    return Attestation(comment.url, comment.author, blocks["json"], payload, signature)


@contextmanager
def pr_options(pull_request: PullRequest, options: CiOptions) -> Iterator[CiOptions]:
    """Yield `options` with every input that decides what `ci` checks taken from the PR.

    Head ref, PR text and the test-change approval come from the PR, never from flags, so
    an attested run cannot skip a step by leaving an input out. The PR text file exists
    until the context exits.
    """
    with tempfile.TemporaryDirectory(prefix="dev-process-tools-") as directory:
        text_file = Path(directory) / "pr.txt"
        text_file.write_text(pull_request.text, encoding="utf-8")
        yield replace(
            options,
            head_ref=pull_request.head_ref,
            pr_text=text_file,
            skip_test_weakening=APPROVAL_LABEL in pull_request.labels,
        )


def _input_problem(options: CiOptions, pull_request: PullRequest) -> str:
    if options.head_ref != pull_request.head_ref:
        return f"head ref {options.head_ref!r} is not the PR head ref {pull_request.head_ref!r}"
    if options.pr_text is None or options.pr_text.read_text(encoding="utf-8") != pull_request.text:
        return "PR text is not the PR's title and body"
    if options.skip_test_weakening != (APPROVAL_LABEL in pull_request.labels):
        return f"test-weakening skip does not match the PR's {APPROVAL_LABEL!r} label"
    return ""


def _step(name: str, verdict: str, reason: str) -> dict[str, str]:
    if verdict == "SKIP":
        return {"name": name, "result": verdict, "reason": reason}
    return {"name": name, "result": verdict}


def _payload(report: CiReport, repository: str, number: int, signer: str) -> dict[str, object]:
    options = report.options
    return {
        "version": PAYLOAD_VERSION,
        "repository": repository,
        "pr": number,
        "base": report.base,
        "head": report.head,
        "head_ref": options.head_ref,
        "docs_root": options.docs_root,
        "brief_dir": options.brief_dir,
        "test_change_approved": options.skip_test_weakening,
        "date": options.today.isoformat(),
        "tools_version": __version__,
        "tier": options.tier.value,
        "steps": [_step(*verdict) for verdict in report.verdicts],
        "signer": signer,
    }


@dataclass(frozen=True, slots=True)
class AttestRequest:
    """What `attest` signs and where it posts it."""

    number: int
    key: str
    container_digest: str
    now: datetime.datetime


def attest(
    report: CiReport, request: AttestRequest, github: GitHub, repository: Path
) -> list[Finding]:
    """Sign a passing run, post it as a PR comment and set the `process` status on its head.

    A run with failures is not attested. Raises AttestationRefusedError when the run does
    not match the PR as it is now, or its inputs did not come from the PR (`pr_options`).
    """
    failures = sum(finding.level is Level.FAIL for finding in report.findings)
    if failures:
        message = f"not attested: the run has {failures} failure(s)"
        return [Finding(Level.INFO, RULE, f"PR #{request.number}", message)]
    pull_request = github.pull_request(request.number)
    if report.head != pull_request.head_sha:
        message = f"head {report.head} is not the PR head {pull_request.head_sha}; push first"
        raise AttestationRefusedError(message)
    if report.base != pull_request.base_sha:
        message = f"base {report.base} is not the tip of {pull_request.base_ref}; fetch first"
        raise AttestationRefusedError(message)
    message = _input_problem(report.options, pull_request)
    if message:
        message += "; run ci --attest"
        raise AttestationRefusedError(message)
    key = request.key or config_value("user.signingkey", repository)
    if not key:
        raise SigningKeyMissingError
    payload = _payload(report, github.repository(), request.number, github.login())
    payload["pr_text_sha256"] = text_digest(pull_request.text)
    payload["merge_tree"] = merge_tree(report.base, report.head, repository)
    payload["container_digest"] = request.container_digest or NO_DIGEST
    payload["time"] = request.now.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload_text = canonical(payload)
    body = comment_body(payload_text, sign(payload_text, key, repository))
    url = github.post_comment(request.number, body)
    github.set_status(report.head, STATUS_CONTEXT, url, f"attested by {payload['signer']}")
    return [Finding(Level.INFO, RULE, url, f"attested {report.head} as {payload['signer']}")]


@dataclass(frozen=True, slots=True)
class VerifyRequest:
    """What `verify` checks against.

    `allowed_signers` is a repository path, read from the PR's base commit so that the PR
    cannot add its own signer. `tier`, `docs_root` and `brief_dir` are what the
    repository's `ci` run uses, and `container_digest` the pinned dev container (empty for
    none); the attested run must have used the same. `today` is the verify date: a lint
    exception that has expired by then would fail `ci` now.
    """

    number: int
    allowed_signers: str
    tier: size.Tier
    container_digest: str = ""
    docs_root: str = "."
    brief_dir: str = "docs/briefs"
    today: datetime.date = field(kw_only=True)


def _counts(attestation: Attestation, allowed_signers: Path) -> bool:
    """Return True if the comment's author is its signer, listed, with a verifying signature.

    `ssh-keygen -Y verify -I <signer>` checks both that the signer is listed in the allowed
    signers file and that the signature is that signer's.
    """
    signer = attestation.payload.get("signer")
    return (
        isinstance(signer, str)
        and attestation.author == signer
        and signature_verifies(
            attestation.payload_text, attestation.signature, signer, allowed_signers
        )
    )


@dataclass(frozen=True, slots=True)
class _Context:
    """The PR as it is now, and what the verifier was asked to check, for judging skips."""

    request: VerifyRequest
    pull_request: PullRequest
    merge_tree: str
    repository: Path


def _brief_skip_problem(reason: object, context: _Context) -> str:
    """A brief-paths SKIP is valid only when the head ref names no task brief.

    The brief must be absent both at the base commit and in the merge tree `ci` checks.
    """
    head_ref = context.pull_request.head_ref
    if reason != ci.no_brief_reason(head_ref):
        return f"step {ci.BRIEF_PATHS!r} is skipped for {reason!r}, not for a missing brief"
    task = ci.task_id(head_ref)
    if not task:
        return ""
    brief = PurePosixPath(context.request.brief_dir, f"{task}.md").as_posix()
    trees = {"base commit": context.pull_request.base_sha, "merge tree": context.merge_tree}
    present = [
        where
        for where, tree in trees.items()
        if file_at(tree, brief, context.repository) is not None
    ]
    if present:
        return f"step {ci.BRIEF_PATHS!r} is skipped but {brief} exists in the {present[0]}"
    return ""


def _skip_problem(name: object, reason: object, context: _Context) -> str:
    """Return why a SKIP is not acceptable, or an empty string when it is.

    Under `ci --attest` the PR text always exists, so its step never skips. Only an
    approved test change or a head ref without a task brief may skip a step.
    """
    if name == ci.TEST_WEAKENING:
        if reason != ci.APPROVED_TEST_CHANGE_REASON:
            return f"step {name!r} is skipped for {reason!r}, not for an approved test change"
        if APPROVAL_LABEL in context.pull_request.labels:
            return ""
        return f"step {name!r} is skipped but the PR has no {APPROVAL_LABEL!r} label"
    if name == ci.BRIEF_PATHS:
        return _brief_skip_problem(reason, context)
    return f"step {name!r} is skipped ({reason!r}); that step may not skip"


def _run_problems(payload: dict[str, object], context: _Context) -> list[str]:
    """Return why the attested run is not a full passing run of the steps `ci` runs."""
    steps = payload.get("steps")
    if not isinstance(steps, list) or not steps:
        return ["the attestation records no steps"]
    problems = []
    names = [step.get("name") if isinstance(step, dict) else step for step in steps]
    expected = ci.step_names(context.request.tier)
    if names != expected:
        problems.append(f"steps are {names!r}, not the steps ci runs: {expected!r}")
    approved = APPROVAL_LABEL in context.pull_request.labels
    for step in steps:
        if not isinstance(step, dict):
            continue
        name, result = step.get("name"), step.get("result")
        if result != "SKIP" and "reason" in step:
            problems.append(f"step {name!r} is {result!r} but records a skip reason")
        if name == ci.TEST_WEAKENING and approved and result != "SKIP":
            problems.append(
                f"step {name!r} is {result!r}, but the {APPROVAL_LABEL!r} label skips it"
            )
        if result == "SKIP":
            problem = _skip_problem(name, step.get("reason"), context)
            if problem:
                problems.append(problem)
        elif result != "PASS":
            problems.append(f"step {name!r} is {result!r}, not a pass")
    return problems


def _date_problems(payload: dict[str, object], context: _Context) -> list[str]:
    """Return why the lint-exception step would not pass on the verify date.

    That step's only input besides the merge tree is the date: an exception that expires
    after the attested run fails `ci` from its expiry on.
    """
    date = payload.get("date")
    try:
        datetime.date.fromisoformat(date if isinstance(date, str) else "")
    except ValueError:
        return [f"date is {date!r} in the attestation, not an ISO date"]
    text = file_at(context.merge_tree, suppressions.REGISTER, context.repository)
    if text is None:
        return []
    today = context.request.today.isoformat()
    return [
        f"{suppressions.REGISTER} {entry} has expired by {today}; the run was on {date}"
        for entry in suppressions.expired_entries(text, context.request.today)
    ]


def _allowed_signers_file(
    request: VerifyRequest, base: str, repository: Path, directory: Path
) -> Path:
    text = file_at(base, request.allowed_signers, repository)
    if text is None:
        raise AllowedSignersMissingError(request.allowed_signers, base)
    path = directory / "allowed_signers"
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _mismatches(
    attestation: Attestation, expected: dict[str, object]
) -> list[tuple[str, object, object]]:
    return [
        (field, attestation.payload.get(field), value)
        for field, value in expected.items()
        if attestation.payload.get(field) != value
    ]


@dataclass(frozen=True, slots=True)
class Verification:
    """The findings of `verify`, and the attestation it judged (None when none counted)."""

    findings: list[Finding]
    attestation: Attestation | None


def verify(request: VerifyRequest, github: GitHub, repository: Path) -> list[Finding]:
    """Check the newest attestation of the PR's current head against the PR as it is now.

    Only comments posted by the payload's signer, a listed signer whose signature verifies,
    count; any other comment is ignored and cannot block a valid one. Raises
    AllowedSignersMissingError when the PR's base commit has no allowed signers file.
    """
    return verification(request, github, repository).findings


def verification(
    request: VerifyRequest, github: GitHub, repository: Path, signer: str = ""
) -> Verification:
    """Run `verify` and also return the attestation it judged.

    With `signer`, only that login's attestations count (logins compare case-insensitively),
    so the result says whether that human's own run passes `attest-verify`.
    """
    pull_request = github.pull_request(request.number)
    with tempfile.TemporaryDirectory(prefix="dev-process-tools-") as directory:
        allowed_signers = _allowed_signers_file(
            request, pull_request.base_sha, repository, Path(directory)
        )
        signed = _Signed(allowed_signers, signer)
        return _verify(request, pull_request, signed, github, repository)


@dataclass(frozen=True, slots=True)
class _Signed:
    """The allowed signers file, and the one signer whose attestations count ("" for any)."""

    allowed_signers: Path
    signer: str


def _by_signer(attestation: Attestation, signer: str) -> bool:
    named = attestation.payload.get("signer")
    return not signer or (isinstance(named, str) and named.casefold() == signer.casefold())


def _verify(
    request: VerifyRequest,
    pull_request: PullRequest,
    signed: _Signed,
    github: GitHub,
    repository: Path,
) -> Verification:
    location = f"PR #{request.number}"
    found = [parse_comment(comment) for comment in github.comments(request.number)]
    attestations = [item for item in found if item is not None]
    head = pull_request.head_sha
    for_head = [
        item
        for item in attestations
        if item.payload.get("head") == head and _by_signer(item, signed.signer)
    ]
    counted = [item for item in for_head if _counts(item, signed.allowed_signers)]
    if not counted:
        message = f"no attestation for head {head}"
        if signed.signer:
            message += f" by {signed.signer}"
        if for_head:
            message += (
                f"; ignored {len(for_head)} comment(s) not posted by a listed signer"
                " with a signature that verifies against the allowed signers"
            )
        elif attestations:
            message += f"; the newest is for {attestations[-1].payload.get('head')}"
        return Verification([Finding(Level.FAIL, RULE, location, message)], None)
    attestation = counted[-1]
    findings = []
    signer = attestation.payload.get("signer")
    current_tree = merge_tree(pull_request.base_sha, pull_request.head_sha, repository)
    expected: dict[str, object] = {
        "version": PAYLOAD_VERSION,
        "repository": github.repository(),
        "pr": request.number,
        "base": pull_request.base_sha,
        "merge_tree": current_tree,
        "head_ref": pull_request.head_ref,
        "pr_text_sha256": text_digest(pull_request.text),
        "test_change_approved": APPROVAL_LABEL in pull_request.labels,
        "docs_root": request.docs_root,
        "brief_dir": request.brief_dir,
        "tools_version": __version__,
        "container_digest": request.container_digest or NO_DIGEST,
        "tier": request.tier.value,
    }
    for name, attested, current in _mismatches(attestation, expected):
        message = f"{name} is {attested!r} in the attestation, expected {current!r}"
        findings.append(Finding(Level.FAIL, RULE, attestation.url, message))
    context = _Context(request, pull_request, current_tree, repository)
    problems = [
        *_run_problems(attestation.payload, context),
        *_date_problems(attestation.payload, context),
    ]
    findings.extend(Finding(Level.FAIL, RULE, attestation.url, problem) for problem in problems)
    if not findings:
        message = f"attestation of {pull_request.head_sha} by {signer} verified"
        findings.append(Finding(Level.INFO, RULE, attestation.url, message))
    return Verification(findings, attestation)
