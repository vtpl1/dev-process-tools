"""PRC-06: attest a passing local `ci --merge` run, and verify that attestation before merging.

The attestation binds the run to its content: the merge tree of head into base, the tools
version and the container digest, signed with the human's SSH key (guidelines
`process/source-control-and-release.md` §3.1).
"""

import datetime
import json
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from dev_process_tools import __version__, ci, size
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
    "VerifyRequest",
    "attest",
    "canonical",
    "comment_body",
    "parse_comment",
    "pr_options",
    "sign",
    "signature_verifies",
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
    repository's `ci` run uses; the attested run must have used the same.
    """

    number: int
    allowed_signers: str
    tier: size.Tier
    container_digest: str = ""
    docs_root: str = "."
    brief_dir: str = "docs/briefs"


def _newest_for_head(attestations: list[Attestation], head: str) -> Attestation | None:
    matching = [item for item in attestations if item.payload.get("head") == head]
    return matching[-1] if matching else None


def _by_signer(attestation: Attestation) -> bool:
    """Only the signer may post their attestation; anyone else's comment is ignored."""
    return attestation.author == attestation.payload.get("signer")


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
    for step in steps:
        if not isinstance(step, dict):
            continue
        name, result = step.get("name"), step.get("result")
        if result == "SKIP":
            problem = _skip_problem(name, step.get("reason"), context)
            if problem:
                problems.append(problem)
        elif result != "PASS":
            problems.append(f"step {name!r} is {result!r}, not a pass")
    return problems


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


def verify(request: VerifyRequest, github: GitHub, repository: Path) -> list[Finding]:
    """Check the newest attestation of the PR's current head against the PR as it is now.

    Only comments posted by the payload's signer count. Raises AllowedSignersMissingError
    when the PR's base commit has no allowed signers file.
    """
    pull_request = github.pull_request(request.number)
    with tempfile.TemporaryDirectory(prefix="dev-process-tools-") as directory:
        allowed_signers = _allowed_signers_file(
            request, pull_request.base_sha, repository, Path(directory)
        )
        return _verify(request, pull_request, allowed_signers, github, repository)


def _verify(
    request: VerifyRequest,
    pull_request: PullRequest,
    allowed_signers: Path,
    github: GitHub,
    repository: Path,
) -> list[Finding]:
    location = f"PR #{request.number}"
    found = [parse_comment(comment) for comment in github.comments(request.number)]
    attestations = [item for item in found if item is not None and _by_signer(item)]
    attestation = _newest_for_head(attestations, pull_request.head_sha)
    if attestation is None:
        message = f"no attestation for head {pull_request.head_sha}"
        if attestations:
            message += f"; the newest is for {attestations[-1].payload.get('head')}"
        return [Finding(Level.FAIL, RULE, location, message)]
    findings = []
    signer = attestation.payload.get("signer")
    if not isinstance(signer, str) or not signature_verifies(
        attestation.payload_text, attestation.signature, signer, allowed_signers
    ):
        message = f"signature by {signer!r} does not verify against the allowed signers"
        findings.append(Finding(Level.FAIL, RULE, attestation.url, message))
    current_tree = merge_tree(pull_request.base_sha, pull_request.head_sha, repository)
    expected: dict[str, object] = {
        "version": PAYLOAD_VERSION,
        "repository": github.repository(),
        "pr": request.number,
        "base": pull_request.base_sha,
        "merge_tree": current_tree,
        "head_ref": pull_request.head_ref,
        "docs_root": request.docs_root,
        "brief_dir": request.brief_dir,
        "tools_version": __version__,
        "tier": request.tier.value,
    }
    if request.container_digest:
        expected["container_digest"] = request.container_digest
    for field, attested, current in _mismatches(attestation, expected):
        message = f"{field} is {attested!r} in the attestation, expected {current!r}"
        findings.append(Finding(Level.FAIL, RULE, attestation.url, message))
    findings.extend(
        Finding(Level.FAIL, RULE, attestation.url, problem)
        for problem in _run_problems(
            attestation.payload, _Context(request, pull_request, current_tree, repository)
        )
    )
    if not findings:
        message = f"attestation of {pull_request.head_sha} by {signer} verified"
        findings.append(Finding(Level.INFO, RULE, attestation.url, message))
    return findings
