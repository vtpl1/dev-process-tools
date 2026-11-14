"""PRC-04: the merge agent merges a PR only when every check of the merge rule passes.

Guidelines `process/source-control-and-release.md` §2.3. Every input that grants authority
(allowed signers, code owners, the brief) is read from the PR's base commit, so a PR
cannot grant itself an approver, an owner or merge authority.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from dev_process_tools import attest, ci
from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import diff_names, file_at
from dev_process_tools.github import Comment, MergeGitHub, PullRequest, Review

__all__ = [
    "CODEOWNERS_PATHS",
    "MERGE_AUTHORITY",
    "PASSING_VERDICTS",
    "RULE",
    "GateRequest",
    "check",
    "code_owners",
    "human_logins",
]

RULE = "PRC-04"
CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
PASSING_VERDICTS = ("**Verdict:** Pass", "**Verdict:** Pass with minor findings")
MERGE_AUTHORITY = "merge agent merges"
_VERDICT = "**Verdict:**"
_WILDCARDS = {"**/": "(?:.*/)?", "/**": "/.*", "**": ".*", "*": "[^/]*", "?": "[^/]"}
_MERGEABLE = "MERGEABLE"
_AUTHORITY_ROW = re.compile(r"^\|\s*Commit authority\s*\|(.*)\|\s*$", re.IGNORECASE | re.MULTILINE)

HUMAN_APPROVAL = "human approval"
CODE_OWNERS = "code owners"
ATTESTATION = "attestation"
VERIFIER = "verifier"
UP_TO_DATE = "up to date and mergeable"
BRIEF = "brief"


@dataclass(frozen=True, slots=True)
class GateRequest:
    """The attestation check's inputs (as for `attest-verify`), and whether to merge."""

    verify: attest.VerifyRequest
    merge: bool = False


@dataclass(frozen=True, slots=True)
class _Pr:
    """Everything the checks read about the PR, fetched once."""

    pull_request: PullRequest
    author: str
    mergeable: str
    comments: list[Comment]
    reviews: list[Review]
    repository: Path


def _key(login: str) -> str:
    """GitHub logins are case-insensitive."""
    return login.casefold()


def human_logins(allowed_signers: str) -> set[str]:
    """Return the principals of an allowed signers file, case-folded.

    A principal pattern with a wildcard or negation names no one in particular, so it
    makes no login human.
    """
    names = set()
    for line in allowed_signers.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for name in stripped.split()[0].split(","):
            if name and not any(character in name for character in "*?!"):
                names.add(_key(name))
    return names


def _humans(pr: _Pr, allowed_signers: str) -> set[str]:
    text = file_at(pr.pull_request.base_sha, allowed_signers, pr.repository)
    if text is None:
        raise attest.AllowedSignersMissingError(allowed_signers, pr.pull_request.base_sha)
    return human_logins(text)


def _approval_ignored(review: Review, pr: _Pr, humans: set[str]) -> str:
    """Return why the newest review of a login does not count, or "" when it does."""
    if review.state != "APPROVED":
        return f"newest review is {review.state}"
    if review.commit_id != pr.pull_request.head_sha:
        return f"approved {review.commit_id}, not the head"
    if _key(review.author) == _key(pr.author):
        return "is the PR author"
    if _key(review.author) not in humans:
        return "is not in the allowed signers file"
    return ""


def _approvers(pr: _Pr, humans: set[str]) -> tuple[list[str], list[str]]:
    """Return the logins whose approval counts, and why each other reviewer's does not."""
    newest: dict[str, Review] = {}
    for review in pr.reviews:
        if review.state != "PENDING":
            newest[_key(review.author)] = review
    approvers, ignored = [], []
    for review in newest.values():
        reason = _approval_ignored(review, pr, humans)
        if reason:
            ignored.append(f"{review.author} ({reason})")
        else:
            approvers.append(review.author)
    return approvers, ignored


def _human_approval(approvers: list[str], ignored: list[str], pr: _Pr) -> str:
    if approvers:
        return ""
    message = f"no human approved head {pr.pull_request.head_sha}"
    return f"{message}; ignored: {', '.join(ignored)}" if ignored else message


def _pattern(pattern: str) -> re.Pattern[str]:
    """Translate a CODEOWNERS pattern (gitignore syntax, as GitHub reads it) to a regex.

    A pattern with a slash before its end is anchored at the root, otherwise it matches
    at any depth. A trailing slash matches everything below a directory; a last segment
    without wildcards also matches everything below it; `docs/*` matches only direct
    children.
    """
    directory = pattern.endswith("/")
    body = pattern.strip("/")
    anchored = pattern.startswith("/") or "/" in body
    tokens = re.split(r"(\*\*/|/\*\*$|\*\*|\*|\?)", body)
    parts = [_WILDCARDS.get(token, re.escape(token)) for token in tokens]
    last = body.rsplit("/", 1)[-1]
    if directory:
        suffix = "/.*"
    elif "*" in last or "?" in last:
        suffix = ""
    else:
        suffix = "(?:/.*)?"
    prefix = "" if anchored else "(?:.*/)?"
    return re.compile(f"^{prefix}{''.join(parts)}{suffix}$")


def code_owners(text: str, path: str) -> tuple[str, ...] | None:
    """Return the owners of the last CODEOWNERS rule matching `path`, or None if none does."""
    owners: tuple[str, ...] | None = None
    for line in text.splitlines():
        fields = line.split("#", 1)[0].split()
        if fields and _pattern(fields[0]).match(path):
            owners = tuple(fields[1:])
    return owners


class _Owners:
    """Resolves CODEOWNERS owners to logins, asking GitHub for each team once."""

    def __init__(self, github: MergeGitHub) -> None:
        self._github = github
        self._teams: dict[str, set[str]] = {}

    def logins(self, owner: str) -> set[str]:
        """Return the logins an owner stands for; an e-mail owner stands for none."""
        if not owner.startswith("@"):
            return set()
        name = owner.removeprefix("@")
        if "/" not in name:
            return {_key(name)}
        if name not in self._teams:
            organisation, team = name.split("/", 1)
            members = self._github.team_members(organisation, team)
            self._teams[name] = {_key(member) for member in members}
        return self._teams[name]


def _code_owners(approvers: list[str], pr: _Pr, github: MergeGitHub) -> str:
    base = pr.pull_request.base_sha
    texts = (file_at(base, path, pr.repository) for path in CODEOWNERS_PATHS)
    text = next((item for item in texts if item is not None), None)
    if text is None:
        return ""
    approved = {_key(login) for login in approvers}
    resolver = _Owners(github)
    unapproved = []
    for path in diff_names(base, pr.pull_request.head_sha, pr.repository):
        owners = code_owners(text, path)
        if not owners:
            continue
        if not any(approved & resolver.logins(owner) for owner in owners):
            unapproved.append(f"{path} ({' '.join(owners)})")
    if unapproved:
        return f"no code owner approved {'; '.join(unapproved)}"
    return ""


def _attestation(verification: attest.Verification) -> str:
    failures = [f.message for f in verification.findings if f.level is Level.FAIL]
    if failures:
        return f"attest-verify fails: {'; '.join(failures)}"
    return ""


def _names(text: str, sha: str) -> bool:
    return re.search(rf"(?<![0-9a-fA-F]){re.escape(sha)}(?![0-9a-fA-F])", text) is not None


def _verifier(pr: _Pr) -> str:
    """The newest verification report naming the head must record a pass."""
    head = pr.pull_request.head_sha
    reports = [
        comment
        for comment in pr.comments
        if comment.body.lstrip().startswith(_VERDICT) and _names(comment.body, head)
    ]
    if not reports:
        return f"no verification report names head {head}"
    verdict = reports[-1].body.lstrip().splitlines()[0].strip()
    if verdict not in PASSING_VERDICTS:
        return f"the newest verification report of head {head} records {verdict!r}"
    return ""


def _up_to_date(pr: _Pr, verification: attest.Verification) -> str:
    problems = []
    if pr.mergeable != _MERGEABLE:
        problems.append(f"GitHub reports the PR as {pr.mergeable}, not {_MERGEABLE}")
    base = pr.pull_request.base_sha
    if verification.attestation is None:
        problems.append("no attestation counts, so its base cannot match the current base")
    elif verification.attestation.payload.get("base") != base:
        attested = verification.attestation.payload.get("base")
        problems.append(f"the attestation's base {attested} is not the current base {base}")
    return "; ".join(problems)


def _brief(pr: _Pr, brief_dir: str) -> str:
    head_ref = pr.pull_request.head_ref
    task = ci.task_id(head_ref)
    if not task:
        return f"branch {head_ref!r} names no task, so it has no brief"
    brief = PurePosixPath(brief_dir, f"{task}.md").as_posix()
    text = file_at(pr.pull_request.base_sha, brief, pr.repository)
    if text is None:
        return f"brief {brief} is not in the base commit"
    row = _AUTHORITY_ROW.search(text)
    if row is None:
        return f"brief {brief} has no 'Commit authority' row"
    if MERGE_AUTHORITY not in row.group(1).casefold():
        return (
            f"brief {brief} does not grant merge: its commit authority is {row.group(1).strip()!r}"
        )
    return ""


def _findings(location: str, results: Iterable[tuple[str, str]]) -> list[Finding]:
    return [
        Finding(Level.FAIL, RULE, location, f"{name}: {problem}")
        if problem
        else Finding(Level.INFO, RULE, location, f"{name}: pass")
        for name, problem in results
    ]


def _merge_body(approvers: list[str], verification: attest.Verification) -> str:
    lines = [f"Approved-by: {login}" for login in approvers]
    if verification.attestation is not None:
        lines.append(f"Attestation: {verification.attestation.url}")
    return "\n".join(lines)


def check(request: GateRequest, github: MergeGitHub, repository: Path) -> list[Finding]:
    """Run every check of the merge rule; with `request.merge`, merge only if all pass.

    Raises AllowedSignersMissingError when the PR's base commit has no allowed signers file.
    """
    number = request.verify.number
    state = github.merge_state(number)
    pr = _Pr(
        github.pull_request(number),
        state.author,
        state.mergeable,
        github.comments(number),
        github.reviews(number),
        repository,
    )
    verification = attest.verification(request.verify, github, repository)
    approvers, ignored = _approvers(pr, _humans(pr, request.verify.allowed_signers))
    location = f"PR #{number}"
    findings = _findings(
        location,
        [
            (HUMAN_APPROVAL, _human_approval(approvers, ignored, pr)),
            (CODE_OWNERS, _code_owners(approvers, pr, github)),
            (ATTESTATION, _attestation(verification)),
            (VERIFIER, _verifier(pr)),
            (UP_TO_DATE, _up_to_date(pr, verification)),
            (BRIEF, _brief(pr, request.verify.brief_dir)),
        ],
    )
    if any(finding.level is Level.FAIL for finding in findings):
        return [*findings, Finding(Level.INFO, RULE, location, "not merged: a check failed")]
    head = pr.pull_request.head_sha
    if not request.merge:
        message = f"every check passes for head {head}; not merged (no --merge)"
        return [*findings, Finding(Level.INFO, RULE, location, message)]
    github.merge(number, head, _merge_body(approvers, verification))
    return [*findings, Finding(Level.INFO, RULE, location, f"merged head {head}")]
