"""PRC-04: the merge agent merges a PR only when every check of the merge rule passes.

Guidelines `process/source-control-and-release.md` §2.3. Every input that grants authority
(allowed signers, verifiers, code owners, the brief) is read from the PR's base commit, and
that base must be the default branch, so a PR cannot grant itself an approver, a verifier,
an owner or merge authority.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, fields
from pathlib import Path, PurePosixPath

from dev_process_tools import attest, ci
from dev_process_tools.findings import Finding, Level
from dev_process_tools.git import diff_names, file_at, first_commit
from dev_process_tools.github import Comment, MergeGitHub, PullRequest, Review

__all__ = [
    "CODEOWNERS_PATHS",
    "MERGE_AUTHORITY",
    "PASSING_VERDICTS",
    "RULE",
    "VERIFIERS_PATH",
    "GateRequest",
    "check",
    "code_owners",
    "critical_rules",
    "human_logins",
    "verifier_logins",
]

RULE = "PRC-04"
CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
PASSING_VERDICTS = ("**Verdict:** Pass", "**Verdict:** Pass with minor findings")
MERGE_AUTHORITY = "merge agent merges after human approval"
VERIFIERS_PATH = ".github/verifiers"
_WILDCARDS = {"**/": "(?:.*/)?", "/**": "/.*", "**": ".*", "*": "[^/]*", "?": "[^/]"}
_MERGEABLE = "MERGEABLE"
_CRITICAL_AREA = re.compile(r"(?<![0-9A-Za-z])CA-[0-9]+(?![0-9])", re.IGNORECASE)
_SECOND_HUMAN = 2
_SHORT_SHA = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{7,40}(?![0-9A-Za-z])")
_MARKUP = re.compile(r"[*_`#\s]+")
_CELL = re.compile(r"\s*[|:]\s*")
_LINE_START = re.compile(r"^\W*(?:[0-9]+[.)]\W+)?")
_VERDICT_LINE = re.compile(r"(?:[^\W_]+ (?:: )?){0,3}verdict\b(?: \([^()]*\))?(.*)", re.IGNORECASE)
_VERDICT_VALUE = re.compile(r"(?: :)+ (.*)|(?: is| was)?\W+(fail.*)", re.IGNORECASE)
_PASS_VALUE = re.compile(r"pass(?: with minor findings)?(?: \([^()]*\)|, round [0-9]+)?")
_NO_FAILURES = re.compile(r"\b(?:0|no) fail(?:ures?|ed)\b")
_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
_NOT_CRITICAL = re.compile(r"no\b")
_AUTHORITY_LABEL = "commit authority"
_CRITICAL_LABEL = "critical change"

HUMAN_APPROVAL = "human approval"
CODE_OWNERS = "code owners"
ATTESTATION = "attestation"
VERIFIER = "verifier"
UP_TO_DATE = "up to date and mergeable"
BRIEF = "brief"
CRITICAL = "critical change"
BASE = "base branch"


@dataclass(frozen=True, slots=True)
class GateRequest:
    """The attestation check's inputs (as for `attest-verify`), and whether to merge."""

    verify: attest.VerifyRequest
    merge: bool = False


@dataclass(frozen=True, slots=True)
class _Pr:
    """Everything the checks read about the PR, fetched once.

    `changed` lists every path the PR changes, a rename under both its paths.
    """

    pull_request: PullRequest
    author: str
    mergeable: str
    comments: list[Comment]
    reviews: list[Review]
    repository: Path
    changed: list[str]
    default_branch: str


@dataclass(frozen=True, slots=True)
class _Brief:
    """The brief's path ("" when the branch names no task) and its text at the base commit."""

    path: str
    text: str | None


@dataclass(frozen=True, slots=True)
class _Context:
    """What the critical-change check reads besides the approvers."""

    request: GateRequest
    github: MergeGitHub
    pr: _Pr
    brief: _Brief
    codeowners: str | None
    humans: set[str]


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


def verifier_logins(text: str) -> set[str]:
    """Return the logins a verifiers file lists, case-folded: one per line, `#` starts a comment."""
    return {_key(line.split("#", 1)[0].strip()) for line in text.splitlines()} - {""}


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
    return re.compile(f"^{prefix}{''.join(parts)}{suffix}$", re.DOTALL)


def code_owners(text: str, path: str) -> tuple[str, ...] | None:
    """Return the owners of the last CODEOWNERS rule matching `path`, or None if none does."""
    owners: tuple[str, ...] | None = None
    for line in text.splitlines():
        fields = line.split("#", 1)[0].split()
        if fields and _pattern(fields[0]).match(path):
            owners = tuple(fields[1:])
    return owners


def critical_rules(text: str) -> list[tuple[str, str]]:
    """Return (pattern, area) for every CODEOWNERS rule in a critical area.

    A rule is critical when the nearest block of comment lines above it, with no blank line
    between, names an area `CA-<number>` on any of its lines, or when a comment on the rule's
    own line names one. Rules under one such block are all critical; a comment on a rule's
    own line covers that rule only.
    """
    rules = []
    area = ""
    in_comment = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            above = area if in_comment else ""
            area = above or _area(stripped)
            in_comment = True
            continue
        in_comment = False
        if not stripped:
            area = ""
            continue
        rule, _, comment = stripped.partition("#")
        named = area or _area(f"#{comment}")
        if named:
            rules.append((rule.split()[0], named))
    return rules


def _area(comment: str) -> str:
    match = _CRITICAL_AREA.search(comment)
    return match.group(0).upper() if match else ""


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


def _code_owners(approvers: list[str], context: _Context) -> str:
    if context.codeowners is None:
        return ""
    approved = {_key(login) for login in approvers}
    resolver = _Owners(context.github)
    unapproved = []
    for path in context.pr.changed:
        owners = code_owners(context.codeowners, path)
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


def _mentions(text: str, sha: str) -> bool:
    """Return True if `text` names `sha` in full or by a prefix of 7 or more, in any case."""
    return any(sha.startswith(token.casefold()) for token in _SHORT_SHA.findall(text))


def _plain(line: str) -> str:
    """Return a line without Markdown markup, list number or leading symbols.

    A colon and a table's `|` both become ` : `, so a row reads like `label: value`.
    """
    text = " ".join(_CELL.sub(" : ", _MARKUP.sub(" ", line)).split())
    return _LINE_START.sub("", text).strip(" :+-.")


def _stated_verdict(line: str, following: list[str]) -> str | None:
    """Return the verdict a line states, case-folded, or None when it states none.

    A line that starts with "Verdict" and gives no value, such as a heading, takes the
    next line with content.
    """
    text = _plain(line)
    match = _VERDICT_LINE.fullmatch(text)
    if match is None:
        return None
    if not match.group(1):
        if not text.casefold().startswith("verdict"):
            return None
        return next((value for value in map(_plain, following) if value), "").casefold()
    value = _VERDICT_VALUE.fullmatch(match.group(1))
    return _plain(value.group(1) or value.group(2) or "").casefold() if value else None


def _is_pass(verdict: str) -> bool:
    """Return True for a pass, with or without a round or a note that nothing failed."""
    return "fail" not in _NO_FAILURES.sub("", verdict) and bool(_PASS_VALUE.fullmatch(verdict))


def _outside_code(body: str) -> list[str]:
    """Return the lines of a comment that are not in a fenced or indented code block."""
    lines = []
    fence = ""
    for line in body.splitlines():
        match = _FENCE.fullmatch(line)
        if fence:
            if match and match.group(1).startswith(fence) and not match.group(2).strip():
                fence = ""
        elif match:
            fence = match.group(1)
        elif not line.startswith(("    ", "\t")):
            lines.append(line)
    return lines


def _blocking_verdicts(body: str) -> list[str]:
    """Return every line that states a verdict other than a pass, however it is laid out.

    A quoted line (`>`) repeats someone else's verdict, so it states none. Counting a pass
    is strict instead: see `_records_pass`.
    """
    lines = [line for line in body.splitlines() if not line.lstrip().startswith(">")]
    blocking = []
    for index, line in enumerate(lines):
        verdict = _stated_verdict(line, lines[index + 1 :])
        if verdict is None:
            continue
        if not _is_pass(verdict):
            blocking.append(" ".join(line.split()))
    return blocking


def _records_pass(body: str, head: str) -> bool:
    """Return True if a report has an exact passing verdict line and names the full head.

    A line in a code block is an example or a command's output, not the report's verdict.
    """
    lines = (" ".join(line.split()) for line in _outside_code(body))
    return any(line in PASSING_VERDICTS for line in lines) and _names(body, head)


def _verifiers(pr: _Pr) -> set[str]:
    text = file_at(pr.pull_request.base_sha, VERIFIERS_PATH, pr.repository)
    return set() if text is None else verifier_logins(text)


def _pass_ignored(comment: Comment, pr: _Pr, verifiers: set[str], approved: set[str]) -> str:
    """Return why a passing report does not count, or "" when it does."""
    login = _key(comment.author)
    if login not in verifiers:
        return f"is not in {VERIFIERS_PATH}"
    if login == _key(pr.author):
        return "is the PR author"
    if login in approved:
        return "is a counted approver"
    return ""


def _verifier(pr: _Pr, verifiers: set[str], approvers: list[str]) -> str:
    """A listed verifier recorded a pass naming the head, and no one recorded a non-pass."""
    head = pr.pull_request.head_sha
    failing = [
        (comment, verdict)
        for comment in pr.comments
        if _mentions(comment.body, head)
        for verdict in _blocking_verdicts(comment.body)
    ]
    if failing:
        comment, verdict = failing[-1]
        return f"{comment.author} recorded {verdict!r} for head {head}; it blocks any pass"
    if not verifiers:
        base = pr.pull_request.base_sha
        return f"{VERIFIERS_PATH} is missing or lists no login in base commit {base}"
    approved = {_key(login) for login in approvers}
    ignored = []
    for comment in pr.comments:
        if not _records_pass(comment.body, head):
            continue
        reason = _pass_ignored(comment, pr, verifiers, approved)
        if not reason:
            return ""
        ignored.append(f"{comment.author} ({reason})")
    message = f"no listed verifier recorded a pass for head {head}"
    return f"{message}; ignored: {', '.join(ignored)}" if ignored else message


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


def _read_brief(pr: _Pr, brief_dir: str) -> _Brief:
    task = ci.task_id(pr.pull_request.head_ref)
    if not task:
        return _Brief("", None)
    path = PurePosixPath(brief_dir, f"{task}.md").as_posix()
    return _Brief(path, file_at(pr.pull_request.base_sha, path, pr.repository))


def _rows(text: str) -> list[tuple[str, str]]:
    """Return (case-folded label, value) of every table row, with or without outer pipes."""
    rows = []
    for line in text.splitlines():
        if "|" not in line:
            continue
        cells = [cell.strip(" \t*_`") for cell in line.strip().strip("|").split("|")]
        label = " ".join(_MARKUP.sub(" ", cells[0]).split())
        rows.append((label.casefold(), " | ".join(cells[1:])))
    return rows


def _grants_merge(authority: str) -> bool:
    """Return True if one clause of the authority is exactly the template's merge phrase."""
    clauses = re.split(r"[,;]", " ".join(authority.casefold().split()))
    return any(clause.strip().removeprefix("the ") == MERGE_AUTHORITY for clause in clauses)


def _brief(pr: _Pr, brief: _Brief) -> str:
    if not brief.path:
        return f"branch {pr.pull_request.head_ref!r} names no task, so it has no brief"
    if brief.text is None:
        return f"brief {brief.path} is not in the base commit"
    authorities = [value for label, value in _rows(brief.text) if label == _AUTHORITY_LABEL]
    if not authorities:
        return f"brief {brief.path} has no 'Commit authority' row"
    for authority in authorities:
        if " / " in authority:
            return f"brief {brief.path} leaves its commit authority unfilled: {authority!r}"
        if not _grants_merge(authority):
            return f"brief {brief.path} does not grant merge: its commit authority is {authority!r}"
    return ""


def _critical_reasons(context: _Context) -> list[str]:
    """Return why the PR is a critical change; empty when it is not."""
    reasons = []
    if context.brief.text is not None:
        values = [v for label, v in _rows(context.brief.text) if label.startswith(_CRITICAL_LABEL)]
        if any(not _NOT_CRITICAL.match(value.casefold()) for value in values):
            reasons.append(f"brief {context.brief.path} marks it critical")
    rules = critical_rules(context.codeowners) if context.codeowners else []
    for path in context.pr.changed:
        areas = [
            f"{area} rule {pattern}" for pattern, area in rules if _pattern(pattern).match(path)
        ]
        if areas:
            reasons.append(f"{path} is under {areas[0]}")
    return reasons


def _brief_author(context: _Context) -> str:
    """Return the login GitHub links to the author of the brief's first commit on the base."""
    pr = context.pr
    commit = first_commit(pr.pull_request.base_sha, context.brief.path, pr.repository)
    return context.github.commit_author(commit) if commit else ""


def _attestation_problems(context: _Context) -> dict[str, str]:
    """Return, for each allowed signer, why their own attestation fails, or "" if it passes."""
    problems = {}
    for login in sorted(context.humans):
        verification = attest.verification(
            context.request.verify, context.github, context.pr.repository, login
        )
        problems[login] = _attestation(verification)
    return problems


def _second_human(approvers: list[str], context: _Context) -> str:
    """Return why two humans' own runs, one by a second approver, do not back the change.

    The second approver is not the brief's author. Their run comes in addition to the run
    of the human who owns the change, so one attestation is never enough.
    """
    if len(approvers) < _SECOND_HUMAN:
        counted = ", ".join(approvers) or "none"
        return f"needs a second human's approval of the head; counted approvers: {counted}"
    if context.brief.text is None:
        return "the brief is not in the base commit, so its author is unknown"
    author = _brief_author(context)
    if not author:
        return f"GitHub links no login to the first commit of {context.brief.path}"
    problems = _attestation_problems(context)
    others = [login for login in approvers if _key(login) != _key(author)]
    if all(problems[_key(login)] for login in others):
        reasons = "; ".join(f"{login}: {problems[_key(login)]}" for login in others)
        return (
            f"no approver other than the brief's author {author} has an own attestation"
            f" that passes attest-verify ({reasons})"
        )
    attested = [login for login, problem in problems.items() if not problem]
    if len(attested) < _SECOND_HUMAN:
        return f"needs own attestations by two humans; only {attested[0]} attested the head"
    return ""


def _critical(approvers: list[str], context: _Context) -> str:
    """A critical change also needs a second human's approval and own run."""
    reasons = _critical_reasons(context)
    if not reasons:
        return ""
    problem = _second_human(approvers, context)
    return f"critical ({'; '.join(reasons)}): {problem}" if problem else ""


def _base(pr: _Pr) -> str:
    base_ref = pr.pull_request.base_ref
    if base_ref == pr.default_branch:
        return ""
    return (
        f"the PR targets {base_ref!r}, not the default branch {pr.default_branch!r};"
        " authority is read only from the default branch"
    )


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


def _read(number: int, github: MergeGitHub, repository: Path) -> _Pr:
    state = github.merge_state(number)
    pull_request = github.pull_request(number)
    return _Pr(
        pull_request,
        state.author,
        state.mergeable,
        github.comments(number),
        github.reviews(number),
        repository,
        diff_names(pull_request.base_sha, pull_request.head_sha, repository),
        github.default_branch(),
    )


def _codeowners(pr: _Pr) -> str | None:
    base = pr.pull_request.base_sha
    texts = (file_at(base, path, pr.repository) for path in CODEOWNERS_PATHS)
    text = next((item for item in texts if item is not None), None)
    return None if text is None else text.removeprefix("\ufeff")


def _moved(number: int, pr: _Pr, github: MergeGitHub) -> str:
    """Re-read the PR and its base just before merging; return what moved, or "" if nothing."""
    now = _read(number, github, pr.repository)
    names = [item.name for item in fields(_Pr) if getattr(now, item.name) != getattr(pr, item.name)]
    if names:
        what = ", ".join(name.replace("_", " ") for name in names)
        return f"not merged: the PR changed after the checks ({what}); run merge-gate again"
    base_ref, base = pr.pull_request.base_ref, pr.pull_request.base_sha
    tip = github.base_tip(base_ref)
    if tip == base:
        return ""
    return (
        f"not merged: {base_ref} moved from {base} to {tip} after the checks; run merge-gate again"
    )


def check(request: GateRequest, github: MergeGitHub, repository: Path) -> list[Finding]:
    """Run every check of the merge rule; with `request.merge`, merge only if all pass.

    Just before merging it re-reads the PR, its reviews and comments and the base tip, and
    does not merge if anything changed.
    Raises AllowedSignersMissingError when the PR's base commit has no allowed signers file.
    """
    number = request.verify.number
    pr = _read(number, github, repository)
    verification = attest.verification(request.verify, github, repository)
    humans = _humans(pr, request.verify.allowed_signers)
    approvers, ignored = _approvers(pr, humans)
    brief = _read_brief(pr, request.verify.brief_dir)
    context = _Context(request, github, pr, brief, _codeowners(pr), humans)
    location = f"PR #{number}"
    findings = _findings(
        location,
        [
            (HUMAN_APPROVAL, _human_approval(approvers, ignored, pr)),
            (CODE_OWNERS, _code_owners(approvers, context)),
            (ATTESTATION, _attestation(verification)),
            (VERIFIER, _verifier(pr, _verifiers(pr), approvers)),
            (UP_TO_DATE, _up_to_date(pr, verification)),
            (BRIEF, _brief(pr, brief)),
            (CRITICAL, _critical(approvers, context)),
            (BASE, _base(pr)),
        ],
    )
    if any(finding.level is Level.FAIL for finding in findings):
        return [*findings, Finding(Level.INFO, RULE, location, "not merged: a check failed")]
    head = pr.pull_request.head_sha
    if not request.merge:
        message = f"every check passes for head {head}; not merged (no --merge)"
        return [*findings, Finding(Level.INFO, RULE, location, message)]
    moved = _moved(number, pr, github)
    if moved:
        return [*findings, Finding(Level.FAIL, RULE, location, moved)]
    github.merge(number, head, _merge_body(approvers, verification))
    return [*findings, Finding(Level.INFO, RULE, location, f"merged head {head}")]
