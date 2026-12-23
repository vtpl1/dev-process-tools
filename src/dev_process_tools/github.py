"""GitHub access through the `gh` command line, behind one small interface that tests replace."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from dev_process_tools.findings import ToolError
from dev_process_tools.git import run_program

__all__ = [
    "Comment",
    "GhCli",
    "GitHub",
    "GitHubResponseError",
    "MergeGitHub",
    "MergeState",
    "PullRequest",
    "Review",
    "pull_request_text",
]


class GitHubResponseError(ToolError):
    """`gh` answered with something other than the expected JSON."""

    def __init__(self, what: str) -> None:
        super().__init__(f"unexpected answer from gh for {what}")


@dataclass(frozen=True, slots=True)
class PullRequest:
    """A pull request as it is now: base branch and its tip, head, text and labels.

    `head_ref` is the head branch name; `text` is the title and body as `ci` checks them.
    """

    number: int
    base_ref: str
    base_sha: str
    head_sha: str
    head_ref: str
    text: str
    labels: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Comment:
    """One PR conversation comment and the GitHub login of its author."""

    url: str
    body: str
    author: str


@dataclass(frozen=True, slots=True)
class Review:
    """One submitted PR review: its author's login, state and the commit it reviewed."""

    author: str
    state: str
    commit_id: str


@dataclass(frozen=True, slots=True)
class MergeState:
    """Who opened a pull request, and GitHub's `mergeable` answer for it.

    `mergeable` is `MERGEABLE`, `CONFLICTING` or `UNKNOWN` (not yet computed).
    """

    author: str
    mergeable: str


class GitHub(Protocol):
    """The GitHub operations the checks need."""

    def repository(self) -> str:
        """Return `owner/name` of the repository."""
        ...

    def login(self) -> str:
        """Return the login of the authenticated user."""
        ...

    def pull_request(self, number: int) -> PullRequest:
        """Return the pull request with the current tip of its base branch."""
        ...

    def comments(self, number: int) -> list[Comment]:
        """Return the PR's conversation comments, oldest first."""
        ...

    def post_comment(self, number: int, body: str) -> str:
        """Post a PR comment and return its URL."""
        ...

    def set_status(self, sha: str, context: str, target_url: str, description: str) -> None:
        """Set a successful commit status on `sha`."""
        ...


class MergeGitHub(GitHub, Protocol):
    """The further GitHub operations the merge gate needs."""

    def merge_state(self, number: int) -> MergeState:
        """Return the PR author's login and whether the PR can be merged."""
        ...

    def reviews(self, number: int) -> list[Review]:
        """Return the PR's submitted reviews, oldest first."""
        ...

    def team_members(self, organisation: str, team: str) -> list[str]:
        """Return the logins of the members of `organisation/team`."""
        ...

    def default_branch(self) -> str:
        """Return the name of the repository's default branch."""
        ...

    def base_tip(self, base_ref: str) -> str:
        """Return the commit SHA at the tip of branch `base_ref` now."""
        ...

    def commit_author(self, sha: str) -> str:
        """Return the login GitHub links to the author of commit `sha`, or "" if none."""
        ...

    def merge(self, number: int, head_sha: str, body: str) -> None:
        """Merge the PR with a merge commit, only if its head is still `head_sha`."""
        ...


def _documents(text: str) -> list[object]:
    """Return every JSON document in `text`: `gh api --paginate` may print one per page."""
    decoder = json.JSONDecoder()
    documents: list[object] = []
    rest = text.strip()
    while rest:
        document, end = decoder.raw_decode(rest)
        documents.append(document)
        rest = rest[end:].lstrip()
    return documents


def _object(text: str, what: str) -> dict[str, object]:
    value = json.loads(text)
    if not isinstance(value, dict):
        raise GitHubResponseError(what)
    return value


def _text(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise GitHubResponseError(what)
    return value


def _labels(value: object, what: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise GitHubResponseError(what)
    names = []
    for label in value:
        if not isinstance(label, dict):
            raise GitHubResponseError(what)
        names.append(_text(label.get("name"), what))
    return tuple(names)


def _login(user: object, what: str) -> str:
    if not isinstance(user, dict):
        raise GitHubResponseError(what)
    return _text(user.get("login"), what)


def pull_request_text(title: str, body: str) -> str:
    """Return a PR's title and body as one text, the form `process-checks.yml` writes."""
    return f"{title}\n\n{body}\n"


class GhCli:
    """`GitHub` implemented with the `gh` command line, run in `repository`."""

    def __init__(self, repository: Path) -> None:
        self._cwd = repository

    def _gh(self, args: list[str], input_text: str | None = None) -> str:
        return run_program("gh", args, self._cwd, input_text)

    def repository(self) -> str:
        return self._gh(
            ["repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"]
        ).strip()

    def login(self) -> str:
        return self._gh(["api", "user", "--jq", ".login"]).strip()

    def pull_request(self, number: int) -> PullRequest:
        what = f"pull request {number}"
        names = "baseRefName,headRefOid,headRefName,title,body,labels"
        fields = _object(self._gh(["pr", "view", str(number), "--json", names]), what)
        base_ref = _text(fields.get("baseRefName"), what)
        base_sha = self.base_tip(base_ref)
        body = fields.get("body") or ""
        return PullRequest(
            number,
            base_ref,
            base_sha,
            _text(fields.get("headRefOid"), what),
            _text(fields.get("headRefName"), what),
            pull_request_text(_text(fields.get("title"), what), _text(body, what)),
            _labels(fields.get("labels"), what),
        )

    def _items(self, path: str, what: str) -> list[dict[str, object]]:
        """Return every item of a paginated list endpoint."""
        items = []
        for page in _documents(self._gh(["api", path, "--paginate"])):
            if not isinstance(page, list):
                raise GitHubResponseError(what)
            for item in page:
                if not isinstance(item, dict):
                    raise GitHubResponseError(what)
                items.append(item)
        return items

    def comments(self, number: int) -> list[Comment]:
        what = f"comments of pull request {number}"
        path = f"repos/{self.repository()}/issues/{number}/comments"
        comments = []
        for item in self._items(path, what):
            url = _text(item.get("html_url"), what)
            body = _text(item.get("body"), what)
            comments.append(Comment(url, body, _login(item.get("user"), what)))
        return comments

    def post_comment(self, number: int, body: str) -> str:
        path = f"repos/{self.repository()}/issues/{number}/comments"
        payload = json.dumps({"body": body})
        return self._gh(["api", path, "--input", "-", "--jq", ".html_url"], payload).strip()

    def set_status(self, sha: str, context: str, target_url: str, description: str) -> None:
        path = f"repos/{self.repository()}/statuses/{sha}"
        fields = {
            "state": "success",
            "context": context,
            "target_url": target_url,
            "description": description,
        }
        self._gh(["api", path, "--input", "-"], json.dumps(fields))

    def merge_state(self, number: int) -> MergeState:
        what = f"pull request {number}"
        fields = _object(self._gh(["pr", "view", str(number), "--json", "mergeable"]), what)
        # REST, as for comments and reviews: `gh pr view` names an App `app/x`, REST `x[bot]`.
        path = f"repos/{self.repository()}/pulls/{number}"
        author = self._gh(["api", path, "--jq", ".user.login"]).strip()
        return MergeState(_text(author or None, what), _text(fields.get("mergeable"), what))

    def reviews(self, number: int) -> list[Review]:
        what = f"reviews of pull request {number}"
        path = f"repos/{self.repository()}/pulls/{number}/reviews"
        reviews = []
        for item in self._items(path, what):
            if item.get("user") is None:
                continue
            reviews.append(
                Review(
                    _login(item.get("user"), what),
                    _text(item.get("state"), what),
                    _text(item.get("commit_id"), what),
                )
            )
        return reviews

    def team_members(self, organisation: str, team: str) -> list[str]:
        what = f"members of {organisation}/{team}"
        path = f"orgs/{organisation}/teams/{team}/members"
        return [_text(item.get("login"), what) for item in self._items(path, what)]

    def default_branch(self) -> str:
        jq = ".defaultBranchRef.name"
        return self._gh(["repo", "view", "--json", "defaultBranchRef", "--jq", jq]).strip()

    def base_tip(self, base_ref: str) -> str:
        branch = f"repos/{self.repository()}/commits/heads/{base_ref}"
        return self._gh(["api", branch, "--jq", ".sha"]).strip()

    def commit_author(self, sha: str) -> str:
        path = f"repos/{self.repository()}/commits/{sha}"
        return self._gh(["api", path, "--jq", '.author.login // ""']).strip()

    def merge(self, number: int, head_sha: str, body: str) -> None:
        arguments = ["pr", "merge", str(number), "--merge", "--match-head-commit", head_sha]
        self._gh([*arguments, "--body", body])
