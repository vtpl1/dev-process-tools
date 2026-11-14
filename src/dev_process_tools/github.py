"""GitHub access through the `gh` command line, behind one small interface that tests replace."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from dev_process_tools.findings import ToolError
from dev_process_tools.git import run_program

__all__ = ["Comment", "GhCli", "GitHub", "GitHubResponseError", "PullRequest", "pull_request_text"]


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
        branch = f"repos/{self.repository()}/commits/heads/{base_ref}"
        base_sha = self._gh(["api", branch, "--jq", ".sha"]).strip()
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

    def comments(self, number: int) -> list[Comment]:
        what = f"comments of pull request {number}"
        path = f"repos/{self.repository()}/issues/{number}/comments"
        pages = json.loads(self._gh(["api", path, "--paginate", "--slurp"]))
        if not isinstance(pages, list):
            raise GitHubResponseError(what)
        comments = []
        for page in pages:
            if not isinstance(page, list):
                raise GitHubResponseError(what)
            for item in page:
                if not isinstance(item, dict):
                    raise GitHubResponseError(what)
                user = item.get("user")
                if not isinstance(user, dict):
                    raise GitHubResponseError(what)
                url = _text(item.get("html_url"), what)
                body = _text(item.get("body"), what)
                comments.append(Comment(url, body, _text(user.get("login"), what)))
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
