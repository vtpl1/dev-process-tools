"""Git access for the checks: read-only queries, plus a temporary merge worktree for `ci`."""

import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from dev_process_tools.findings import ToolError

__all__ = [
    "GIT_TIMEOUT_SECONDS",
    "GitError",
    "commit_messages",
    "diff_names",
    "diff_status",
    "diff_text",
    "merged_worktree",
    "resolve_commit",
]

_MERGE_IDENTITY = ("-c", "user.name=dev-process-tools", "-c", "user.email=ci@localhost")

GIT_TIMEOUT_SECONDS = 60
_RECORD_SEPARATOR = "\x1e"
_FIELD_SEPARATOR = "\x00"


class GitError(ToolError):
    """git is missing, failed or timed out."""

    def __init__(self, command: list[str], problem: str) -> None:
        super().__init__(f"git {' '.join(command)}: {problem}")


def _run_git(args: list[str], cwd: Path) -> str:
    git = shutil.which("git")
    if git is None:
        raise GitError(args, "git is not on PATH")
    try:
        completed = subprocess.run(
            [git, *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            timeout=GIT_TIMEOUT_SECONDS,
        )
    except subprocess.CalledProcessError as error:
        raise GitError(args, error.stderr.strip()) from error
    except subprocess.TimeoutExpired as error:
        raise GitError(args, f"timed out after {GIT_TIMEOUT_SECONDS} s") from error
    return completed.stdout


def commit_messages(revision_range: str, cwd: Path) -> list[tuple[str, str]]:
    """Return (sha, message) for every commit in `revision_range`."""
    log = _run_git(["log", "--format=%H%x00%B%x1e", revision_range], cwd)
    commits = []
    for record in log.split(_RECORD_SEPARATOR):
        sha, _, message = record.strip().partition(_FIELD_SEPARATOR)
        if sha:
            commits.append((sha, message))
    return commits


def diff_names(base: str, head: str, cwd: Path) -> list[str]:
    """Return the paths changed between the merge base of `base` and `head`."""
    return _run_git(["diff", "--name-only", f"{base}...{head}"], cwd).split()


def diff_status(base: str, head: str, cwd: Path) -> list[tuple[str, str]]:
    """Return (status letter, path) for every changed path."""
    entries = []
    for line in _run_git(["diff", "--name-status", f"{base}...{head}"], cwd).splitlines():
        status, _, paths = line.partition("\t")
        entries.append((status[:1], paths.split("\t")[0]))
    return entries


def diff_text(base: str, head: str, cwd: Path) -> str:
    """Return the unified diff with no context lines."""
    return _run_git(["diff", "-U0", f"{base}...{head}"], cwd)


def resolve_commit(ref: str, cwd: Path) -> str:
    """Return the full commit SHA that `ref` names."""
    return _run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"], cwd).strip()


@contextmanager
def merged_worktree(repository: Path, base: str, head: str) -> Iterator[Path]:
    """Yield a temporary worktree holding the merge of `head` into `base`.

    This is the tree a pull-request CI run checks out. The worktree is removed on exit;
    the merge commit stays unreferenced in the object store until git collects it.
    """
    with tempfile.TemporaryDirectory(prefix="dev-process-tools-") as directory:
        worktree = Path(directory) / "merge"
        _run_git(["worktree", "add", "--quiet", "--detach", str(worktree), base], repository)
        try:
            message = f"Merge {head} into {base}"
            _run_git(
                [*_MERGE_IDENTITY, "merge", "--quiet", "--no-ff", "-m", message, head], worktree
            )
            yield worktree
        finally:
            _run_git(["worktree", "remove", "--force", str(worktree)], repository)
