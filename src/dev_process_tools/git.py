"""Git access for the checks: read-only queries, plus a temporary merge worktree for `ci`.

`run_program` is the package's only subprocess call; `gh` and `ssh-keygen` also go through it.
"""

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
    "ProgramError",
    "commit_messages",
    "config_value",
    "diff_names",
    "diff_status",
    "diff_text",
    "file_at",
    "first_commit",
    "merge_tree",
    "merged_worktree",
    "resolve_commit",
    "run_program",
]

_MERGE_IDENTITY = ("-c", "user.name=dev-process-tools", "-c", "user.email=ci@localhost")

GIT_TIMEOUT_SECONDS = 60
_RECORD_SEPARATOR = "\x1e"
_FIELD_SEPARATOR = "\x00"


class ProgramError(ToolError):
    """An external program is missing, failed or timed out."""

    def __init__(self, program: str, command: list[str], problem: str) -> None:
        super().__init__(f"{program} {' '.join(command)}: {problem}")


class GitError(ProgramError):
    """git is missing, failed or timed out."""

    def __init__(self, command: list[str], problem: str) -> None:
        super().__init__("git", command, problem)


def run_program(program: str, args: list[str], cwd: Path, input_text: str | None = None) -> str:
    """Run `program` resolved on PATH with an argument list, never a shell; return its stdout.

    Raises ProgramError when the program is missing, exits non-zero or times out.
    """
    executable = shutil.which(program)
    if executable is None:
        raise ProgramError(program, args, f"{program} is not on PATH")
    try:
        completed = subprocess.run(
            [executable, *args],
            cwd=cwd,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            timeout=GIT_TIMEOUT_SECONDS,
        )
    except subprocess.CalledProcessError as error:
        problem = (error.stderr or error.stdout or f"exit {error.returncode}").strip()
        raise ProgramError(program, args, problem) from error
    except subprocess.TimeoutExpired as error:
        raise ProgramError(program, args, f"timed out after {GIT_TIMEOUT_SECONDS} s") from error
    return completed.stdout


def _run_git(args: list[str], cwd: Path) -> str:
    try:
        return run_program("git", args, cwd)
    except ProgramError as error:
        message = str(error).removeprefix(f"git {' '.join(args)}: ")
        raise GitError(args, message) from error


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
    """Return the paths changed between the merge base of `base` and `head`.

    A rename lists both its old and its new path, and no path is quoted, so every name is
    the path exactly as committed, whatever characters it holds. A submodule counts even
    when `.gitmodules` tells git to ignore its changes.
    """
    options = ["-z", "--no-renames", "--ignore-submodules=none", "--name-only"]
    output = _run_git(["diff", *options, f"{base}...{head}"], cwd)
    return [path for path in output.split(_FIELD_SEPARATOR) if path]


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


def file_at(commit: str, path: str, cwd: Path) -> str | None:
    """Return the text of `path` as committed in `commit`, or None when it has no such file."""
    if not _run_git(["ls-tree", "--name-only", commit, "--", path], cwd).strip():
        return None
    return _run_git(["show", f"{commit}:{path}"], cwd)


def first_commit(commit: str, path: str, cwd: Path) -> str | None:
    """Return the oldest commit reachable from `commit` that changed `path`, or None if none did.

    Raises GitError in a shallow clone, where the oldest commit present is not the first one.
    """
    shallow = ["rev-parse", "--is-shallow-repository"]
    if _run_git(shallow, cwd).strip() != "false":
        raise GitError(shallow, "history is incomplete; run `git fetch --unshallow` first")
    log = _run_git(["log", "--reverse", "--format=%H", commit, "--", path], cwd).split()
    return log[0] if log else None


def config_value(name: str, cwd: Path) -> str:
    """Return the value of git configuration `name`, or an empty string when it is unset."""
    return _run_git(["config", "--default", "", "--get", name], cwd).strip()


def merge_tree(base: str, head: str, cwd: Path) -> str:
    """Return the tree object ID of merging `head` into `base`, without touching any checkout.

    Raises GitError when the merge conflicts.
    """
    return _run_git(["merge-tree", "--write-tree", base, head], cwd).splitlines()[0].strip()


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
