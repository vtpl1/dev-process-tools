"""A throwaway git repository for tests."""

import shutil
import subprocess
import tempfile
from pathlib import Path
from types import TracebackType
from typing import Self

__all__ = ["GitFixture"]

_GIT_TIMEOUT_SECONDS = 60


class GitFixture:
    """A git repository in a temporary directory, removed on exit."""

    def __init__(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)

    def __enter__(self) -> Self:
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        self.git("config", "core.autocrlf", "false")
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._directory.cleanup()

    def git(self, *args: str) -> str:
        """Run git in the repository and return its output."""
        git = shutil.which("git")
        assert git is not None
        return subprocess.run(
            [git, *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            timeout=_GIT_TIMEOUT_SECONDS,
        ).stdout

    def write(self, relative_path: str, content: str) -> None:
        """Write a file, creating its directories."""
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")

    def move(self, source: str, target: str) -> None:
        """Move a tracked file with `git mv`, creating the target's directories."""
        (self.root / target).parent.mkdir(parents=True, exist_ok=True)
        self.git("mv", source, target)

    def commit(self, message: str) -> None:
        """Stage everything and commit."""
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
