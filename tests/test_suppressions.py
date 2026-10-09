import datetime
import tempfile
import unittest
from pathlib import Path

from dev_process_tools import suppressions

TODAY = datetime.date(2026, 10, 9)
ENTRY = """- path: src/a.py
  linter: ruff S603
  owner: process owner
  reason: "PY-SAF-1: argument list"
  expires: {expires}
"""
RUFF_CONFIG = '[lint.per-file-ignores]\n"src/a.py" = ["S603"]\n'


def _repository(directory: str, register: str, ruff_config: str = RUFF_CONFIG) -> Path:
    root = Path(directory)
    (root / "src").mkdir()
    (root / "src" / "a.py").write_text("", encoding="utf-8")
    (root / "lint-suppressions.yaml").write_text(register, encoding="utf-8")
    (root / "ruff.toml").write_text(ruff_config, encoding="utf-8")
    return root


class ParseTest(unittest.TestCase):
    def test_reads_fields_and_strips_quotes(self) -> None:
        entries = suppressions.parse_suppressions(ENTRY.format(expires="2027-01-01"))
        self.assertEqual(entries[0].line, 1)
        self.assertEqual(entries[0].fields["reason"], "PY-SAF-1: argument list")


class CheckTest(unittest.TestCase):
    def test_complete_registered_entry_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = _repository(directory, ENTRY.format(expires="2027-01-01"))
            self.assertEqual(suppressions.check(root, TODAY), [])

    def test_expired_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = _repository(directory, ENTRY.format(expires="2026-10-08"))
            messages = [finding.message for finding in suppressions.check(root, TODAY)]
        self.assertEqual(messages, ["expired 2026-10-08"])

    def test_incomplete_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = _repository(directory, "- path: src/a.py\n  linter: ruff S603\n")
            messages = [finding.message for finding in suppressions.check(root, TODAY)]
        self.assertIn("missing owner, reason, expires", messages)

    def test_ignore_already_in_the_baseline_needs_no_entry(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            baseline = '[lint.per-file-ignores]\n"**/tests/**" = ["S101"]\n'
            ruff_config = 'extend = "baseline.toml"\n' + RUFF_CONFIG + '"**/tests/**" = ["S101"]\n'
            root = _repository(directory, ENTRY.format(expires="2027-01-01"), ruff_config)
            (root / "baseline.toml").write_text(baseline, encoding="utf-8")
            self.assertEqual(suppressions.check(root, TODAY), [])

    def test_unregistered_ruff_ignore_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ruff_config = RUFF_CONFIG + '"src/b.py" = ["T201"]\n'
            root = _repository(directory, ENTRY.format(expires="2027-01-01"), ruff_config)
            messages = [finding.message for finding in suppressions.check(root, TODAY)]
        self.assertEqual(messages, ["per-file ignore not in the register: src/b.py: T201"])


if __name__ == "__main__":
    unittest.main()
