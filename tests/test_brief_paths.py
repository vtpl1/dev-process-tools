import unittest

from dev_process_tools import brief_paths
from tests.git_fixture import GitFixture

BRIEF = "| Field | Value |\n|---|---|\n| Allowed paths | `src/alarms/`, `tests/alarms/**` |\n"


class AllowedGlobsTest(unittest.TestCase):
    def test_trailing_slash_widens_to_everything_below(self) -> None:
        self.assertEqual(brief_paths.allowed_globs(BRIEF), ["src/alarms/**", "tests/alarms/**"])

    def test_missing_row_is_an_error(self) -> None:
        with self.assertRaises(brief_paths.AllowedPathsRowMissingError):
            brief_paths.allowed_globs("| Role | implementer |\n")

    def test_row_without_backticks_is_an_error(self) -> None:
        with self.assertRaises(brief_paths.AllowedPathsEmptyError):
            brief_paths.allowed_globs("| Allowed paths | src/alarms |\n")


class PathsOutsideTest(unittest.TestCase):
    def test_reports_only_paths_no_glob_covers(self) -> None:
        changed = ["src/alarms/rule.py", "src/alarms/deep/x.py", "src/users/a.py", "docs/INDEX.md"]
        outside = brief_paths.paths_outside(changed, ["src/alarms/**"])
        self.assertEqual(outside, ["src/users/a.py"])


class CheckTest(unittest.TestCase):
    def test_flags_changes_outside_the_brief(self) -> None:
        with GitFixture() as repository:
            repository.write("README.md", "x\n")
            repository.commit("Initial")
            repository.git("switch", "-q", "-c", "impl/T-001-alarms")
            repository.write("docs/briefs/T-001.md", BRIEF)
            repository.write("src/alarms/rule.py", "x = 1\n")
            repository.write("src/users/user.py", "y = 1\n")
            repository.commit("T-001: add rule")
            findings = brief_paths.check(
                repository.root / "docs/briefs/T-001.md", "main", "HEAD", repository.root
            )
        self.assertEqual([finding.location for finding in findings], ["src/users/user.py"])


if __name__ == "__main__":
    unittest.main()
