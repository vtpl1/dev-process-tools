import unittest

from dev_process_tools import brief_paths
from dev_process_tools.git import diff_names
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

    def _locations(self, base_files: dict[str, str], change: list[tuple[str, str]]) -> list[str]:
        """Commit `base_files` on main, apply `change` (mv or write) on a branch, check it."""
        with GitFixture() as repository:
            for path, text in base_files.items():
                repository.write(path, text)
            repository.commit("Initial")
            repository.git("switch", "-q", "-c", "impl/T-001-alarms")
            repository.write("docs/briefs/T-001.md", BRIEF)
            for source, target in change:
                if source:
                    repository.move(source, target)
                else:
                    repository.write(target, "z = 1\n")
            repository.commit("T-001: change")
            findings = brief_paths.check(
                repository.root / "docs/briefs/T-001.md", "main", "HEAD", repository.root
            )
        return [finding.location for finding in findings]

    def test_rename_into_the_allowed_paths_reports_the_old_path(self) -> None:
        base = {"src/users/user.py": "y = 1\n"}
        locations = self._locations(base, [("src/users/user.py", "src/alarms/user.py")])
        self.assertEqual(locations, ["src/users/user.py"])

    def test_non_ascii_path_is_reported_unquoted(self) -> None:
        locations = self._locations({"README.md": "x\n"}, [("", "src/users/é x.py")])
        self.assertEqual(locations, ["src/users/é x.py"])


class DiffNamesTest(unittest.TestCase):
    def test_submodule_that_gitmodules_ignores_is_listed(self) -> None:
        with GitFixture() as repository:
            modules = '[submodule "sub"]\n\tpath = vendor/sub\n\turl = ./sub\n\tignore = all\n'
            repository.write(".gitmodules", modules)
            repository.commit("Initial")
            for commit in ("1" * 40, "2" * 40):
                entry = f"160000,{commit},vendor/sub"
                repository.git("update-index", "--add", "--cacheinfo", entry)
                repository.git("commit", "-q", "-m", commit[:1])
            names = diff_names("HEAD~1", "HEAD", repository.root)
        self.assertEqual(names, ["vendor/sub"])

    def test_lists_both_paths_of_a_rename_and_unquoted_names(self) -> None:
        with GitFixture() as repository:
            repository.write("a/old name.md", "# Old\n")
            repository.commit("Initial")
            repository.git("switch", "-q", "-c", "work")
            repository.move("a/old name.md", "b/new name.md")
            repository.write("b/éè.md", "# Accent\n")
            repository.commit("Move")
            names = diff_names("main", "work", repository.root)
        self.assertEqual(sorted(names), ["a/old name.md", "b/new name.md", "b/éè.md"])


if __name__ == "__main__":
    unittest.main()
