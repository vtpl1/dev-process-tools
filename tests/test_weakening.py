import unittest

from dev_process_tools import weakening
from tests.git_fixture import GitFixture


class IsTestFileTest(unittest.TestCase):
    def test_recognises_common_conventions(self) -> None:
        for path in ("tests/a.py", "pkg/x_test.go", "web/a.spec.ts", "test_b.py", "FooTests.cs"):
            with self.subTest(path=path):
                self.assertTrue(weakening.is_test_file(path))

    def test_ignores_production_code(self) -> None:
        self.assertFalse(weakening.is_test_file("src/dev_process_tools/weakening.py"))


class ScanDiffTest(unittest.TestCase):
    def test_counts_assertions_and_finds_skip_markers(self) -> None:
        diff = (
            "+++ b/tests/test_a.py\n"
            "-    assert total == 3\n"
            "-    assert count == 1\n"
            "+@pytest.mark.skip\n"
            "+    assert total\n"
        )
        findings, balance = weakening.scan_diff(diff)
        self.assertEqual(len(findings), 1)
        self.assertEqual((balance.added, balance.removed), (1, 2))

    def test_ignores_changes_outside_test_files(self) -> None:
        findings, balance = weakening.scan_diff("+++ b/src/a.py\n-assert x\n+t.Skip()\n")
        self.assertEqual(findings, [])
        self.assertEqual((balance.added, balance.removed), (0, 0))


class CheckTest(unittest.TestCase):
    def test_flags_deleted_and_skipped_tests(self) -> None:
        with GitFixture() as repository:
            repository.write("tests/test_a.py", "def test_a():\n    assert f() == 1\n")
            repository.write("tests/test_b.py", "def test_b():\n    assert g() == 2\n")
            repository.commit("Initial")
            repository.git("switch", "-q", "-c", "impl/T-002")
            repository.write("tests/test_a.py", "@pytest.mark.skip\ndef test_a():\n    pass\n")
            repository.git("rm", "-q", "tests/test_b.py")
            repository.commit("T-002: change tests")
            messages = [
                finding.message for finding in weakening.check("main", "HEAD", repository.root)
            ]
        self.assertEqual(len(messages), 3)
        self.assertIn("test file deleted", messages)

    def test_clean_change_passes(self) -> None:
        with GitFixture() as repository:
            repository.write("tests/test_a.py", "def test_a():\n    assert f() == 1\n")
            repository.commit("Initial")
            repository.git("switch", "-q", "-c", "test/T-003")
            repository.write(
                "tests/test_a.py", "def test_a():\n    assert f() == 1\n    assert g()\n"
            )
            repository.commit("T-003: add assertion")
            self.assertEqual(weakening.check("main", "HEAD", repository.root), [])


if __name__ == "__main__":
    unittest.main()
