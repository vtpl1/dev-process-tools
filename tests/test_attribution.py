import unittest

from dev_process_tools import attribution
from dev_process_tools.findings import Level
from tests.git_fixture import GitFixture


class CheckTextTest(unittest.TestCase):
    def test_co_authored_by_an_ai_fails(self) -> None:
        findings = attribution.check_text(
            "Fix parser\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n", "msg"
        )
        self.assertEqual([finding.level for finding in findings], [Level.FAIL])

    def test_generated_with_footer_fails(self) -> None:
        findings = attribution.check_text("Body\n\nGenerated with ChatGPT\n", "pr")
        self.assertEqual(len(findings), 1)

    def test_human_co_author_passes(self) -> None:
        text = "Fix parser\n\nCo-Authored-By: Asha Rao <asha@example.com>\n"
        self.assertEqual(attribution.check_text(text, "msg"), [])

    def test_git_comment_lines_are_ignored(self) -> None:
        self.assertEqual(attribution.check_text("Fix\n# Co-Authored-By: Claude\n", "msg"), [])


class CheckCommitsTest(unittest.TestCase):
    def test_only_attributed_commits_fail(self) -> None:
        with GitFixture() as repository:
            repository.write("a.txt", "1\n")
            repository.commit("Initial")
            repository.git("switch", "-q", "-c", "work")
            repository.write("a.txt", "2\n")
            repository.commit("Change a\n\nCo-Authored-By: Copilot <copilot@github.com>")
            repository.write("a.txt", "3\n")
            repository.commit("Change a again")
            findings = attribution.check_commits("main..work", repository.root)
        self.assertEqual(len(findings), 1)
        self.assertIn("Copilot", findings[0].message)


if __name__ == "__main__":
    unittest.main()
