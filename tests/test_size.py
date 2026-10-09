import tempfile
import unittest
from pathlib import Path

from dev_process_tools import size
from dev_process_tools.findings import Level

LONG_STATEMENT = " ".join(["word"] * 70)


class ProseWordsTest(unittest.TestCase):
    def test_skips_code_blocks_and_short_table_cells(self) -> None:
        text = "One two three.\n```\nnot counted at all\n```\n| ID | Short |\n"
        self.assertEqual(size.prose_words(text), 3)

    def test_counts_prose_inside_table_cells(self) -> None:
        cell = "this cell holds a full sentence of prose words"
        self.assertEqual(size.prose_words(f"| R-01 | {cell} |\n"), 9)


class CheckTextTest(unittest.TestCase):
    def test_long_requirement_row_fails(self) -> None:
        findings = size.check_text("one-pager.md", f"| R-01 | {LONG_STATEMENT} |\n", size.Tier.LITE)
        self.assertIn(Level.FAIL, [finding.level for finding in findings])

    def test_explained_requirement_row_does_not_fail(self) -> None:
        text = f"| R-01 | Over 60 words: needed. {LONG_STATEMENT} |\n"
        findings = size.check_text("one-pager.md", text, size.Tier.LITE)
        self.assertNotIn(Level.FAIL, [finding.level for finding in findings])

    def test_agents_file_over_soft_limit_fails_in_every_tier(self) -> None:
        text = " ".join(["word"] * 700)
        for tier in size.Tier:
            with self.subTest(tier=tier):
                levels = [finding.level for finding in size.check_text("AGENTS.md", text, tier)]
                self.assertEqual(levels, [Level.FAIL])

    def test_document_over_hard_limit_fails(self) -> None:
        findings = size.check_text("guide.md", " ".join(["word"] * 10_001), size.Tier.FULL)
        self.assertEqual(findings[0].level, Level.FAIL)

    def test_task_brief_over_item_limit_warns(self) -> None:
        findings = size.check_text("briefs/T-001.md", " ".join(["word"] * 450), size.Tier.FULL)
        self.assertEqual([finding.level for finding in findings], [Level.WARN])


class CheckTreeTest(unittest.TestCase):
    def test_skips_template_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "templates").mkdir()
            (root / "templates" / "AGENTS.md").write_text(" ".join(["w"] * 900), encoding="utf-8")
            self.assertEqual(size.check_tree(root, size.Tier.FULL), [])


if __name__ == "__main__":
    unittest.main()
