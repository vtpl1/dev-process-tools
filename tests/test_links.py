import tempfile
import unittest
from pathlib import Path

from dev_process_tools import links


def _write(root: Path, relative_path: str, content: str) -> None:
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class CheckTreeTest(unittest.TestCase):
    def test_resolving_links_and_sections_pass(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _write(root, "process/rules.md", "# Rules\n\n## 2. Roles\n\n### 2.1 Limits\n")
            _write(root, "README.md", "[r](process/rules.md) §2.1 and [web](https://example.com)\n")
            self.assertEqual(links.check_tree(root), [])

    def test_broken_link_and_missing_section_fail(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _write(root, "process/rules.md", "# Rules\n\n## 2. Roles\n")
            _write(root, "README.md", "[gone](missing.md) and [r](process/rules.md) §7\n")
            messages = sorted(finding.message for finding in links.check_tree(root))
        self.assertEqual(messages, ["broken link: missing.md", "no section 7 in process/rules.md"])


class SectionNumbersTest(unittest.TestCase):
    def test_reads_numbered_headings_at_any_depth(self) -> None:
        markdown = "# Title\n## 1. A\n### 1.2 B\n## Unnumbered\n"
        self.assertEqual(links.section_numbers(markdown), {"1", "1.2"})

    def test_ignores_headings_inside_code_blocks(self) -> None:
        markdown = "## 1. Real\n```\n## 2. Example\n```\n"
        self.assertEqual(links.section_numbers(markdown), {"1"})


class WithoutCodeTest(unittest.TestCase):
    def test_blanks_fenced_blocks_and_keeps_line_count(self) -> None:
        markdown = "before\n```md\n[x](gone.md)\n```\n~~~\n[y](gone.md)\n~~~\nafter"
        self.assertEqual(links.without_code(markdown), "before\n\n\n\n\n\n\nafter")

    def test_removes_inline_code_spans_of_any_backtick_length(self) -> None:
        markdown = "see `[x](gone.md)` and ``[y](a`b.md)`` then [z](real.md)"
        self.assertEqual(links.without_code(markdown), "see  and  then [z](real.md)")


class CodeExamplesTest(unittest.TestCase):
    def test_links_in_code_examples_are_not_checked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _write(
                root,
                "AGENTS.md",
                "Link by section (`[file](path) §n`).\n```md\n[gone](missing.md) §9\n```\n",
            )
            self.assertEqual(links.check_tree(root), [])

    def test_real_link_next_to_inline_code_is_still_checked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _write(root, "README.md", "Run `make` then read [guide](missing.md).\n")
            messages = [finding.message for finding in links.check_tree(root)]
        self.assertEqual(messages, ["broken link: missing.md"])


if __name__ == "__main__":
    unittest.main()
