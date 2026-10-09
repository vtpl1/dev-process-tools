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


if __name__ == "__main__":
    unittest.main()
