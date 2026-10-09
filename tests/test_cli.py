import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from dev_process_tools.__main__ import main


class MainTest(unittest.TestCase):
    def test_exit_code_is_one_when_a_check_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            message = Path(directory) / "msg.txt"
            message.write_text("Fix\n\nGenerated with Claude\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as output:
                exit_code = main(["attribution", "--commit-msg", str(message)])
        self.assertEqual(exit_code, 1)
        self.assertIn("FAIL  PRC-20", output.getvalue())

    def test_exit_code_is_zero_when_clean(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "README.md").write_text("# Clean\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["links", directory]), 0)

    def test_exit_code_is_two_when_a_check_cannot_run(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            brief = Path(directory) / "brief.md"
            brief.write_text("| Role | implementer |\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                exit_code = main(
                    ["brief-paths", str(brief), "main", "HEAD", "--repository", directory]
                )
        self.assertEqual(exit_code, 2)
        self.assertIn("cannot run", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
