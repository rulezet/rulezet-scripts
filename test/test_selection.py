"""Offline regression tests for printing, browsing and saving selected matches."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from test import FIRST, SECOND, response, temporary_workspace
from unittest.mock import Mock, patch

import requests

import rulezet
from rulezet_select import curses

QUERY = ["--format", "yara", "--search", "beafd2fc-1085-4c8d-9036-22a7eb5477bc"]


class SelectionTests(unittest.TestCase):
    """Run the real argument parser and output operations on isolated fixtures."""

    def setUp(self):
        """Intercept requests and keep the real configuration and files untouched."""
        self.enterContext(temporary_workspace())
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.window = Mock()
        self.window.getmaxyx.return_value = (10, 100)
        self.rows = [
            {"title": "First", "format": "yara", "content": FIRST, "source": "repo"},
            {"title": "Second", "format": "yara", "content": SECOND, "source": "repo"},
        ]
        self.send.side_effect = lambda *_a, **_kw: response({"results": self.rows})

    def test_print_alias(self):
        """The two flags must print identical metadata and contents for a UUID search."""
        self.rows = [dict(self.rows[0], uuid=QUERY[-1])]
        with redirect_stdout(io.StringIO()) as original:
            self.assertEqual(rulezet.main([*QUERY, "--print-rules"]), 0)
        self.assertIn(QUERY[-1], original.getvalue())
        self.assertIn(FIRST, original.getvalue())
        self.assertEqual(rulezet.main([*QUERY, "--print"]), 0)
        self.assertEqual(self.out.getvalue(), original.getvalue())
        self.assertEqual(list(Path.cwd().iterdir()), [])

    def test_modes(self):
        """Refuse the list/selector combination and the misspelled print flag."""
        for flags in (["--list", "--select"], ["--print-ruls"]):
            with self.assertRaises(SystemExit) as caught:
                rulezet.main([*QUERY, *flags])
            self.assertEqual(caught.exception.code, 2)
        self.send.assert_not_called()

    def test_not_interactive(self):
        """Require terminal input and output before contacting Rulezet."""
        self.assertEqual(rulezet.main([*QUERY, "--select"]), 1)
        self.assertIn("terminal", self.err.getvalue())
        self.send.assert_not_called()

    def select(self, *args, keys):
        """Supply keyboard events to the selector and return the CLI status."""
        if curses is None:
            self.skipTest("Requires curses")
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch.object(self.out, "isatty", return_value=True),
            patch("rulezet_select.curses.wrapper", side_effect=lambda run: run(self.window)),
            patch("rulezet_select.curses.set_escdelay"),
            patch("rulezet_select.curses.curs_set"),
        ):
            self.window.getch.side_effect = keys
            return rulezet.main([*args, "--select"])

    @unittest.skipIf(curses is None, "Requires curses")
    def test_select_and_preview(self):
        """Enter previews, Space toggles and Esc returns before saving selected rows."""
        self.assertEqual(self.select(*QUERY, keys=[curses.KEY_DOWN, 13, 32, 27, 27]), 0)
        content = Path(QUERY[-1] + ".yar").read_bytes()
        self.assertIn(SECOND.encode(), content)
        self.assertNotIn(FIRST.encode(), content)
        screen = "\n".join(call.args[2] for call in self.window.addstr.call_args_list)
        self.assertIn("2. [yara] | Second | unknown author | repo", screen)
        self.assertIn("rule Two", screen)
        self.assertIn("> [x] 2.", screen)

    def test_empty_selection(self):
        """Deselection leaves existing exports untouched and skips later actions."""
        Path("out.yar").write_bytes(b"old")
        with patch.object(rulezet, "run_scan") as scan:
            self.assertEqual(
                self.select(*QUERY, "-o", "out.yar", "--yarascan", ".", keys=[32, 32, 27]), 0
            )
            scan.assert_not_called()
        self.assertEqual(Path("out.yar").read_bytes(), b"old")

    @unittest.skipIf(curses is None, "Requires curses")
    def test_mixed_formats(self):
        """Export mixed selections separately or a homogeneous subset to one file."""
        self.rows[1].update(format="sigma", content="title: test")
        args = ["--search", "word"]
        self.assertEqual(self.select(*args, keys=[32, curses.KEY_DOWN, 32, 27]), 0)
        self.assertEqual({p.suffix for p in Path("word").iterdir()}, {".yar", ".yml"})
        self.assertEqual(self.select(*args, "-o", "chosen.yml", keys=[curses.KEY_DOWN, 32, 27]), 0)
        self.assertEqual(Path("chosen.yml").read_text(encoding="utf-8"), "title: test")

    def test_print_selection_only(self):
        """Apply exclusions before selection and never save implicitly with --print."""
        self.assertEqual(
            self.select(*QUERY, "--exclude-rule", "First", "--print", keys=[32, 27]), 0
        )
        self.assertIn(SECOND.replace("\r\n", "\n"), self.out.getvalue())
        self.assertNotIn(FIRST, self.out.getvalue())
        self.assertFalse(list(Path.cwd().iterdir()))

    def test_interruption(self):
        """Cancel with no file writes even if a rule had already been checked."""
        self.assertEqual(self.select(*QUERY, keys=[32, KeyboardInterrupt]), 130)
        self.assertFalse(list(Path.cwd().iterdir()))
