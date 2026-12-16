"""Private configuration discovery independent of the working directory."""

import io
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from test import FIRST, response, temporary_workspace
from unittest.mock import patch

import requests

import rulezet


class ConfigTests(unittest.TestCase):
    """Run from a separate working directory with a controlled script and home."""

    def setUp(self):
        """Install isolated paths and capture every prepared HTTP request."""
        self.enterContext(temporary_workspace())
        self.folder = Path.cwd()
        Path.home().mkdir()
        Path("work").mkdir()
        self.enterContext(chdir("work"))
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.send.side_effect = lambda *_a, **_kw: response(
            {"rules": [{"id": 5, "to_string": FIRST}]}
        )
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))

    def test_no_config_required(self):
        """Use built-in public defaults and ignore unrelated files in cwd."""
        Path("rulezet_config.yaml").write_text("api_key: unexpected", encoding="utf-8")
        self.assertEqual(rulezet.main(["-yara", "example"]), 0)
        self.assertTrue(Path("example.yar").is_file())
        request = self.send.call_args.args[0]
        self.assertEqual(request.method, "GET")
        self.assertTrue(request.url.startswith("https://rulezet.org/api/rule/public/searchPage?"))
        self.assertEqual(self.send.call_args.kwargs["timeout"], 30)
        self.assertTrue(self.send.call_args.kwargs["verify"])
        self.assertNotIn("X-API-KEY", request.headers)

    def test_precedence(self):
        """Explicit file wins over script, home and previous CLI paths in that order."""
        candidates = [
            self.folder / "config.yaml",
            Path.home() / "rulezet_config.yaml",
            Path.home() / ".rulezet_config.yaml",
            self.folder / ".rulezet_config.yaml",
            self.folder / "rulezet_config.yaml",
        ]
        for number, path in enumerate(candidates, 1):
            with self.subTest(path=path):
                path.write_text(f"timeout: {number}", encoding="utf-8")
                self.assertEqual(rulezet.find_config(), path)
                self.assertEqual(rulezet.main(["--search", "word"]), 0)
                self.assertEqual(self.send.call_args.kwargs["timeout"], number)
        Path("explicit.yaml").write_text("timeout: 23", encoding="utf-8")
        self.assertEqual(rulezet.main(["--config", "explicit.yaml", "--search", "word"]), 0)
        self.assertEqual(self.send.call_args.kwargs["timeout"], 23)
        self.assertEqual(rulezet.main(["--config", "missing.yaml", "--search", "word"]), 1)
        self.assertEqual(self.send.call_count, len(candidates) + 1)

    def test_home_key(self):
        """A partial home file authenticates anywhere without copying keys into cwd."""
        for name in ("rulezet_config.yaml", ".rulezet_config.yaml"):
            with self.subTest(name=name):
                (Path.home() / name).write_text(
                    "api_key: demo-key\noutput_dir: ~/downloads", encoding="utf-8"
                )
                self.assertEqual(rulezet.main(["-yara", "word"]), 0)
                request = self.send.call_args.args[0]
                self.assertEqual(request.method, "POST")
                self.assertEqual(request.headers["X-API-KEY"], "demo-key")
                self.assertTrue((Path.home() / "downloads/word.yar").is_file())
                self.assertEqual(list(Path.cwd().iterdir()), [])
                self.assertNotIn("demo-key", self.out.getvalue() + self.err.getvalue())

    def test_public_overrides(self):
        """CLI values override file settings for an anonymous private instance."""
        (Path.home() / ".rulezet_config.yaml").write_text("timeout: 3", encoding="utf-8")
        self.assertEqual(
            rulezet.main(
                [
                    "--search",
                    "abc",
                    "--api-base",
                    "https://local.test/",
                    "--timeout",
                    "8",
                    "--insecure",
                ]
            ),
            0,
        )
        call = self.send.call_args
        self.assertTrue(call.args[0].url.startswith("https://local.test/api/"))
        self.assertEqual(call.kwargs["timeout"], 8)
        self.assertFalse(call.kwargs["verify"])

    def test_key_cannot_be_redirected(self):
        """TLS verification and a fixed destination are mandatory for saved keys."""
        (self.folder / "rulezet_config.yaml").write_text("api_key: demo-key", encoding="utf-8")
        for options in (["--api-base", "https://other.example"], ["--insecure"]):
            self.assertEqual(rulezet.main(["-yara", "test", *options]), 1)
        self.assertNotIn("demo-key", self.err.getvalue())
        self.send.assert_not_called()

    def test_no_arguments(self):
        """Show two runnable examples without reading settings or contacting Rulezet."""
        with patch.object(rulezet, "find_config") as lookup:
            self.assertEqual(rulezet.main([]), 0)
            lookup.assert_not_called()
        self.send.assert_not_called()
        self.assertEqual(self.err.getvalue(), "")
        help_text = self.out.getvalue()
        self.assertIn("./rulezet.py --help", help_text)
        listing, saving = [
            line.split()[1:]
            for line in help_text.splitlines()
            if line.strip().startswith("./rulezet.py --search")
        ]
        self.assertIn("--list", listing)
        self.assertIn("--save", saving)
        self.assertEqual(rulezet.main(listing), 0)
        self.assertFalse(Path("quakbot.yar").exists())
        self.assertEqual(rulezet.main(saving), 0)
        self.assertIn(FIRST, Path("quakbot.yar").read_text(encoding="utf-8"))
