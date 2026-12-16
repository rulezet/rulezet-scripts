"""Security regressions using isolated files and synthetic HTTP replies."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from test import FIRST, response, temporary_workspace
from unittest.mock import patch

import requests

import rulezet


class SecurityTests(unittest.TestCase):
    """Check that untrusted results cannot alter local settings or diagnostics."""

    def setUp(self):
        """Keep all requests and output inside the test fixture."""
        self.enterContext(temporary_workspace())
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))

    def test_reserved_names(self):
        """An ATR query must never create a file read as settings on the next run."""
        self.send.return_value = response({"rules": [{"format": "atr", "content": "timeout: 1"}]})
        self.assertEqual(rulezet.main(["-atr", "rulezet_config"]), 1)
        self.assertFalse(Path("rulezet_config.yaml").exists())

    def test_active_config(self):
        """Preserve an explicitly named configuration through path aliases."""
        Path("custom").write_bytes(b"timeout: 2")
        self.send.return_value = response({"rules": [{"content": FIRST}]})
        self.assertEqual(rulezet.main(["--config", "custom", "-yara", "demo", "-o", "custom"]), 1)
        self.assertEqual(Path("custom").read_bytes(), b"timeout: 2")

    def test_terminal(self):
        """Terminal controls must never execute when displaying downloaded rules."""
        marker = "\x1b[2J"
        self.send.return_value = response(
            {"results": [{"uuid": marker, "content": FIRST + marker}]}
        )
        with patch.object(self.out, "isatty", return_value=True):
            self.assertEqual(
                rulezet.main(["--search", "demo", "--print-rules", "-o", "demo.yar"]), 0
            )
        self.assertNotIn(marker, self.out.getvalue())
        self.assertIn(marker.encode(), Path("demo.yar").read_bytes())

    def test_diagnostics(self):
        """File errors cannot add fake log lines or terminal escape sequences."""
        name = "missing\nFAKE\x1b[2J<tag>" + "x" * 120
        self.assertEqual(rulezet.main(["--config", name, "-yara", "x"]), 1)
        self.assertNotIn("\x1b", self.err.getvalue())
        self.assertNotIn("<tag>", self.err.getvalue())
        self.assertLess(len(self.err.getvalue()), 120)

    def test_network_error(self):
        """Keep transport exception details out of diagnostics."""
        Path("rulezet_config.yaml").write_text("api_key: private-token", encoding="utf-8")
        self.send.side_effect = requests.ConnectionError("private-token")
        self.assertEqual(rulezet.main(["-yara", "test"]), 1)
        self.assertNotIn("private-token", self.err.getvalue())

    def test_size_limit(self):
        """Stop a large page before replacing a previous download."""
        Path("demo.yar").write_bytes(b"old")
        self.send.return_value = response({"rules": [{"content": FIRST}]})
        with patch.object(rulezet, "MAX_RESPONSE_BYTES", 32, create=True):
            self.assertEqual(rulezet.main(["-yara", "demo"]), 1)
        self.assertEqual(Path("demo.yar").read_bytes(), b"old")

    def test_limit_no_extra_lookups(self):
        """Apply the YAML cap before ID lookups or later pages, after format filtering."""
        Path("rulezet_config.yaml").write_text("max_rules: 1", encoding="utf-8")
        self.send.side_effect = [
            response(
                {
                    "pages": 2,
                    "rules": [
                        {"format": "sigma", "id": 1},
                        {"content": FIRST},
                        {"id": 3},
                    ],
                }
            )
        ]
        self.assertEqual(rulezet.main(["-yara", "demo"]), 0)
        self.assertIn("limit reached", self.err.getvalue())
        self.assertEqual(self.send.call_count, 1)
        self.assertIn("per_page=1", self.send.call_args.args[0].url)

    def test_override_limit(self):
        """CLI overrides the YAML cap and counts duplicate hits across private pages."""
        Path("rulezet_config.yaml").write_text(
            "max_rules: 1\nper_page: 2\napi_key: demo", encoding="utf-8"
        )
        self.send.side_effect = [
            response(
                {
                    "page": 1,
                    "pages": 3,
                    "rules": [{"content": FIRST}, {"content": FIRST}],
                }
            ),
            response({"page": 2, "pages": 3, "rules": [{"content": "second"}, {"id": 3}]}),
        ]
        self.assertEqual(rulezet.main(["-yara", "demo", "--limit", "3"]), 0)
        self.assertEqual(self.send.call_count, 2)
        text = Path("demo.yar").read_text(encoding="utf-8")
        self.assertEqual(text.count(FIRST), 1)
        self.assertIn("second", text)
        self.assertIn("limit reached", self.err.getvalue())

    def test_bad_limit(self):
        """Zero, negative, and boolean limits cannot bypass the cap."""
        for limit in ("0", "-1", "true"):
            Path("rulezet_config.yaml").write_text(f"max_rules: {limit}", encoding="utf-8")
            self.assertEqual(rulezet.main(["-yara", "demo"]), 1)
            with self.assertRaises(SystemExit):
                rulezet.main(["-yara", "demo", "--max-rules", limit])
        self.send.assert_not_called()

    def test_default_cap(self):
        """Stop after ten full pages even if the API advertises an eleventh."""
        self.send.side_effect = [
            response({"page": number, "pages": 11, "rules": [{"content": FIRST}] * 100})
            for number in range(1, 11)
        ]
        self.assertEqual(rulezet.main(["--search", "demo"]), 0)
        self.assertEqual(self.send.call_count, 10)
        self.assertIn("Found 1000", self.err.getvalue())
        self.assertIn("limit reached", self.err.getvalue())

    def test_combined_size(self):
        """Include public detail requests in the same decoded response budget."""
        self.send.side_effect = [
            response({"rules": [{"id": 5}]}),
            response({"content": FIRST}),
        ]
        with patch.object(rulezet, "MAX_SEARCH_BYTES", 85):
            self.assertEqual(rulezet.main(["-yara", "demo"]), 1)
        self.assertEqual(self.send.call_count, 2)
        self.assertFalse(Path("demo.yar").exists())
