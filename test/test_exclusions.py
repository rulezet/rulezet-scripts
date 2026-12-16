"""Local exclusions for scans, exports and listings without any external service."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from test import FIRST, SECOND, response, temporary_workspace
from unittest.mock import patch

import requests

import rulezet

UUID = "49a8a34f-8808-4265-9d3f-db432e341514"
NAME = "CVE_2026_28466_OpenClaw_Malicious_Payload"


class ExclusionTests(unittest.TestCase):
    """Check that all operations see only the retained sources."""

    def setUp(self):
        """Use a private working directory and capture both output streams."""
        self.enterContext(temporary_workspace())
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.rows = [
            {"uuid": UUID, "title": "First", "content": FIRST, "format": "yara"},
            {
                "title": "Second",
                "content": f"private rule {NAME} : demo {{ condition: true }}",
                "format": "yara",
            },
            {"title": "First aid", "content": SECOND, "format": "yara"},
        ]
        self.send.side_effect = lambda *_a, **_kw: response({"results": self.rows})
        self.query = ["--search", "cve-2026"]

    def test_scan_by_uuid_and_identifier(self):
        """Exclude both selectors before compilation even when the YARA title differs."""
        args = [
            *self.query,
            "--yarascan",
            "files",
            "--recursive",
            "--scan-timeout",
            "30",
            "--exclude-rule",
            UUID.upper(),
            "--exclude-rule",
            NAME,
        ]
        with patch.object(rulezet, "run_scan") as scan:
            self.assertEqual(rulezet.main(args), 0)
        self.assertEqual([r.title for r in scan.call_args.args[0]], ["First aid"])
        self.assertIn("Excluded 2 rule(s)", self.err.getvalue())
        self.assertNotIn(NAME, self.send.call_args.args[0].url)
        self.assertNotIn(UUID.upper(), self.send.call_args.args[0].url)

    def test_exact_title_and_limit(self):
        """Do not match title prefixes or refill a filtered page from another format."""
        args = [
            *self.query,
            "--format",
            "yara,sigma",
            "--list",
            "--limit",
            "3",
            "--exclude-rule",
            "First",
            "--save",
            "kept.txt",
        ]
        self.assertEqual(rulezet.main(args), 0)
        self.assertEqual(self.send.call_count, 1)
        self.assertIn("1. [yara] | Second", self.out.getvalue())
        self.assertIn("2. [yara] | First aid", self.out.getvalue())
        self.assertNotIn(FIRST, Path("kept.txt").read_text(encoding="utf-8"))

    def test_all_excluded(self):
        """Skip engine calls and preserve an existing export when no source remains."""
        Path("existing.yar").write_text("original", encoding="utf-8")
        with patch.object(rulezet, "run_scan") as scan:
            self.assertEqual(
                rulezet.main(
                    [
                        *self.query,
                        "--limit",
                        "1",
                        "--exclude-rule",
                        "One",
                        "--yarascan",
                        "files",
                        "--save",
                        "existing.yar",
                    ]
                ),
                2,
            )
            scan.assert_not_called()
        self.assertEqual(Path("existing.yar").read_text(encoding="utf-8"), "original")

    def test_suricata(self):
        """Filter Suricata results by exact title before invoking the engine."""
        self.rows = [
            {"format": "suricata", "title": name, "content": "alert tcp"}
            for name in ("Test, local", "Keep")
        ]
        Path("sample.pcap").touch()
        with patch.object(rulezet, "scan_suricata", return_value=0) as scan:
            self.assertEqual(
                rulezet.main(
                    [*self.query, "--suricatascan", "sample.pcap", "--exclude-rule", "Test, local"]
                ),
                0,
            )
        self.assertEqual([r.title for r in scan.call_args.args[1]], ["Keep"])

    def test_unmatched_and_blank(self):
        """Reject empty selectors and report typos without hiding actual rules."""
        with self.assertRaises(SystemExit):
            rulezet.main([*self.query, "--exclude-rule", "  "])
        self.send.assert_not_called()
        self.rows[0]["content"] = "/* rule Missing { condition: true } */\n" + FIRST
        self.assertEqual(rulezet.main([*self.query, "--exclude-rule", "Missing"]), 0)
        self.assertIn("Missing", self.err.getvalue())
        self.assertIn("Found 3", self.err.getvalue())
