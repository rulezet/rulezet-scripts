"""Offline regression tests for filter encoding, access and help topics."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from test import FIRST, response, temporary_workspace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import requests

import rulezet


class FilterTests(unittest.TestCase):
    """Inspect prepared requests without reading personal settings or using a real key."""

    def setUp(self):
        """Isolate all configuration, HTTP calls and output."""
        self.enterContext(temporary_workspace())
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_scan_alias(self):
        """Keep legacy scan commands compatible with the documented option."""
        query = ["--search", "demo"]
        current = rulezet.parse_args([*query, "--yarascan", "sample"])
        self.assertEqual(current.format, "yara")
        self.assertEqual(current.run, Path("sample"))
        self.assertEqual(current, rulezet.parse_args([*query, "--run", "sample"]))

    def test_public_author(self):
        """Preserve author and query across the legacy endpoint fallback."""
        self.send.side_effect = [
            response({}, 404),
            response({"results": [{"format": "yara", "content": FIRST}]}),
        ]
        self.assertEqual(rulezet.main(["--search", "test", "--author", " Alice Smith "]), 0)
        self.assertEqual(self.send.call_count, 2)
        for call in self.send.call_args_list:
            request = call.args[0]
            self.assertEqual(request.method, "GET")
            self.assertNotIn("X-API-KEY", request.headers)
            params = parse_qs(urlsplit(request.url).query)
            self.assertEqual(params["author"], ["Alice Smith"])
            self.assertEqual(params["search"], ["test"])

    def test_private_filters(self):
        """Keep filters typed and consistent over pages, formats and shortcuts."""
        Path("rulezet_config.yaml").write_text("api_key: test-key", encoding="utf-8")
        self.send.side_effect = [
            response({"page": 1, "pages": 2, "rules": [{"content": FIRST}]}),
            response({"page": 2, "pages": 2, "rules": [{"content": FIRST}]}),
            response({"page": 1, "pages": 1, "rules": []}),
        ]
        args = [
            "--search",
            "demo",
            "--format",
            "yara,sigma",
            "--author",
            "Alice Smith",
            "--tags",
            "windows, malware",
            "--tags",
            "example",
            "--source",
            "github.com, internal",
            "--license",
            "MIT",
            "--license",
            "GPL",
            "--search-field",
            "content",
            "--exact-match",
        ]
        self.assertEqual(rulezet.main(args), 0)
        self.assertEqual(self.send.call_count, 3)
        for call, (kind, page) in zip(
            self.send.call_args_list, [("yara", 1), ("yara", 2), ("sigma", 1)]
        ):
            request = call.args[0]
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.headers["X-API-KEY"], "test-key")
            self.assertEqual(
                json.loads(request.body),
                {
                    "search": "demo",
                    "rule_type": kind,
                    "author": "Alice Smith",
                    "tags": ["windows", "malware", "example"],
                    "source": "github.com,internal",
                    "license": "MIT,GPL",
                    "search_field": "content",
                    "exact_match": True,
                    "page": page,
                    "per_page": 100,
                },
            )

    def test_private_filters_without_key(self):
        """Private options must never degrade to unfiltered anonymous requests."""
        for flags in (
            ["--tags", "demo"],
            ["--license", "MIT"],
            ["--source", "test"],
            ["--exact-match"],
            ["--search-field", "title"],
        ):
            with self.subTest(flags=flags):
                self.assertEqual(rulezet.main(["-yara", "demo", *flags]), 1)
        self.assertIn("api_key", self.err.getvalue())
        self.send.assert_not_called()
        self.assertFalse(Path("demo.yar").exists())

    def test_invalid_values(self):
        """Reject blank filters, empty list entries and invalid field names."""
        for flags in (
            ["--tags", "a,,b"],
            ["--source", " "],
            ["--license", "MIT,"],
            ["--search-field", "body"],
        ):
            with self.subTest(flags=flags), self.assertRaises(SystemExit) as caught:
                rulezet.main(["-sigma", "demo", *flags])
            self.assertEqual(caught.exception.code, 2)
        self.assertEqual(rulezet.main(["-sigma", "demo", "--author", " "]), 1)
        self.send.assert_not_called()

    def test_help_topics(self):
        """Both help topics and full help work without configuration or requests."""

        def help_text(*args):
            """Capture CLI help for the given spelling."""
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(rulezet.main(list(args)), 0)
            return output.getvalue()

        with patch.object(rulezet, "find_config") as lookup:
            search = help_text("help", "search")
            output = help_text("help", "output")
            full = help_text("--help")
            self.assertNotIn("--run", full)
            self.assertNotIn("--run", output)
            self.assertEqual(help_text("--help", "output"), output)
            self.assertEqual(help_text("help"), full)
            for option in (
                "--author",
                "--source",
                "--license",
                "--tags",
                "--exact-match",
                "--search-field",
                "--limit",
                "--config",
                "--list-formats",
            ):
                self.assertIn(option, search)
                self.assertIn(option, full)
                self.assertNotIn(option, output)
            for option in (
                "--print-rules",
                "--save",
                "--save-dir",
                "--yarascan",
                "--suricatascan",
                "--json",
                "--reload-command",
            ):
                self.assertIn(option, output)
                self.assertIn(option, full)
                self.assertNotIn(option, search)
            with self.assertRaises(SystemExit):
                rulezet.main(["help", "missing"])
            lookup.assert_not_called()
            self.send.assert_not_called()
