"""Exercise the CLI against in-memory Rulezet responses without network access."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from test import FIRST, SECOND, ROOT, response, temporary_workspace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import requests
import yaml

import rulezet


class RulezetTests(unittest.TestCase):
    """Isolate local settings, output and prepared HTTP requests for each run."""

    def setUp(self):
        """Create a temporary working directory and intercept every HTTP request."""
        self.enterContext(temporary_workspace())
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.settings = {"base_url": ROOT + "/", "timeout": 12, "output_dir": "."}
        self.target = Path("nemesiis.yar")

    def invoke(self, *args, config="config.yaml"):
        """Write current settings then run the default search with optional flags."""
        Path(config).write_text(yaml.safe_dump(self.settings), encoding="utf-8")
        return rulezet.main(["-yara", "nemesiis", *args])

    def test_authenticated_search(self):
        """Check web filters, exact deduplication, source order and token isolation."""
        self.settings.update(api_key="demo-key", per_page=2)
        self.send.side_effect = [
            response(
                {
                    "success": True,
                    "page": 1,
                    "pages": 2,
                    "total": 3,
                    "per_page": 2,
                    "rules": [
                        {"id": 11, "format": "yara", "to_string": FIRST},
                        {"id": 12, "format": "YARA", "to_string": SECOND},
                    ],
                }
            ),
            response(
                {
                    "success": True,
                    "page": 2,
                    "pages": 2,
                    "total": 3,
                    "per_page": 2,
                    "rules": [{"id": 13, "format": "yara", "to_string": FIRST}],
                }
            ),
        ]
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.send.call_count, 2)
        for number, call in enumerate(self.send.call_args_list, start=1):
            request = call.args[0]
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.url, ROOT + "/api/rule/private/search")
            self.assertEqual(request.headers["X-API-KEY"], "demo-key")
            self.assertEqual(
                json.loads(request.body),
                {
                    "search": "nemesiis",
                    "rule_type": "yara",
                    "page": number,
                    "per_page": 2,
                },
            )
            self.assertFalse(call.kwargs["allow_redirects"])
            self.assertEqual(call.kwargs["timeout"], 12)
        self.assertEqual(
            self.target.read_bytes(),
            (
                f"// Source: {ROOT}/api/rule/public/detail/11\n{FIRST}\n\n"
                f"// Source: {ROOT}/api/rule/public/detail/12\n{SECOND}\n\n"
            ).encode(),
        )
        self.assertIn("Saved 2", self.out.getvalue())
        self.assertNotIn("demo-key", self.out.getvalue() + self.err.getvalue())

    def test_public_search_and_detail(self):
        """Verify public lookup, metadata-only hits, format filtering and -o."""
        self.settings["output_dir"] = "unused"
        self.send.side_effect = [
            response(
                {
                    "rule_list": [
                        {"id": 76, "format": "sigma", "to_string": "ignore"},
                        {"id": 77, "format": "yara", "title": "Example"},
                    ],
                    "total_pages": 2,
                }
            ),
            response({"id": 77, "format": "yara", "to_string": FIRST}),
            response({"rule_list": [{"id": 78, "to_string": SECOND}], "total_pages": 2}),
        ]
        target = Path("out/custom.yar")
        self.assertEqual(self.invoke("-o", str(target)), 0)
        search, detail, last = [c.args[0] for c in self.send.call_args_list]
        self.assertEqual(search.method, "GET")
        self.assertEqual(urlsplit(search.url).path, "/instance/api/rule/public/searchPage")
        self.assertEqual(
            parse_qs(urlsplit(search.url).query),
            {
                "search": ["nemesiis"],
                "rule_type": ["yara"],
                "page": ["1"],
                "per_page": ["100"],
            },
        )
        self.assertNotIn("X-API-KEY", search.headers)
        self.assertEqual(detail.url, ROOT + "/api/rule/public/detail/77")
        self.assertIn("page=2", last.url)
        self.assertIn(FIRST, target.read_text(encoding="utf-8"))
        self.assertNotIn("ignore", target.read_text(encoding="utf-8"))
        self.assertFalse(Path("unused").exists())

    def test_filename_and_config(self):
        """Keep search text intact and confine the generated filename to output_dir."""
        self.settings["output_dir"] = "downloads"
        self.send.return_value = response({"rules": [{"id": 20, "to_string": FIRST}]})
        Path("other.yaml").write_text(yaml.safe_dump(self.settings), encoding="utf-8")
        query = "../cobalt strike & test"
        self.assertEqual(rulezet.main(["-yara", query, "--config", "other.yaml"]), 0)
        url = self.send.call_args.args[0].url
        self.assertEqual(parse_qs(urlsplit(url).query)["search"], [query])
        self.assertTrue(Path("downloads/cobalt_strike_test.yar").is_file())

    def test_empty_search(self):
        """No matches create no output and leave an earlier file intact."""
        self.send.side_effect = [
            response({"rules": [], "pages": 0}),
            response({"rules": []}),
        ]
        self.assertEqual(self.invoke(config="config.example.yaml"), 0)
        self.assertFalse(self.target.exists())
        self.target.write_bytes(b"old")
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.target.read_bytes(), b"old")

    def test_partial_download_fails(self):
        """A missing page or network failure must never publish a partial file."""
        self.target.write_bytes(b"existing")
        first = {"page": 1, "pages": 2, "rules": [{"id": 1, "to_string": FIRST}]}
        for failure in (
            requests.Timeout("timeout"),
            response({}, 503),
            response(first),
            response({"page": 2, "pages": 2, "rules": []}),
        ):
            with self.subTest(failure=failure):
                self.send.side_effect = [response(first), failure]
                self.assertEqual(self.invoke(), 1)
                self.assertEqual(self.target.read_bytes(), b"existing")

    def test_incomplete_count(self):
        """Do not publish a page that claims more matches than were delivered."""
        self.settings["api_key"] = "demo-key"
        self.send.return_value = response(
            {
                "page": 1,
                "pages": 1,
                "total": 2,
                "rules": [{"id": 1, "to_string": FIRST}],
            }
        )
        self.assertEqual(self.invoke(), 1)
        self.assertFalse(self.target.exists())

    def test_identical_pages_with_distinct_page_numbers(self):
        """Duplicate hits on two explicitly numbered pages produce a single copy."""
        rows = [{"id": 1, "to_string": FIRST}]
        self.send.side_effect = [
            response({"page": 1, "pages": 2, "total": 2, "rules": rows}),
            response({"page": 2, "pages": 2, "total": 2, "rules": rows}),
        ]
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.target.read_text(encoding="utf-8").count(FIRST), 1)

    def test_invalid_responses(self):
        """Reject invalid JSON, broken rules and unexpected detail responses."""
        for invalid in (
            b"<html>",
            {"success": False},
            {"rules": {}},
            {"rules": [None]},
            {"rules": [{"id": "../other", "to_string": FIRST}]},
            {"rules": [], "pages": -1},
        ):
            with self.subTest(invalid=invalid):
                self.send.side_effect = [response(invalid)]
                self.assertEqual(self.invoke(), 1)
        for detail in ({}, {"format": "sigma", "to_string": "other"}):
            self.send.side_effect = [response({"rules": [{"id": 5}]}), response(detail)]
            self.assertEqual(self.invoke(), 1)
        self.assertFalse(self.target.exists())

    def test_key_errors(self):
        """Do not follow redirects, retry anonymously or print a rejected token."""
        self.settings["api_key"] = "demo-key"
        for status in (302, 401, 403):
            self.send.side_effect = [response({"message": "demo-key"}, status)]
            self.assertEqual(self.invoke(), 1)
            self.assertIn(str(status), self.err.getvalue())
        self.assertNotIn("demo-key", self.err.getvalue())
        self.assertFalse(self.target.exists())

    def test_invalid_config(self):
        """Reject malformed or unsafe settings before sending requests."""
        for changes in (
            {"base_url": "http://example.test", "api_key": "demo-key"},
            {"base_url": "https://user:pass@example.test"},
            {"timeout": False},
            {"api_key": "demo-key\n"},
            {"per_page": 101},
            {"output_dir": ""},
        ):
            with self.subTest(changes=changes):
                with patch.dict(self.settings, changes):
                    self.assertEqual(self.invoke(), 1)
        Path("config.yaml").write_text("api_key: [demo-key", encoding="utf-8")
        self.assertEqual(rulezet.main(["-yara", "test"]), 1)
        self.assertNotIn("demo-key", self.err.getvalue())
        self.send.assert_not_called()

    def test_replace_failure(self):
        """Remove the temporary file if the operating system denies publication."""
        self.target.write_bytes(b"existing")
        self.send.return_value = response({"rules": [{"id": 1, "to_string": FIRST}]})
        with patch.object(Path, "replace", side_effect=PermissionError("denied")):
            self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.target.read_bytes(), b"existing")
        self.assertEqual(set(Path().iterdir()), {Path("config.yaml"), self.target})

    def test_empty_query(self):
        """Reject an empty search before it can request the complete collection."""
        with self.assertRaises(SystemExit) as caught:
            rulezet.main(["-yara", " "])
        self.assertEqual(caught.exception.code, 2)
        self.send.assert_not_called()
