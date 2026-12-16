"""Regression tests for the public API's UUID-only paginated search."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from test import FIRST, SECOND, ROOT, response, temporary_workspace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import requests
import rulezet


class PublicSearchTests(unittest.TestCase):
    """Cover both the live public schema and older unpaged responses."""

    def setUp(self):
        """Use a disposable config and block all network traffic."""
        self.enterContext(temporary_workspace())
        self.enterContext(redirect_stderr(io.StringIO()))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        Path("rulezet_config.yaml").write_text(
            f"base_url: {ROOT}\ntimeout: 10\noutput_dir: .\n", encoding="utf-8"
        )
        self.target = Path("example.yar")

    def test_public_pages_with_uuids(self):
        """Use top-level counts and nested current_page, ignoring next_page hosts."""
        self.send.side_effect = [
            response(
                {
                    "results": [{"uuid": uuid, "format": "YARA", "content": content}],
                    "total_pages": 2,
                    "total_rules_found": 2,
                    "pagination": {"current_page": page, "next_page": link},
                }
            )
            for page, uuid, content, link in [
                (1, "abc", FIRST, "https://other.invalid/search"),
                (2, "def", SECOND, None),
            ]
        ]
        self.assertEqual(rulezet.main(["-yara", "example", "--config", "rulezet_config.yaml"]), 0)
        self.assertEqual(self.send.call_count, 2)
        self.assertTrue(self.send.call_args.args[0].url.startswith(ROOT))
        self.assertEqual(
            self.target.read_bytes(),
            (
                f"// Source: {ROOT}/rule/detail_rule/abc\n{FIRST}\n\n"
                f"// Source: {ROOT}/rule/detail_rule/def\n{SECOND}\n\n"
            ).encode(),
        )

    def test_pagination_mismatch(self):
        """Never publish results when a later page contradicts the initial counts."""
        first = {
            "pagination": {"current_page": 1},
            "total_pages": 2,
            "total_rules_found": 2,
            "results": [{"uuid": "abc", "content": FIRST, "format": "yara"}],
        }
        for last in (
            {**first, "pagination": {"current_page": 3}},
            {**first, "pagination": {"current_page": 2}, "total_rules_found": 3},
            {"pagination": {"current_page": 2}, "results": []},
        ):
            with self.subTest(last=last):
                self.send.side_effect = [response(first), response(last)]
                self.assertEqual(rulezet.main(["-yara", "example"]), 1)
                self.assertFalse(self.target.exists())

    def test_old_public_server(self):
        """Fallback to the original public endpoint on anonymous unsupported routes."""
        self.send.side_effect = [
            response({}, 404),
            response(
                {
                    "results": [
                        {"format": "suricata", "content": "other"},
                        {"format": "yara", "content": FIRST, "uuid": "abc"},
                    ]
                }
            ),
        ]
        self.assertEqual(rulezet.main(["--search", "example", "-o", str(self.target)]), 0)
        self.assertEqual(
            self.send.call_args.args[0].url,
            f"{ROOT}/api/rule/public/search?search=example",
        )
        data = self.target.read_text(encoding="utf-8")
        self.assertIn(FIRST, data)
        self.assertNotIn("other", data)

    def test_unusable_public_hits(self):
        """Skip blank and malformed hits like the original public search scripts."""
        self.send.return_value = response(
            {
                "results": [
                    None,
                    {"format": "yara", "content": "   "},
                    {"format": "yara", "content": None},
                    {"format": "yara", "uuid": "abc", "content": FIRST},
                ],
                "total_rules_found": 4,
                "total_pages": 1,
            }
        )
        self.assertEqual(rulezet.main(["--search", "example", "-o", str(self.target)]), 0)
        self.assertEqual(self.target.read_text(encoding="utf-8").count(FIRST), 1)

    def test_formats(self):
        """Exercise formats that support combined exports and individual files."""
        formats = {
            "yara": "yar",
            "suricata": "rules",
            "sagan": "rules",
            "sigma": "yml",
            "splunk": "spl",
            "elastic": "toml",
            "nse": "nse",
            "kql": "kql",
            "atr": "yaml",
            "crs": "conf",
            "kunai": "yml",
            "wazuh": "xml",
            "nova": "nov",
            "zeek": "zeek",
            "no format": "txt",
        }
        for kind, extension in formats.items():
            name = kind.replace(" ", "-")
            with self.subTest(kind=kind):
                self.send.return_value = response(
                    {
                        "results": [
                            {
                                "format": kind.upper(),
                                "uuid": "123",
                                "content": f"example {kind}",
                            },
                        ]
                    }
                )
                self.assertEqual(
                    rulezet.main(
                        [
                            f"-{name}",
                            name,
                            "--save-dir",
                            "saved",
                            "-o",
                            f"out/{name}.{extension}",
                        ]
                    ),
                    0,
                )
                url = self.send.call_args.args[0].url
                self.assertEqual(parse_qs(urlsplit(url).query)["rule_type"], [kind])
                files = [
                    Path(f"saved/123__123.{extension}"),
                    Path(f"out/{name}.{extension}"),
                ]
                for path in files:
                    self.assertIn(f"example {kind}", path.read_text(encoding="utf-8"))
                self.assertEqual(rulezet.output_path(name, ".", kind), Path(f"{name}.{extension}"))

    def test_private_sigma(self):
        """Apply the same format to private requests, metadata lookups and exports."""
        Path("rulezet_config.yaml").write_text("api_key: demo-key", encoding="utf-8")
        self.send.side_effect = [
            response(
                {
                    "rules_list": [
                        {"format": "sigma", "id": 1, "to_string": "title: one"},
                        {"format": "sigma", "id": 2},
                    ]
                }
            ),
            response({"format": "Sigma", "content": "---\ntitle: two"}),
        ]
        self.assertEqual(rulezet.main(["-sigma", "word"]), 0)
        search, detail = [c.args[0] for c in self.send.call_args_list]
        self.assertEqual(json.loads(search.body)["rule_type"], "sigma")
        self.assertNotIn("X-API-KEY", detail.headers)
        self.assertEqual(
            Path("word.yml").read_text(encoding="utf-8"),
            "---\ntitle: one\n---\ntitle: two",
        )

    def test_plum_exports(self):
        """Keep individual YAML documents intact for both default and explicit directories."""
        texts = ["name: One\ntags: [demo]\n", "name: Two\nversion: 2\n"]
        rows = [
            {"format": "plum", "uuid": str(i), "title": "Sample", "content": value}
            for i, value in enumerate(texts)
        ]
        self.send.side_effect = [response({"results": rows}), response({"results": rows})]
        Path("rulezet_config.yaml").write_text("output_dir: downloads", encoding="utf-8")
        self.assertEqual(rulezet.main(["-plum", "some query"]), 0)
        self.assertEqual(
            rulezet.main(["--search", "test", "--format", "plum", "--save-dir", "out"]), 0
        )
        for folder in (Path("downloads/some_query"), Path("out")):
            self.assertEqual(
                [p.read_bytes() for p in sorted(folder.glob("*.yaml"))],
                [value.encode() for value in texts],
            )
        self.assertFalse(Path("downloads/some_query.txt").exists())

    def test_plum_refuses_combined_file(self):
        """Neither an explicit Plum filter nor auto-detection may overwrite a single file."""
        path = Path("combined.yaml")
        path.write_bytes(b"old")
        self.send.side_effect = lambda *_a, **_kw: response(
            {
                "results": [
                    {"format": "plum", "content": "name: One"},
                    {"format": "plum", "content": "name: Two"},
                ]
            }
        )
        for options in (["-plum", "sample"], ["--search", "sample"]):
            self.assertEqual(rulezet.main([*options, "--save", str(path)]), 1)
            self.assertEqual(path.read_bytes(), b"old")
