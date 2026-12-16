"""Rule exports, local engine integrations and compatibility entry points."""

import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from test import FIRST, ROOT, response, temporary_workspace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import requests

import rulezet

SIGNATURE = 'alert tcp any any -> any any (msg:"Rulezet example"; sid:1000001; rev:1;)'
YARA_SOURCE = 'rule Example : demo { meta: sample = 42 strings: $a = "example" condition: $a }'
HAS_YARA = find_spec("yara") is not None


class ActionTests(unittest.TestCase):
    """Exercise actions using only temporary files and in-memory API fixtures."""

    def setUp(self):
        """Isolate local files, output and network calls."""
        self.enterContext(temporary_workspace())
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))

    def serve(self, *rows):
        """Configure a reusable public API fixture for multiple invocations."""
        self.send.side_effect = lambda *_a, **_kw: response({"results": rows})

    def test_legacy_suricata(self):
        """The old name selects Suricata, including printable, commented metadata."""
        self.serve(
            {"format": "YARA", "content": FIRST},
            {
                "format": "Suricata",
                "content": "  " + SIGNATURE + "\r\n",
                "uuid": "xyz",
                "author": "Ann",
                "title": "../Demo alert",
                "creation_date": "2026-01-03",
                "description": "one\r\ntwo",
            },
        )
        with patch.object(sys, "argv", ["bin/rulezet-suricata.py"]):
            code = rulezet.main(
                [
                    "--search",
                    "word",
                    "--api-base",
                    ROOT,
                    "--print-rules",
                    "--save-dir",
                    "saved",
                    "--output-file",
                    "combined/file.rules",
                    "--suricata-rules-dir",
                    "install/rules",
                ]
            )
        self.assertEqual(code, 0)
        self.assertTrue(Path("install/rules").is_dir())
        self.assertEqual(
            Path("saved/Demo_alert__xyz.rules").read_bytes(),
            (SIGNATURE + "\n").encode(),
        )
        self.assertIn("# rule_index: 1", self.out.getvalue())
        for data in (
            self.out.getvalue(),
            Path("combined/file.rules").read_text(encoding="utf-8"),
        ):
            self.assertIn(f"# source: {ROOT}/rule/detail_rule/xyz", data)
            self.assertIn("# description: one two", data)
            self.assertIn("# author: Ann", data)
            self.assertIn("# created: 2026-01-03", data)
            self.assertEqual(
                [line for line in data.splitlines() if line and not line.startswith("#")],
                [SIGNATURE],
            )
        url = urlsplit(self.send.call_args.args[0].url)
        self.assertEqual(parse_qs(url.query)["rule_type"], ["suricata"])

    def test_commands(self):
        """Only reload after writing and successful validation, propagating exit codes."""
        self.serve({"format": "suricata", "content": SIGNATURE})
        args = [
            "--search",
            "word",
            "--output-file",
            "out.rules",
            "--test-command",
            'check "one argument"',
            "--reload-command",
            "reload --rules",
        ]
        commands = []

        def execute(command, **kwargs):
            self.assertTrue(Path("out.rules").is_file())
            self.assertFalse(kwargs.get("shell"))
            commands.append(command)
            return Mock(stdout="checked", stderr="diagnostic", returncode=statuses.pop(0))

        for statuses, expected in [([5], 5), ([0, 7], 7), ([0, 0], 0)]:
            commands.clear()
            with patch("subprocess.run", side_effect=execute):
                self.assertEqual(rulezet.main(args), expected)
            self.assertEqual(commands[0], ["check", "one argument"])
            self.assertEqual(commands[1:], [] if expected == 5 else [["reload", "--rules"]])
            self.assertIn("checked", self.out.getvalue())
            self.assertIn("diagnostic", self.err.getvalue())

    def test_existing_suricata_file(self):
        """Do not revoke the Suricata service's read access on atomic replacement."""
        self.serve({"format": "suricata", "content": SIGNATURE})
        path = Path("existing.rules")
        path.write_bytes(b"old")
        path.chmod(0o640)
        self.assertEqual(rulezet.main(["-suricata", "demo", "-o", str(path)]), 0)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertIn(SIGNATURE, path.read_text(encoding="utf-8"))

    def test_no_actions_after_failure(self):
        """An empty search, API error or filesystem error cannot trigger a reload."""
        args = [
            "--search",
            "word",
            "--format",
            "suricata",
            "-o",
            "existing.rules",
            "--reload-command",
            "reload",
        ]
        path = Path("existing.rules")
        path.write_bytes(b"old")
        with patch("subprocess.run") as run:
            self.send.side_effect = [response({"results": []}), response({}, 500)]
            self.assertEqual(rulezet.main(args), 2)
            self.assertEqual(rulezet.main(args), 1)
            self.serve({"format": "suricata", "content": SIGNATURE})
            with patch.object(Path, "replace", side_effect=PermissionError("denied")):
                self.assertEqual(rulezet.main(args), 1)
            run.assert_not_called()
        self.assertEqual(path.read_bytes(), b"old")

    def test_legacy_yara(self):
        """Print full metadata and save individual sources without name collisions."""
        self.serve(
            {
                "format": "yara",
                "content": FIRST,
                "uuid": "id",
                "title": "../../A b",
                "author": "Ann",
            },
            {"format": "yara", "content": YARA_SOURCE, "uuid": "id", "title": "A:b"},
            {"format": "suricata", "content": SIGNATURE},
        )
        with patch.object(sys, "argv", ["bin/rulezet-yara.py"]):
            self.assertEqual(
                rulezet.main(["--search", "word", "--print-rules", "--save-dir", "saved"]),
                0,
            )
        self.assertIn("Author      : Ann", self.out.getvalue())
        self.assertIn("https://rulezet.org/rule/detail_rule/id", self.out.getvalue())
        self.assertNotIn(SIGNATURE, self.out.getvalue())
        self.assertEqual(Path("saved/A_b__id.yar").read_bytes(), FIRST.encode())
        self.assertEqual(Path("saved/A_b__id_2.yar").read_bytes(), YARA_SOURCE.encode())
        self.assertFalse(Path("word.yar").exists())

    @unittest.skipUnless(HAS_YARA, "requires optional yara-python")
    def test_recursive_yara(self):
        """Compile duplicate names, skip invalid sources and retain match provenance."""
        self.serve(
            {"format": "yara", "uuid": "one", "content": YARA_SOURCE},
            {"format": "yara", "uuid": "bad", "content": "bad syntax"},
            {"format": "yara", "uuid": "two", "content": YARA_SOURCE},
        )
        Path("files/dir").mkdir(parents=True)
        Path("files/no-match").write_bytes(b"nothing")
        Path("files/dir/match").write_bytes(b"example")
        args = ["--search", "demo", "--yarascan", "files", "--fast", "--scan-timeout", "5"]
        self.assertEqual(rulezet.main(args), 0)
        self.assertIn("No matches", self.err.getvalue())
        self.assertEqual(rulezet.main([*args, "--recursive", "--json", "--print-rules"]), 0)
        report = json.loads(self.out.getvalue())
        self.assertEqual(report["target"], "files")
        self.assertEqual(len(report["matches"]), 1)
        result = report["matches"][0]
        self.assertEqual(Path(result["file"]), Path("files/dir/match"))
        matched = result["matched_rules"]
        self.assertEqual({m["uuid"] for m in matched}, {"one", "two"})
        self.assertEqual(len({m["namespace"] for m in matched}), 2)
        for match in matched:
            self.assertEqual(match["rule"], "Example")
            self.assertEqual(match["rule_type"], "yara")
            self.assertTrue(match["rule_url"].endswith("/" + match["uuid"]))
            self.assertEqual(match["meta"], {"sample": 42})
            self.assertEqual(match["tags"], ["demo"])
        self.assertIn("uuid='bad'", self.err.getvalue())

    @unittest.skipUnless(HAS_YARA, "requires optional yara-python")
    def test_scan_file(self):
        """Single-file scans show text results and fail for missing or unusable inputs."""
        Path("sample").write_bytes(b"example")
        self.serve({"format": "yara", "content": YARA_SOURCE})
        args = ["--search", "demo", "--yarascan"]
        self.assertEqual(rulezet.main([*args, "sample"]), 0)
        self.assertIn("rule=Example", self.err.getvalue())
        self.assertEqual(rulezet.main([*args, "missing"]), 1)
        Path("local.yar").write_text(FIRST, encoding="utf-8")
        self.serve({"format": "yara", "content": 'include "local.yar"'})
        self.assertEqual(rulezet.main([*args, "sample"]), 1)
        self.assertIn("failed compilation", self.err.getvalue())

    def test_scan_errors(self):
        """Report file errors and keep the YARA library optional for downloads."""
        Path("sample").write_bytes(b"example")
        self.serve({"format": "yara", "content": FIRST})
        args = [
            "--search",
            "demo",
            "--yarascan",
            "sample",
            "--json",
            "--fast",
            "--scan-timeout",
            "4",
        ]
        with patch.dict(sys.modules, yara=None):
            self.assertEqual(rulezet.main(["--search", "demo"]), 0)
            self.assertEqual(rulezet.main(args), 1)
            self.assertIn("yara-python", self.err.getvalue())
        fake = Mock(Error=RuntimeError)
        compiled = fake.compile.return_value
        compiled.match.side_effect = RuntimeError("timeout")
        with patch.dict(sys.modules, yara=fake):
            self.assertEqual(rulezet.main(args), 0)
        compiled.match.assert_called_once_with("sample", fast=True, timeout=4)
        self.assertEqual(
            json.loads(self.out.getvalue())["matches"],
            [{"file": "sample", "error": "timeout"}],
        )

    def test_invalid_actions(self):
        """Reject conflicting actions and missing search text before any request."""
        for options in (
            ["--format", "sigma", "--yarascan", "sample"],
            ["--format", "yara", "--reload-command", "command"],
            ["-suricata", "other"],
            ["--scan-timeout", "0", "--yarascan", "dir"],
        ):
            with self.subTest(options=options), self.assertRaises(SystemExit) as caught:
                rulezet.main(["--search", "word", *options])
            self.assertEqual(caught.exception.code, 2)
        for value in ("zeek,unknown", "all,zeek", "zeek,", ",sigma"):
            with self.assertRaises(SystemExit):
                rulezet.main(["--search", "demo", "--format", value])
        self.send.assert_not_called()

    def test_list_sources(self):
        """Show public and upstream provenance, keeping the source code off stdout."""
        self.serve(
            {
                "uuid": "abc",
                "format": "yara",
                "title": "One\n\x1b[2JExample",
                "author": "Alice",
                "source": "https://example.test/repo",
                "github_path": "rules/One.yar",
                "content": FIRST,
            },
            {"id": 12, "title": "Two", "content": FIRST},
        )
        self.assertEqual(rulezet.main(["--search", "demo", "--list", "--api-base", ROOT]), 0)
        data = self.out.getvalue()
        first, second = data.splitlines()
        self.assertEqual(first, "1. [yara] | One Example | Alice | https://example.test/repo")
        self.assertEqual(second, "2. [no format] | Two | unknown author | unavailable")
        self.assertNotIn(FIRST, data)
        self.assertEqual(list(Path.cwd().iterdir()), [])

    def test_list_shortcut(self):
        """Respect the search limit and suppress the shortcut's implicit file."""
        self.serve(
            {"format": "sigma", "title": "First", "content": "title: First"},
            {"format": "sigma", "title": "Second", "content": "title: Second"},
        )
        self.assertEqual(rulezet.main(["-sigma", "demo", "--list", "--limit", "1"]), 0)
        self.assertIn("[sigma] | First", self.out.getvalue())
        self.assertNotIn("Second", self.out.getvalue())
        self.assertFalse(Path("demo.yml").exists())

    def test_upstream_file_priority(self):
        """Show the direct upstream URL once, marking bare hits unavailable."""
        url = "https://github.com/example/repo/blob/main/rules/demo.yar"
        self.serve(
            {
                "uuid": "abc",
                "source": "https://github.com/example/repo",
                "github_path": url,
                "content": FIRST,
            },
            {"uuid": "def", "source": "Example Labs", "content": FIRST},
            {"uuid": "ghi", "content": FIRST},
        )
        self.assertEqual(rulezet.main(["--search", "demo", "--list", "--api-base", ROOT]), 0)
        direct, declared, fallback = self.out.getvalue().splitlines()
        self.assertEqual(direct.split(" | ")[3:], [url])
        self.assertEqual(declared.split(" | ")[3:], ["Example Labs"])
        self.assertTrue(fallback.endswith(" | unavailable"))

    def test_search_all_formats(self):
        """Unfiltered public search preserves mixed formats and API order."""
        self.serve(
            {"format": "sigma", "title": "A", "content": "title: A"},
            {"format": "YARA", "title": "B", "content": FIRST},
            {"format": "suricata", "title": "C", "content": SIGNATURE},
        )
        self.assertEqual(rulezet.main(["--search", "demo", "--list", "--save-dir", "out"]), 0)
        self.assertNotIn("rule_type", parse_qs(urlsplit(self.send.call_args.args[0].url).query))
        self.assertEqual(
            [line.split()[1] for line in self.out.getvalue().splitlines()],
            ["[sigma]", "[yara]", "[suricata]"],
        )
        self.assertEqual({p.suffix for p in Path("out").iterdir()}, {".yml", ".yar", ".rules"})
        self.assertEqual(rulezet.main(["--search", "demo", "-o", "mixed.txt"]), 1)
        self.assertFalse(Path("mixed.txt").exists())

    def test_private_all_formats(self):
        """Authenticated search omits rule_type unless the user selects one."""
        Path("rulezet_config.yaml").write_text("api_key: demo", encoding="utf-8")
        self.serve(
            {"format": "sigma", "content": "title: A"},
            {"format": "yara", "content": FIRST},
        )
        self.assertEqual(rulezet.main(["--search", "demo", "--print-rules"]), 0)
        self.assertNotIn("rule_type", json.loads(self.send.call_args.args[0].body))
        self.assertIn("title: A", self.out.getvalue())
        self.assertIn(FIRST, self.out.getvalue())
        self.assertEqual(rulezet.main(["--search", "demo", "--format", "sigma", "--list"]), 0)
        self.assertEqual(json.loads(self.send.call_args.args[0].body)["rule_type"], "sigma")

    def test_public_origin(self):
        """Read only matching UUID metadata and link directly to the upstream file."""
        uuid = "96399060-73ed-48a5-b0b4-a70f926b337b"
        repo = "https://github.com/ditekshen/detection"
        path = "yara/indicator_knownbad_certs.yar"
        metadata = {
            "identity": {"uuid": uuid},
            "content": {"source": repo, "github_path": path},
        }
        page = "window.__rule_json   = " + json.dumps(json.dumps(metadata)) + ";"
        self.send.side_effect = [
            response({"results": [{"uuid": uuid, "format": "yara", "content": FIRST}]}),
            response(page.encode()),
        ]
        self.assertEqual(rulezet.main(["-yara", "quakbot", "--list"]), 0)
        self.assertTrue(self.out.getvalue().strip().endswith(f" | {repo}/blob/HEAD/{path}"))
        self.assertNotIn("rulezet.org", self.out.getvalue())
        self.assertNotIn("X-API-KEY", self.send.call_args.args[0].headers)
        self.assertFalse(self.send.call_args.kwargs["allow_redirects"])

    def test_list_layout(self):
        """Keep exactly four columns even when a title contains a pipe."""
        self.serve({"format": "yara", "title": "A | B", "author": "Alice", "content": FIRST})
        self.assertEqual(rulezet.main(["--search", "demo", "--list"]), 0)
        self.assertEqual(self.out.getvalue(), "1. [yara] | A ¦ B | Alice | unavailable\n")

    def test_multiple_formats(self):
        """Query each format once, keeping a single limit and continuous numbering."""
        self.send.side_effect = [
            response(
                {
                    "results": [{"format": "zeek", "content": "event demo() {}"}],
                    "total_pages": 1,
                }
            ),
            response(
                {
                    "results": [{"format": "suricata", "content": SIGNATURE}],
                    "total_pages": 1,
                }
            ),
        ]
        self.assertEqual(
            rulezet.main(
                [
                    "--search",
                    "quakbot",
                    "--format",
                    "Zeek, zeek,suricata,yara",
                    "--list",
                    "--limit",
                    "2",
                ]
            ),
            0,
        )
        requests_sent = [
            parse_qs(urlsplit(call.args[0].url).query) for call in self.send.call_args_list
        ]
        self.assertEqual(
            [(query["rule_type"][0], query["per_page"][0]) for query in requests_sent],
            [("zeek", "2"), ("suricata", "1")],
        )
        self.assertEqual(
            [line.split(" | ")[0] for line in self.out.getvalue().splitlines()],
            ["1. [zeek]", "2. [suricata]"],
        )

    def test_multiple_private_formats(self):
        """Continue after an empty first format in authenticated count mode."""
        Path("rulezet_config.yaml").write_text("api_key: demo", encoding="utf-8")
        self.send.side_effect = [
            response({"rules": []}),
            response({"rules": [{"content": SIGNATURE}]}),
        ]
        self.assertEqual(rulezet.main(["--search", "quakbot", "--format", "zeek,suricata"]), 0)
        self.assertEqual(
            [json.loads(call.args[0].body)["rule_type"] for call in self.send.call_args_list],
            ["zeek", "suricata"],
        )
        self.assertIn("Found 1", self.err.getvalue())
