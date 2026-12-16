"""Offline Suricata CLI tests with isolated captures and a fake engine."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from subprocess import CompletedProcess
from test import response, temporary_workspace
from unittest.mock import patch

import requests

import rulezet

SIGNATURE = 'alert udp any any -> any any (msg:"Test"; sid:1000001; rev:1;)'


class CaptureTests(unittest.TestCase):
    """Check capture handling without installing Suricata or using a network."""

    def setUp(self):
        """Create a capture and intercept Rulezet requests and engine commands."""
        self.enterContext(temporary_workspace())
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.capture = Path("test capture.pcap")
        self.capture.write_bytes(b"fixture")
        self.args = ["--search", "demo", "--suricatascan", str(self.capture)]
        self.send = self.enterContext(patch.object(requests.Session, "send"))
        self.send.return_value = response(
            {"results": [{"format": "suricata", "content": SIGNATURE}]}
        )
        self.engine = self.enterContext(patch("subprocess.run"))

    def test_alert(self):
        """Use only the downloaded signatures and remove all temporary files."""

        def scan(command, **options):
            """Check engine arguments and simulate an alert with terminal controls."""
            self.assertFalse(options.get("shell"))
            self.assertEqual(command[0], "suricata")
            self.assertIn("--init-errors-fatal", command)
            self.assertEqual(command[command.index("-r") + 1], str(self.capture.resolve()))
            source = Path(command[command.index("-S") + 1])
            self.assertIn(SIGNATURE, source.read_text(encoding="utf-8"))
            logs = Path(command[command.index("-l") + 1])
            self.assertEqual(source.parent, logs)
            (logs / "fast.log").write_text("\x1b[31mTest alert\x1b[0m\n", encoding="utf-8")
            return CompletedProcess(command, 0, "progress", "")

        self.engine.side_effect = scan
        self.assertEqual(rulezet.main(self.args), 0)
        self.assertIn("rule_type=suricata", self.send.call_args.args[0].url)
        self.assertEqual(self.out.getvalue(), "Test alert\n")
        command = self.engine.call_args.args[0]
        self.assertFalse(Path(command[command.index("-l") + 1]).exists())

    def test_no_alerts(self):
        """An empty alert log is valid and the shortcut skips its default export."""

        def scan(command, **_options):
            """Simulate a successful scan with no matching packets."""
            (Path(command[command.index("-l") + 1]) / "fast.log").touch()
            return CompletedProcess(command, 0, "", "")

        self.engine.side_effect = scan
        self.assertEqual(rulezet.main(["--suricata", *self.args[1:]]), 0)
        self.assertIn("No alerts", self.err.getvalue())
        self.assertFalse(Path("demo.rules").exists())

    def test_engine_errors(self):
        """Propagate engine failures and distinguish missing logs from zero alerts."""
        self.engine.return_value = CompletedProcess([], 7, "", "invalid signature")
        self.assertEqual(rulezet.main(self.args), 7)
        self.assertIn("invalid signature", self.err.getvalue())
        self.send.return_value = response(
            {"results": [{"format": "suricata", "content": SIGNATURE}]}
        )
        self.engine.return_value = CompletedProcess([], 0, "", "")
        self.assertEqual(rulezet.main(self.args), 1)
        self.assertIn("fast.log", self.err.getvalue())

    def test_protect_capture(self):
        """A generated export name must not replace the input capture."""
        capture = Path("demo__no_uuid.rules")
        capture.write_bytes(b"fixture")
        row = {"format": "suricata", "title": "demo", "content": SIGNATURE}
        self.send.return_value = response({"results": [row]})
        self.assertEqual(rulezet.main([*self.args[:-1], str(capture), "--save-dir", "."]), 1)
        self.assertEqual(capture.read_bytes(), b"fixture")
        self.engine.assert_not_called()

    def test_bad_inputs(self):
        """Reject conflicts and missing captures before contacting Rulezet."""
        for flags in (
            ["--yarascan", "file"],
            ["--reload-command", "reload"],
            ["--format", "yara"],
            ["--json"],
        ):
            with self.subTest(flags=flags), self.assertRaises(SystemExit):
                rulezet.main(self.args + flags)
        self.assertEqual(rulezet.main([*self.args, "--save", str(self.capture)]), 1)
        self.assertEqual(rulezet.main([*self.args[:-1], "missing"]), 1)
        self.send.assert_not_called()
        self.engine.assert_not_called()
