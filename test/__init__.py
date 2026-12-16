"""Shared HTTP fixtures and isolated CLI workspaces for offline tests."""

import io
import json
import os
from contextlib import chdir, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import requests

import rulezet

ROOT = "https://example.test/instance"
FIRST = 'rule One { meta: description = "café" condition: true }'
SECOND = "rule Two {\r\n    condition: false\r\n}"


def response(data: object, status: int = 200) -> requests.Response:
    """Encode a JSON fixture or use raw bytes to exercise malformed responses."""
    result = requests.Response()
    result.status_code = status
    result.url = ROOT
    result.raw = io.BytesIO(data if isinstance(data, bytes) else json.dumps(data).encode())
    return result


@contextmanager
def temporary_workspace():
    """Run the CLI in a disposable directory with an isolated script location."""
    with TemporaryDirectory() as folder, chdir(folder):
        with (
            patch.object(rulezet, "__file__", str(Path(folder) / "rulezet.py")),
            patch.dict(os.environ, HOME=str(Path(folder) / "home")),
        ):
            yield
