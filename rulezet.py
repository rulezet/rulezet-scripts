#!/usr/bin/env python3
"""Search Rulezet, export detection rules, scan with YARA or Suricata, or update Suricata."""

from __future__ import annotations

import argparse
import html
import importlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple
from urllib.parse import quote, urlsplit

import requests
import yaml

DEFAULT_API_BASE = "https://rulezet.org"
DEFAULT_TIMEOUT = 30
DEFAULT_MAX_RULES = 1000
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_SEARCH_BYTES = 512 * 1024 * 1024
CONFIG_FILES = ("rulezet_config.yaml", ".rulezet_config.yaml")
LEGACY_FILES = ("config.yaml", "config.example.yaml")
CONFIG_NAMES = {*CONFIG_FILES, *LEGACY_FILES, "rulezet_config.example.yaml"}
FORMATS = {
    "yara": "yar",
    "suricata": "rules",
    "sigma": "yml",
    "sagan": "rules",
    "splunk": "spl",
    "elastic": "toml",
    "nse": "nse",
    "plum": "yaml",
    "kql": "kql",
    "atr": "yaml",
    "crs": "conf",
    "kunai": "yml",
    "wazuh": "xml",
    "nova": "nov",
    "zeek": "zeek",
    "no format": "txt",
}


def _notice(message: str) -> None:
    """Keep progress and diagnostics separate from machine-readable output."""
    print(message, file=sys.stderr)


def find_config() -> Path | None:
    """Prefer settings next to this script, then the user's home, independent of cwd."""
    folder = Path(__file__).resolve().parent
    locations = ((folder, CONFIG_FILES), (Path.home(), CONFIG_FILES[::-1]), (folder, LEGACY_FILES))
    paths = (root / name for root, names in locations for name in names)
    return next((path for path in paths if path.is_file()), None)


def _integer(value: object) -> bool:
    """Distinguish JSON and YAML integers from booleans, which subclass int."""
    return isinstance(value, int) and not isinstance(value, bool)


def _base_url(settings: dict, args: argparse.Namespace | None) -> str:
    """Validate instance overrides without forwarding a private key to another URL."""
    key = settings.get("api_key")
    if key is not None and (not isinstance(key, str) or not re.fullmatch(r"[!-~]*", key)):
        raise ValueError("api_key must be a single printable ASCII token or null")
    url = settings["base_url"]
    if args and args.api_base is not None:
        if key and args.api_base.rstrip("/") != str(url).rstrip("/"):
            raise ValueError("Cannot send a configured API key to another --api-base")
        url = args.api_base
    if not isinstance(url, str) or re.search(r"[\s\\\x00-\x1f]", url):
        raise ValueError("Invalid base_url")
    parts = urlsplit(url)
    if (
        parts.scheme not in ("https", "http")
        or not parts.hostname
        or parts.username is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError("base_url must be an HTTP(S) instance URL without credentials")
    if key and (parts.scheme != "https" or (args and args.insecure)):
        raise ValueError("An API key requires verified HTTPS")
    return url.rstrip("/")


def load_config(path: Path | None, args: argparse.Namespace | None = None) -> dict:
    """Merge optional YAML with built-in defaults and explicit CLI overrides."""
    settings = {
        "base_url": DEFAULT_API_BASE,
        "timeout": DEFAULT_TIMEOUT,
        "max_rules": DEFAULT_MAX_RULES,
        "per_page": 100,
        "output_dir": ".",
    }
    if path is not None:
        try:
            config = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            # YAML diagnostics can contain the line with the API key.
            raise ValueError(f"Invalid YAML in {path}") from exc
        if not isinstance(config, dict):
            raise ValueError("Expected a YAML mapping in the configuration file")
        settings.update(config)
    settings["base_url"] = _base_url(settings, args)
    if args and args.timeout is not None:
        settings["timeout"] = args.timeout
    if args and args.limit is not None:
        settings["max_rules"] = args.limit
    if not _integer(settings["max_rules"]) or not 1 <= settings["max_rules"] <= sys.maxsize:
        raise ValueError("max_rules must be a positive integer within the platform range")
    timeout = settings["timeout"]
    if not _integer(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive number of seconds (integer)")
    size = settings["per_page"]
    if not _integer(size) or not 1 <= size <= 100:
        raise ValueError("per_page must be an integer from 1 to 100")
    directory = settings["output_dir"]
    if not isinstance(directory, str) or not directory.strip():
        raise ValueError("output_dir must be a non-empty path")
    return settings


class RuleEntry(NamedTuple):
    """One full source and the metadata needed to trace exported rules and matches."""

    uuid: str
    title: str
    description: str
    author: str
    creation_date: str
    format: str
    content: str
    base_url: str = DEFAULT_API_BASE
    rule_id: str = ""
    source: str = ""
    github_path: str = ""

    @property
    def label(self) -> str:
        """Share the same single-line title, author and source between both views."""

        def field_text(value: str) -> str:
            """Keep untrusted fields on one line without truncating links."""
            return " ".join(_terminal_text(" ".join(value.splitlines())).split()).replace("|", "¦")

        title = field_text(self.title) or field_text(self.uuid) or "(untitled)"
        author = field_text(self.author) or "unknown author"
        source, path = field_text(self.source), field_text(self.github_path)
        link = path if path.lower().startswith(("https://", "http://")) else source or path
        return f"[{self.format}] | {title} | {author} | {link or 'unavailable'}"

    @property
    def detail_url(self) -> str:
        """Link to the instance's rule page, falling back to an ID-only API link."""
        if self.uuid:
            return f"{self.base_url}/rule/detail_rule/{quote(self.uuid, safe='')}"
        url = f"{self.base_url}/api/rule/public/detail/{self.rule_id}"
        return url if self.rule_id else ""

    @property
    def source_url(self) -> str:
        """Prefer the public API link in downloads when an ID is available."""
        if self.rule_id:
            return f"{self.base_url}/api/rule/public/detail/{self.rule_id}"
        return self.detail_url


def _page_info(data: dict, limits: dict, per_page: int) -> dict:
    """Keep advertised totals across pages, including when later responses omit them."""
    pagination = data.get("pagination", {})
    if not isinstance(pagination, dict):
        raise ValueError("Invalid Rulezet pagination")
    info = {"per_page": per_page, **data, **pagination}
    for key, alias in (("pages", "total_pages"), ("total", "total_rules_found")):
        value = info.get(key, info.get(alias))
        if value is not None:
            if not _integer(value) or value < 0 or limits.setdefault(key, value) != value:
                raise ValueError(f"Invalid or changing Rulezet {key} count")
    return {**info, **limits}


def _has_more(info: dict, page: int, received: int, count: int) -> bool:
    """Validate raw page counts before filtering formats or deduplicating results."""
    current = info.get("current_page", info.get("page", page))
    if not _integer(current) or current != page:
        raise ValueError(f"Invalid Rulezet pagination for page {page}")
    pages = info.get("pages")
    total = info.get("total")
    if total is not None and total < received:
        raise ValueError("Invalid Rulezet result count")
    if pages is not None:
        if page > pages and (pages or count):
            raise ValueError("Invalid Rulezet page count")
        more = page < pages
        if total is not None and more != (received < total):
            raise ValueError("Rulezet result count does not match pagination")
    elif total is not None:
        more = received < total
    elif "next_page" in info:
        more = bool(info["next_page"])
    else:
        size = info["per_page"]
        if not _integer(size) or size <= 0:
            raise ValueError("Invalid Rulezet page size")
        more = count >= size
    if not count and (more or page > 1 and pages is not None):
        raise ValueError(f"Unexpected empty Rulezet page {page}")
    if "next_page" in info and bool(info["next_page"]) != more:
        raise ValueError("Rulezet next page does not match pagination")
    return more


def _matching_rows(rows: list, kind: str, public_results: bool) -> Iterator[dict]:
    """Skip unusable public hits while retaining numeric IDs for detail lookups."""
    for row in rows:
        if not isinstance(row, dict):
            if public_results:
                continue
            raise ValueError("Invalid Rulezet rule list")
        if kind != "all" and str(row.get("format", kind)).lower() != kind:
            continue
        if public_results and "id" not in row:
            source = row.get("to_string") or row.get("content")
            if not isinstance(source, str) or not source.strip():
                continue
        yield row


def origin(row: dict) -> dict:
    """Resolve GitHub repository paths against the reported branch or default HEAD."""
    source = str(row.get("source") or "").strip()
    if source.lower() in {"unknown", "none"}:
        source = ""
    path = str(row.get("github_path") or "").strip()
    if "Rules_Github/" in path:
        path = path.split("Rules_Github/", 1)[1].split("/", 2)[-1]
    repo = source.rstrip("/").removesuffix(".git")
    if re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", repo) and path and "://" not in path:
        branch = str(row.get("branch") or "HEAD")
        path = f"{repo}/blob/{quote(branch)}/{quote(path.lstrip('/'))}"
    return {"source": source, "github_path": path}


@dataclass
class Rulezet:
    """Read public or authenticated rule pages with a caller-owned HTTP session."""

    session: requests.Session
    base_url: str
    timeout: int
    api_key: str | None = field(default=None, repr=False)
    per_page: int = 100
    filters: dict = field(default_factory=dict)

    received_bytes: int = field(default=0, init=False)

    @property
    def _options(self) -> dict:
        """Use bounded reads and prevent redirects on every HTTP request."""
        return {"timeout": self.timeout, "allow_redirects": False, "stream": True}

    def _read_body(self, response: requests.Response) -> bytearray:
        """Bound decompressed HTTP data across all pages and detail lookups."""
        with response:
            if response.status_code != 200:
                raise ValueError(f"Rulezet returned HTTP {response.status_code}")
            body = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                self.received_bytes += len(chunk)
                if (
                    len(body) + len(chunk) > MAX_RESPONSE_BYTES
                    or self.received_bytes > MAX_SEARCH_BYTES
                ):
                    raise ValueError(
                        "Rulezet download too large. Narrow the search or reduce per_page."
                    )
                body.extend(chunk)
        return body

    def _read_json(self, response: requests.Response) -> dict:
        """Reject failed API replies and malformed JSON."""
        body = self._read_body(response)
        try:
            data = json.loads(body)
        except (ValueError, RecursionError) as exc:
            raise ValueError("Rulezet returned invalid JSON") from exc
        if not isinstance(data, dict) or data.get("success") is False:
            raise ValueError("Unsuccessful or invalid Rulezet response")
        return data

    def with_origin(self, rule: RuleEntry) -> RuleEntry:
        """Read public UUID page metadata without running JavaScript or sending the key."""
        if rule.source or rule.github_path or not re.fullmatch(r"[a-zA-Z0-9_-]+", rule.uuid):
            return rule
        try:
            response = self.session.get(rule.detail_url, **self._options)
            if response.status_code != 200:
                response.close()
                return rule
            body = self._read_body(response)
            match = re.search(rb"window\.__rule_json\s*=\s*([^\r\n]+)", body)
            if match:
                value, _ = json.JSONDecoder().raw_decode(match[1].decode())
                data = json.loads(value)
                if data["identity"]["uuid"] == rule.uuid and isinstance(data["content"], dict):
                    return rule._replace(**origin(data["content"]))
        except (requests.RequestException, KeyError, TypeError, RecursionError):
            pass
        except (UnicodeError, json.JSONDecodeError):
            pass
        return rule

    def _fetch_page(self, query: str, kind: str, page: int) -> dict:
        """Build each URL locally. Never follow pagination links or HTTP redirects."""
        filters = dict(self.filters, search=query, page=page, per_page=self.per_page)
        if kind != "all":
            filters["rule_type"] = kind
        root = self.base_url.rstrip("/") + "/api/rule"
        if self.api_key:
            headers = {"X-API-KEY": self.api_key}
            response = self.session.post(
                f"{root}/private/search", headers=headers, json=filters, **self._options
            )
            return self._read_json(response)
        response = self.session.get(f"{root}/public/searchPage", params=filters, **self._options)
        if page == 1 and response.status_code in (404, 405):
            response.close()
            # Older deployments only expose the original unpaged public search.
            params = dict(self.filters, search=query)
            response = self.session.get(f"{root}/public/search", params=params, **self._options)
            return {**self._read_json(response), "pages": 1}
        return self._read_json(response)

    def _entry(self, row: dict, kind: str) -> RuleEntry:
        """Resolve metadata-only hits by numeric ID and preserve the original source."""
        rule_id = str(row.get("id", ""))
        if "id" in row and not re.fullmatch("[0-9]+", rule_id):
            raise ValueError("Invalid Rulezet rule ID")
        content = row.get("to_string") or row.get("content")
        if not content and rule_id:
            url = f"{self.base_url.rstrip('/')}/api/rule/public/detail/{rule_id}"
            detail = self._read_json(self.session.get(url, **self._options))
            if kind != "all" and str(detail.get("format", kind)).lower() != kind:
                raise ValueError(f"Unexpected format for rule {rule_id}")
            row = {**row, **detail}
            content = detail.get("to_string") or detail.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError(f"Missing content for rule {rule_id or row.get('uuid')}")
        if kind == "all":
            kind = str(row.get("format") or "no format").strip().lower()
            if kind not in FORMATS:
                kind = "no format"
        metadata = ("title", "description", "author", "creation_date")
        return RuleEntry(
            uuid=str(row.get("uuid") or "").strip(),
            **{name: str(row.get(name) or "") for name in metadata},
            format=kind,
            content=content.strip() + "\n" if kind == "suricata" else content,
            base_url=self.base_url.rstrip("/"),
            rule_id=rule_id,
            **origin(row),
        )

    def search(
        self, query: str, kind: str = "yara", limit: int = DEFAULT_MAX_RULES
    ) -> Iterator[list[RuleEntry]]:
        """Yield matching entries from both API schemas, rejecting stalled downloads."""
        page = 1
        received = 0
        previous = None
        limits = {}
        while True:
            data = self._fetch_page(query, kind, page)
            keys = ("results", "rules", "rule_list", "rules_list")
            rows = next((data[k] for k in keys if k in data), None)
            if not isinstance(rows, list):
                raise ValueError("Invalid Rulezet rule list")
            info = _page_info(data, limits, self.per_page)
            if rows == previous and "page" not in info and "current_page" not in info:
                raise ValueError(f"Rulezet repeated results on page {page}")
            received += len(rows)
            more = _has_more(info, page, received, len(rows))
            matches = _matching_rows(rows, kind, "results" in data)
            entries = [self._entry(row, kind) for row in islice(matches, limit)]
            limit -= len(entries)
            yield entries
            if not limit:
                if more or next(matches, None) is not None:
                    _notice("[!] Rule limit reached. Results may be incomplete. Raise --limit.")
                return
            if not more:
                return
            previous = rows
            page += 1


def sanitize_filename(value: str) -> str:
    """Keep rule titles and UUIDs within a single portable filename component."""
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return re.sub(r"_+", "_", value)[:180].strip("._-") or "rule"


def output_path(query: str, directory: str, kind: str | None = "yara") -> Path:
    """Build a safe default output path, using a directory for Plum or mixed formats."""
    stem = re.sub(r"[^\w.-]+", "_", query).strip("._-")[:60] or "rules"
    name = stem if kind in (None, "plum") else f"{stem}.{FORMATS[kind]}"
    return Path(directory).expanduser() / name


def write_file(path: Path, text: str, kind: str, config: Path | None) -> None:
    """Atomically publish UTF-8 sources, retaining service access to Suricata files."""
    if path.name.casefold() in CONFIG_NAMES or (config and path.resolve() == config.resolve()):
        raise ValueError("Refusing to overwrite Rulezet configuration")
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as folder:
        temporary = Path(folder) / "rules"
        # New Suricata files follow the process umask. Other downloads are private.
        temporary.touch(mode=0o666 if kind == "suricata" else 0o600)
        temporary.write_text(text, encoding="utf-8", newline="\n")
        if kind == "suricata" and path.exists():
            previous = path.lstat()
            if stat.S_ISREG(previous.st_mode):
                if hasattr(os, "chown") and previous.st_gid != temporary.stat().st_gid:
                    os.chown(temporary, -1, previous.st_gid)
                temporary.chmod(previous.st_mode & 0o666)
        temporary.replace(path)


def save_rules(rules, save_dir: Path, config: Path | None, capture=None) -> Iterator[Path]:
    """Write each hit separately, disambiguating collisions after sanitization."""
    used = set()
    for rule in rules:
        base = sanitize_filename(rule.title or rule.uuid)
        suffix = sanitize_filename(rule.uuid)[:60] if rule.uuid else rule.rule_id[:60] or "no_uuid"
        stem = f"{base}__{suffix}"
        name = stem
        index = 1
        while name in used:
            index += 1
            name = f"{stem}_{index}"
        used.add(name)
        path = save_dir / f"{name}.{FORMATS[rule.format]}"
        if capture and capture.resolve() == path.resolve():
            raise ValueError("Cannot overwrite the capture with --save-dir")
        write_file(path, rule.content, rule.format, config)
        yield path


def suricata_text(rules: list[RuleEntry], indexed: bool = False) -> str:
    """Render loadable signatures, keeping every metadata line inside a comment."""
    lines = ["# Auto-generated by rulezet.py", f"# Total rules: {len(rules)}", ""]
    for index, rule in enumerate(rules, 1):
        if indexed:
            lines.append(f"# rule_index: {index}")
        for key, value in (
            ("title", rule.title),
            ("uuid", rule.uuid),
            ("source", rule.detail_url),
            ("author", rule.author),
            ("created", rule.creation_date),
            ("description", rule.description),
        ):
            if value or key == "title":
                lines.append(f"# {key}: {' '.join(value.splitlines())}")
        lines.extend([rule.content.rstrip(), ""])
    return "\n".join(lines)


def aggregate(rules: list[RuleEntry]) -> str:
    """Render sources in order, preserving YARA provenance and YAML boundaries."""
    kind = rules[0].format
    if kind == "suricata":
        return suricata_text(rules)
    if kind == "yara":
        return "".join(f"// Source: {r.source_url}\n{r.content}\n\n" for r in rules)
    if len(rules) == 1:
        return rules[0].content
    if kind in {"sigma", "atr", "kunai"}:
        return "\n".join(
            r.content if r.content.startswith("---") else "---\n" + r.content for r in rules
        )
    return "\n\n".join(r.content for r in rules)


def _terminal_text(text: str) -> str:
    """Strip terminal control bytes but keep rule line breaks and indentation."""
    text = re.sub(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]", "", text)
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "", text)


def _log_value(value: object) -> str:
    """Keep untrusted diagnostic fields short, printable and on one line."""
    clean = "".join(char for char in str(value) if char.isprintable())
    return html.escape(clean, quote=False)[:100]


def list_rules(rules: Iterator[RuleEntry], start: int, *, diagnostic: bool = False) -> None:
    """Prefer the upstream file or declared origin, flagging missing origins."""
    output = sys.stderr if diagnostic else sys.stdout
    for index, rule in enumerate(rules, start):
        print(f"{index}. {rule.label}", file=output, flush=True)


def print_rules(rules: list[RuleEntry], *, diagnostic: bool = False) -> None:
    """Print rule text with YARA metadata or Suricata comments, keeping JSON separate."""
    output = sys.stderr if diagnostic else sys.stdout

    def display(text: str = "") -> None:
        """Escape control characters on terminals without changing redirected sources."""
        if diagnostic or output.isatty():
            text = _terminal_text(text)
        print(text, file=output)

    mixed = any(rule.format != rules[0].format for rule in rules)
    if mixed or (rules[0].format == "plum" and len(rules) > 1):
        for rule in rules:
            display(f"===== [{rule.format}] {rule.title} =====")
            display(rule.content.rstrip())
    elif rules[0].format == "suricata":
        display(suricata_text(rules, indexed=True))
    elif rules[0].format == "yara":
        for index, rule in enumerate(rules, 1):
            display(f"===== RULE {index} =====")
            display(f"Title       : {rule.title}")
            display(f"UUID        : {rule.uuid}")
            if rule.detail_url:
                display(f"Rule URL    : {rule.detail_url}")
            display(f"Author      : {rule.author}")
            display(f"Created     : {rule.creation_date}")
            display(f"Description : {rule.description}")
            display(rule.content.rstrip())
            display()
    else:
        display(aggregate(rules))


def _compile_sources(yara, sources: dict[str, str], errors: dict[str, str]):
    """Isolate syntax errors first, reserving incremental retries for conflicts."""
    try:
        return yara.compile(sources=sources, includes=False)
    except (yara.Error, ValueError):
        pass

    valid = {}
    for namespace, source in sources.items():
        try:
            yara.compile(source=source, includes=False)
            valid[namespace] = source
        except (yara.Error, ValueError) as exc:
            errors[namespace] = str(exc)
    if errors and valid:
        try:
            return yara.compile(sources=valid, includes=False)
        except (yara.Error, ValueError):
            pass

    accepted = {}
    compiled = None
    for namespace, source in valid.items():
        accepted[namespace] = source
        try:
            compiled = yara.compile(sources=accepted, includes=False)
        except (yara.Error, ValueError) as exc:
            del accepted[namespace]
            errors[namespace] = str(exc)
    if compiled is None:
        raise RuntimeError("All fetched YARA rules failed compilation")
    return compiled


def compile_yara_rules(rules: list[RuleEntry]):
    """Compile isolated namespaces without local includes, reporting unusable rules."""
    try:
        yara = importlib.import_module("yara")
    except ImportError as exc:
        raise RuntimeError("Install yara-python to use --yarascan") from exc
    entries = {
        f"rulezet_{index}_{sanitize_filename(rule.uuid or rule.title)}": rule
        for index, rule in enumerate(rules, 1)
    }
    sources = {namespace: rule.content for namespace, rule in entries.items()}
    errors = {}
    compiled = _compile_sources(yara, sources, errors)
    skipped = []
    for namespace, message in errors.items():
        rule = entries.pop(namespace)
        skipped.append({"title": rule.title, "uuid": rule.uuid, "error": message})
    return compiled, skipped, entries


def iter_scan_targets(path: Path, recursive: bool) -> Iterator[Path]:
    """Yield regular files from a file or directory, rejecting missing targets."""
    if path.is_file():
        yield path
    elif path.is_dir():
        for entry in path.rglob("*") if recursive else path.iterdir():
            if entry.is_file():
                yield entry
    else:
        raise ValueError(f"Target path does not exist or is not accessible: {path}")


def _match_info(match, entries: dict[str, RuleEntry]) -> dict:
    """Attach the original Rulezet metadata to a YARA namespace match."""
    rule = entries.get(match.namespace)
    return {
        "rule": match.rule,
        "rule_type": "yara",
        "namespace": match.namespace,
        "uuid": rule.uuid if rule else "",
        "rule_url": rule.detail_url if rule else "",
        "tags": list(match.tags),
        "meta": dict(match.meta),
    }


def scan_with_yara(compiled_rules, entries: dict[str, RuleEntry], args: argparse.Namespace) -> dict:
    """Return matching files and per-file errors in the original YARA JSON schema."""
    yara = importlib.import_module("yara")
    options = {"fast": args.fast}
    if args.scan_timeout is not None:
        options["timeout"] = args.scan_timeout
    results = []
    for path in iter_scan_targets(args.run, args.recursive):
        try:
            matches = compiled_rules.match(str(path), **options)
        except (yara.Error, OSError, ValueError) as exc:
            results.append({"file": str(path), "error": str(exc)})
            continue
        if matches:
            results.append(
                {
                    "file": str(path),
                    "matched_rules": [_match_info(match, entries) for match in matches],
                }
            )
    return {"target": str(args.run), "matches": results}


def run_scan(rules: list[RuleEntry], args: argparse.Namespace) -> None:
    """Scan with usable YARA rules and emit JSON or a human-readable report."""
    compiled, skipped, entries = compile_yara_rules(rules)
    for rule in skipped:
        _notice(
            f"[!] Skipping {_log_value(rule['title'])!r} "
            f"uuid={_log_value(rule['uuid'])!r}: {_log_value(rule['error'])}",
        )
    report = scan_with_yara(compiled, entries, args)
    if args.json:
        print(json.dumps(report, indent=2))
        return
    if not report["matches"]:
        _notice("[+] No matches.")
    for result in report["matches"]:
        if "error" in result:
            _notice(f"  - {_log_value(result['file'])}: ERROR: {_log_value(result['error'])}")
            continue
        _notice(f"  - {_log_value(result['file'])}")
        for match in result["matched_rules"]:
            fields = " ".join(
                f"{key}={_log_value(match[key])}"
                for key in ("rule", "namespace", "uuid", "rule_url")
                if match[key]
            )
            _notice(f"      * {fields}")
            if match["meta"]:
                _notice(f"        meta={_log_value(json.dumps(match['meta']))}")


def scan_suricata(capture: Path, rules: list[RuleEntry]) -> int:
    """Scan one offline capture with only the fetched signatures and stream fast.log alerts."""
    with TemporaryDirectory() as folder:
        source = Path(folder) / "scan.rules"
        source.write_text(suricata_text(rules), encoding="utf-8")
        command = ["suricata", "--init-errors-fatal", "--runmode", "single"]
        command.extend(["--set", f"detect.sgh-mpm-caching-path={folder}"])
        command.extend(["--set", "unix-command.enabled=no", "-l", folder, "-S", str(source)])
        status = run_command([*command, "-r", str(capture.resolve())])
        if status:
            return status
        alerts = Path(folder) / "fast.log"
        if not alerts.is_file():
            raise RuntimeError("Enable fast.log in the local Suricata configuration")
        if not alerts.stat().st_size:
            _notice("[+] No alerts.")
        with alerts.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                print(_terminal_text(line.rstrip()))
        return 0


def run_command(command: str | list[str]) -> int:
    """Run Suricata without a shell, reserving stdout for alerts in offline mode."""
    parts = shlex.split(command) if isinstance(command, str) else command
    if not parts:
        raise ValueError("Empty Suricata command")
    result = subprocess.run(parts, capture_output=True, text=True, check=False)
    if result.stdout:
        stream = sys.stdout if isinstance(command, str) else sys.stderr
        print(_terminal_text(result.stdout.rstrip()), file=stream)
    if result.stderr:
        _notice(_terminal_text(result.stderr.rstrip()))
    return result.returncode


def parse_formats(value: str) -> str:
    """Normalize comma-separated filters and preserve the first occurrence of each."""
    names = dict.fromkeys(name.strip().lower().replace("-", " ") for name in value.split(","))
    if value.strip().lower() != "all" and not names.keys() <= FORMATS.keys():
        raise argparse.ArgumentTypeError("Unknown format. See --list-formats")
    return ",".join(names)


def _values(value: str) -> list[str]:
    """Parse comma-separated API filters, rejecting missing values."""
    parts = [item.strip() for item in value.split(",")]
    if not all(parts):
        raise argparse.ArgumentTypeError("Expected non-empty filter values")
    return parts


def _filters(args, key) -> dict:
    """Encode the API filter types and reject private options for public searches."""
    private = ("tags", "license", "source", "exact_match", "search_field")
    filters = {name: vars(args)[name] for name in private if vars(args)[name]}
    if filters and not key:
        raise ValueError("These search filters require api_key in rulezet_config.yaml")
    for name in ("source", "license"):
        if name in filters:
            filters[name] = ",".join(filters[name])
    if args.author is not None:
        if not args.author.strip():
            raise ValueError("--author cannot be blank")
        filters["author"] = args.author.strip()
    return filters


def _search_options(parser):
    """Add query, filter and instance options to the full or search help."""
    formats = ", ".join(kind.replace(" ", "-") for kind in FORMATS)
    parser.epilog = f"Formats: {formats}. Example: -sigma powershell --author SigmaHQ"
    search = parser.add_argument_group("Search")
    query = search.add_mutually_exclusive_group(required=True)
    query.add_argument("--search", metavar="QUERY", help="Search all formats")
    query.add_argument("--list-formats", action="version", version=formats, help="List formats")
    for kind, extension in FORMATS.items():
        name = kind.replace(" ", "-")
        description = argparse.SUPPRESS
        if kind in {"yara", "suricata"}:
            description = f"Download {kind} rules to .{extension}"
        query.add_argument(f"-{name}", f"--{name}", dest=kind, metavar="QUERY", help=description)
    formats_help = "Comma-separated formats for --search (default: all)"
    search.add_argument("-f", "--format", "--rule-type", type=parse_formats, help=formats_help)
    limit_help = f"Max matches before deduplication (default: {DEFAULT_MAX_RULES})"
    search.add_argument("--limit", "--max-rules", type=int, metavar="N", help=limit_help)
    search.add_argument("--config", type=Path, help="Use this YAML configuration")
    search.add_argument("--api-base", help="Rulezet instance URL")
    search.add_argument("--timeout", type=int, help="HTTP timeout (seconds)")
    search.add_argument("--insecure", action="store_true", help="Skip TLS checks")
    search.add_argument("--author", help="Author name (public or authenticated)")
    skip_help = "Skip a UUID, exact title or YARA name locally (repeatable)"
    search.add_argument("--exclude-rule", action="append", metavar="UUID_OR_NAME", help=skip_help)
    private = parser.add_argument_group("Search filters requiring api_key").add_argument
    for name in ("tags", "license", "source"):
        private("--" + name, type=_values, action="extend", help="Comma-separated values")
    private("--exact-match", action="store_true", help="Exact title or case-sensitive content")
    private("--search-field", choices=("all", "title", "content"), help="Field to search")


def _output_options(parser):
    """Group listing, printing, exports and engine actions in the output help."""
    output = parser.add_argument_group("Output")
    modes = output.add_mutually_exclusive_group()
    modes.add_argument("--select", action="store_true", help="Pick rules interactively")
    modes.add_argument("--list", action="store_true", dest="list_rules", help="List origins")
    output.add_argument("--print-rules", "--print", action="store_true", help="Print rules")
    output.add_argument("--save-dir", type=Path, help="One file per rule (required for Plum)")
    output.add_argument("-o", "--output-file", "--save", type=Path, help="One file")

    scan = parser.add_argument_group("YARA")
    scan.add_argument("--yarascan", dest="run", type=Path, metavar="PATH", help="Scan a local path")
    scan.add_argument("--run", type=Path, help=argparse.SUPPRESS)
    scan.add_argument("--recursive", action="store_true", help="Include subdirectories")
    scan.add_argument("--scan-timeout", type=int, help="Seconds per file")
    scan.add_argument("--fast", action="store_true", help="Use YARA fast mode")
    scan.add_argument("--json", action="store_true", help="JSON scan report")

    install = parser.add_argument_group("Suricata")
    install.add_argument("--suricatascan", type=Path, metavar="PCAP", help="Scan a local capture")
    install.add_argument("--suricata-rules-dir", type=Path, help="Ensure rules directory exists")
    install.add_argument("--test-command", help="Validate after writing rules")
    install.add_argument("--reload-command", help="Reload after successful validation")


def build_arg_parser(topic=None) -> argparse.ArgumentParser:
    """Use the same option definitions for full and topic-specific help."""
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        usage="%(prog)s --search QUERY [options] | %(prog)s help {search,output}",
    )
    if topic not in (None, "search", "output"):
        parser.error("Choose help search or help output")
    if topic != "output":
        _search_options(parser)
    if topic != "search":
        _output_options(parser)
    if topic == "output":
        parser.epilog = "Example: ./rulezet.py --search quakbot --format yara --save quakbot.yar"
    return parser


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Select the rule format and validate actions before making any requests."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    shortcut = next((k for k in FORMATS if getattr(args, k) is not None), None)
    args.download = shortcut is not None or args.select
    if shortcut:
        args.search = getattr(args, shortcut)
    args.exclude_rule = [item.strip() for item in args.exclude_rule or ()]
    if "" in args.exclude_rule:
        parser.error("--exclude-rule cannot be blank")
    args.search = args.search.strip()
    if not args.search:
        parser.error("Provide a non-empty search query")
    install = any((args.suricata_rules_dir, args.test_command, args.reload_command))
    legacy = {"rulezet-yara.py": "yara", "rulezet-suricata.py": "suricata"}
    implied = legacy.get(Path(sys.argv[0]).name)
    if args.format and shortcut and args.format != shortcut:
        parser.error("--format conflicts with the download shortcut")
    if args.suricatascan and (install or args.run):
        parser.error("--suricatascan conflicts with YARA scans and Suricata deployment")
    yara = args.run or (args.output_file and args.output_file.suffix.lower() in {".yar", ".yara"})
    default = "suricata" if install or args.suricatascan else "yara" if yara else "all"
    args.format = args.format or shortcut or implied or default
    if (install or args.suricatascan) and args.format != "suricata":
        parser.error("Suricata actions require Suricata rules")
    if args.run and args.format != "yara":
        parser.error("--yarascan requires YARA rules")
    if not args.run and (args.recursive or args.fast or args.json or args.scan_timeout is not None):
        parser.error("YARA scan options require --yarascan")
    if args.limit is not None and not 1 <= args.limit <= sys.maxsize:
        parser.error("--limit must be a positive integer within the platform range")
    if args.scan_timeout is not None and args.scan_timeout <= 0:
        parser.error("--scan-timeout must be positive")
    return args


def _excluded(rule, selectors, matched):
    """Match whole Rulezet entries, ignoring YARA declarations in comments and strings."""
    names = {rule.uuid.casefold(), rule.title.strip().casefold()}
    if rule.format == "yara":
        tokens = r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\brule\s+(\w+)'
        names.update(m[1].casefold() for m in re.finditer(tokens, rule.content) if m[1])
    hits = selectors & names
    matched.update(hits)
    return bool(hits)


def fetch_rules(args: argparse.Namespace, settings: dict) -> list[RuleEntry]:
    """Collect all pages before allowing file writes or Suricata commands."""
    rules = []
    remaining = settings["max_rules"]
    excluded = {item.casefold() for item in args.exclude_rule}
    matched = set()
    with requests.Session() as session:
        session.verify = not args.insecure
        key, url = settings.get("api_key"), settings["base_url"]
        client = Rulezet(session, url, settings["timeout"], key, filters=_filters(args, key))
        for kind in args.format.split(","):
            if not remaining:
                _notice("[!] Rule limit reached before all formats were searched.")
                break
            client.per_page = min(settings["per_page"], remaining)
            for number, page in enumerate(client.search(args.search, kind, remaining), 1):
                remaining -= len(page)
                if excluded:
                    page = [r for r in page if not _excluded(r, excluded, matched)]
                if args.select or args.list_rules:
                    page = [client.with_origin(rule) for rule in page]
                if args.list_rules:
                    list_rules(page, len(rules) + 1, diagnostic=args.json)
                rules.extend(page)
                if args.download:
                    _notice(f"[+] Page {number}: {len(rules)} rule(s) so far")
    if matched:
        _notice(f"[+] Excluded {settings['max_rules'] - remaining - len(rules)} rule(s)")
    for selector in args.exclude_rule:
        if selector.casefold() not in matched:
            _notice(f"[!] No collected rule matched --exclude-rule {_log_value(selector)!r}")
    return importlib.import_module("rulezet_select").select_rules(rules) if args.select else rules


def process_rules(args: argparse.Namespace, rules: list[RuleEntry], output_dir: str) -> int:
    """Apply the requested outputs and actions only to confirmed matches."""
    kinds = {r.format for r in rules}
    if args.output_file and "plum" in kinds:
        raise ValueError("Plum requires one YAML file per rule. Use --save-dir DIR")
    if args.output_file and len(kinds) > 1:
        raise ValueError("Mixed formats require --save-dir or a single --format for -o")
    if args.print_rules:
        print_rules(rules, diagnostic=args.json)
    if args.suricata_rules_dir:
        args.suricata_rules_dir.mkdir(parents=True, exist_ok=True)
    target, folder = args.output_file, args.save_dir
    action = args.print_rules or args.list_rules or args.run or args.suricatascan
    if args.download and not (target or folder or action):
        kind = rules[0].format if len(kinds) == 1 else None
        default = output_path(args.search, output_dir, kind)
        folder, target = (default, None) if kind in (None, "plum") else (None, default)
    if folder:
        for path in save_rules(rules, folder, args.config, args.suricatascan):
            _notice(f"[+] Saved: {_log_value(path)}")
    unique = {}
    if target or args.suricatascan:
        for rule in rules:
            unique.setdefault(rule.content, rule)
    if target:
        write_file(target, aggregate(list(unique.values())), rules[0].format, args.config)
        quiet = args.print_rules or args.list_rules or args.json or args.suricatascan
        stream = sys.stdout if args.download and not quiet else sys.stderr
        summary = f"[+] Saved {len(unique)} unique {rules[0].format} rules"
        print(f"{summary} to {_log_value(target)}", file=stream)
    if args.run:
        run_scan(rules, args)
    if args.suricatascan:
        return scan_suricata(args.suricatascan, list(unique.values()))
    return _run_commands(args)


def _run_commands(args: argparse.Namespace) -> int:
    """Stop before reloading if Suricata validation fails."""
    for label, command in (("Test", args.test_command), ("Reload", args.reload_command)):
        if command:
            status = run_command(command)
            if status:
                _notice(f"[!] {label} command failed with exit code {status}")
                return status
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the CLI, preserving the legacy search and download no-match exit codes."""
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("List matching rules and their sources\n  ./rulezet.py --search quakbot --list")
        print("\nSave matching YARA rules to one file")
        print("  ./rulezet.py --search quakbot --format yara --save quakbot.yar")
        print("\nTopics: ./rulezet.py help search | ./rulezet.py help output")
        print("Full help: ./rulezet.py --help")
        return 0
    if argv[0] in ("help", "--help", "-h"):
        if len(argv) > 2:
            build_arg_parser().error("Expected one help topic")
        build_arg_parser(argv[1] if len(argv) == 2 else None).print_help()
        return 0
    args = parse_args(argv)
    try:
        if args.select and not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ValueError("--select requires an interactive terminal")
        capture = args.suricatascan
        if capture and not capture.is_file():
            raise ValueError(f"Expected a PCAP file: {capture}")
        if capture and args.output_file and capture.resolve() == args.output_file.resolve():
            raise ValueError("Cannot overwrite the capture with --save")
        args.config = args.config or find_config()
        settings = load_config(args.config, args)
        rules = fetch_rules(args, settings)
        label = "" if args.format == "all" else args.format + " "
        if not rules:
            _notice("No rules selected." if args.select else f"[!] No matching {label}rules found")
            return 0 if args.download else 2
        _notice(f"[+] Found {len(rules)} {label}rule(s) for search={_log_value(args.search)!r}")
        return process_rules(args, rules, settings["output_dir"])
    except KeyboardInterrupt:
        return 130
    except requests.RequestException as exc:
        _notice(f"Error: Rulezet request failed ({type(exc).__name__})")
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        _notice(f"Error: {_log_value(exc)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
