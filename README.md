<p align="center">
  <img src="docs/images/rulezet-scripts.svg" width="360" alt="Rulezet Scripts">
</p>

# rulezet-scripts

Use [rulezet.py](rulezet.py) to search [Rulezet](https://rulezet.org/),
export detection rules, scan files with YARA and inspect captures with Suricata.
Public searches work without an API key or configuration file.

[Quick start](#quick-start) · [Search examples](#search-examples) · [Exclude rules](#exclude-rules-for-one-command) · [Formats](#supported-formats) · [Configuration](#optional-configuration) · [YARA](#scan-with-yara) · [Suricata](#scan-a-capture-with-suricata) · [Changelog](CHANGELOG.md)

![Rulezet terminal demo showing an EICAR search, the Trellix rule and a local YARA match](docs/images/rulezet-eicar.gif)

[Try the EICAR demo](#test-yara-with-eicar)

## Quick start

Use Python 3.11 or newer. Install the dependencies from the repository root.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Preview the first ten matches across all formats, then download the YARA
rules for the same query.

```bash
./rulezet.py --search quakbot --list --limit 10
./rulezet.py --search quakbot --format yara --save quakbot.yar
```

The preview limit applies only to the first command. The download collects
up to 1,000 matches by default and replaces `quakbot.yar` if it finds rules.
Add `--limit 10` to the download to cap it too.

### Choose an output

| Goal | Command |
| --- | --- |
| Count matches across all formats | `./rulezet.py --search quakbot` |
| List titles, authors and upstream sources | `./rulezet.py --search quakbot --list --limit 10` |
| Read one YARA rule | `./rulezet.py --yara quakbot --print-rules --limit 1` |
| Combine YARA rules in one file | `./rulezet.py --yara quakbot --save quakbot.yar` |
| [Scan a directory with YARA](#scan-with-yara) | `./rulezet.py --yara quakbot --yarascan ./samples --recursive` |
| [Scan a PCAP with Suricata](#scan-a-capture-with-suricata) | `./rulezet.py --suricata quakbot --suricatascan capture.pcap` |
| Write one file per match | `./rulezet.py --search quakbot --save-dir downloads/quakbot` |

`--save FILE`, `-o FILE` and `--output-file FILE` are equivalent. Use
`--save-dir DIR` for Plum or mixed formats. A format shortcut such as
`--yara quakbot` downloads rules by default. Both `--yara` and `-yara` work.

## Help by topic

Run `./rulezet.py` without arguments for two short examples.

```bash
./rulezet.py help search    # Queries, formats, filters, limits and API settings
./rulezet.py help output    # Lists, rule text, files, YARA scans and Suricata actions
./rulezet.py --help         # All options
```

Help works offline without a configuration file.

## Access with and without an API key

| Capability | Without a key | With a key |
| --- | --- | --- |
| Search titles, descriptions, UUIDs and authors | Yes | Yes |
| Exclude rules locally with `--exclude-rule` | Yes | Yes |
| Filter by author with `--author` | Yes | Yes |
| Select one or more formats with `--format` and cap results with `--limit` | Yes | Yes |
| Search inside rule code | No | Yes, included in the default search |
| Target a field with `--search-field all`, `title` or `content` | No | Yes |
| Use `--exact-match`, `--tags`, `--source` or `--license` | No | Yes |
| List origins, print rules or download files | Yes | Yes |
| Scan local files or run Suricata commands | Yes, with local permissions | Same local permissions |

The CLI selects the [Rulezet API](https://rulezet.org/api/) endpoint from
the [configuration](#optional-configuration). Without a key, a private
filter stops the search before any request. With a key, a rejected request
also stops the search. The key grants no additional local permissions.
Source metadata depends on the rule. Authenticated results can include
the upstream URL and file path directly, avoiding an extra public lookup.

### Filter examples

Search by author on either endpoint.

```bash
./rulezet.py --search quakbot --format yara --author ditekSHen --list
```

For the following examples, set `api_key` in your private YAML file.

```bash
# Find a string inside YARA source code.
./rulezet.py -yara quakbot --search-field content --list --limit 20

# Match a complete rule title.
./rulezet.py --search DITEKSHEN_MALWARE_Win_Qakbot --search-field title --exact-match --list

# Combine tags, source and license filters across two formats.
./rulezet.py --search powershell --format sigma,yara --tags windows,malware --source github.com --license MIT,GPL --list
```

The API combines different filters with AND. Separate alternatives for
`--source` and `--license` with commas. You can also repeat these options.
Both `--tags windows,malware` and `--tags windows --tags malware` send
a list of tag names. For titles, `--exact-match` requests equality. For
content, it requests a case-sensitive substring search.

## Search examples

### List matches and their sources

```bash
./rulezet.py --search powershell --list --limit 50
```

This searches **all formats** and prints one line per match without writing
files. The limit applies to the whole search. Results follow the API's
order, so the first few matches can all share the same format.

This example shows a direct link to the original YARA file. The first
match may change as the catalogue grows.

```bash
./rulezet.py -yara quakbot --list --limit 1
```

```text
1. [yara] | INDICATOR_KB_CERT_45245eef53fcf38169c715cf68f44452 | ditekSHen | https://github.com/ditekshen/detection/blob/HEAD/yara/indicator_knownbad_certs.yar
```

Each line uses `number. [format] | title | author | source`. A pipe inside a
field appears as `¦` to preserve the four columns.

When a result lacks provenance, `--list` requests its public Rulezet page
by UUID and reads the embedded metadata. This can add one request per hit.
Lines appear as each lookup completes. Use `--limit` to keep previews short.
GitHub links use the reported branch or `HEAD` for the default branch.
If the original file cannot be identified, the CLI shows the declared
source, a relative file path or `unavailable`. It does not independently verify authorship.

### Select rules interactively

Use `--select` instead of `--list` to browse the same numbered results and
save the checked rules. The two options are mutually exclusive.

```bash
./rulezet.py --format yara --search darkcomet --select -o chosen.yar
./rulezet.py --format yara --search darkcomet --source https://github.com/Yara-Rules/rules --select
```

The second command filters by source through the authenticated API.
Move with Up, Down, Page Up, Page Down, Home or End. Enter opens the source.
Space toggles the current rule in either view. Esc returns from the preview
to the list. Esc in the list finishes selection. Ctrl+C cancels.

Rules start unchecked. An empty selection leaves files untouched. A single
format defaults to a combined file such as `darkcomet.yar`. Mixed formats
and Plum default to a directory named after the search. Printing or scanning
suppresses the default export. Explicit outputs apply to checked rules in
search order.

### View a rule by UUID

Pass the UUID value alone to `--search`. Use `--print` or its alias `--print-rules` to display
the rule body without saving a file. No API key or format is required.

```console
$ ./rulezet.py --search 49a8a34f-8808-4265-9d3f-db432e341514 --print-rules
[+] Found 1 rule(s) for search='49a8a34f-8808-4265-9d3f-db432e341514'
===== RULE 1 =====
Title       : capa_bin_files
UUID        : 49a8a34f-8808-4265-9d3f-db432e341514
Rule URL    : https://rulezet.org/rule/detail_rule/49a8a34f-8808-4265-9d3f-db432e341514
Author      : Arnim Rupp
Created     : 2026-09-10T22:12:25.063088
Description : Detects MZ, dex and zip/jar for exclusion
rule capa_bin_files: WEBSHELL PROD {
  meta:
    description = "Detects MZ, dex and zip/jar for exclusion"
    license     = "https://creativecommons.org/licenses/by-nc/4.0/"
    author      = "Arnim Rupp"
    date        = "2021/03/03"

  strings:
    $dex  = { 64 65 (78 | 79) 0a 30 }
    $pack = { 50 41 43 4b 00 00 00 02 00 }
    $rar  = { 52 61 72 21 1A 07 00 }

  condition:
    uint16(0) == 0x5a4d or
        uint16(0) == 0x8b1f or
    $dex at 0 or
    $pack at 0 or
    $rar at 0 or
        uint16(0) == 0x4b50
}
```

This example returns [capa_bin_files](https://rulezet.org/rule/detail_rule/49a8a34f-8808-4265-9d3f-db432e341514),
a YARA rule by Arnim Rupp. Use `--list` instead of `--print-rules` for a
one-line summary and the upstream source when available.

### Filter by format

```bash
# Show all supported format names.
./rulezet.py --list-formats

# Search Zeek and Suricata with one shared limit.
./rulezet.py --search quakbot --format zeek,suricata --list --limit 50

# Search Sigma rules for MITRE ATT&CK sub-technique T1059.001 (PowerShell).
./rulezet.py --search T1059.001 --format sigma --list
./rulezet.py -sigma T1059.001 --list

# Search for a phrase or a CVE in a specific format.
./rulezet.py --search "cobalt strike" --format suricata --list --limit 20
./rulezet.py --search CVE-2025-53521 --format yara --list
```

Comma-separated formats are searched in the order you give them. The
limit applies across all formats. If the first format fills the limit,
increase `--limit` to see later formats. Use `--save-dir` to export mixed
results. Without `--list` or another action, the CLI reports the count.

### Export YARA rules for QakBot (QuakBot)

Try both spellings. They can return different rules. Use `--list` to
review the first few matches, then `-o` to save the YARA sources.

```bash
./rulezet.py -yara qakbot --list --limit 10
./rulezet.py -yara quakbot --list --limit 10
./rulezet.py -yara qakbot -o downloads/qakbot.yar
./rulezet.py -yara quakbot -o downloads/quakbot.yar
```

Keep the filenames distinct because each export replaces its destination.
To save one file per match instead, run

```bash
./rulezet.py -yara qakbot --save-dir downloads/qakbot
```

### Export Plum rules as individual YAML files

Plum expects one rule per `.yaml` file. The shortcut creates a directory
named after the search under `output_dir`. Choose a different directory
with `--save-dir`.

```bash
./rulezet.py -plum openmage
./rulezet.py --search openmage --format plum --save-dir downloads/plum
```

The first command writes to `./openmage/` with the default settings.
Combined exports (`--save`, `-o`, `--output-file`) are unavailable for Plum.

### Count, inspect or save results

```bash
# Report the number of matches collected, up to the configured limit.
./rulezet.py --search ransomware

# Print the full text of up to three Sigma rules.
./rulezet.py --search powershell --format sigma --print-rules --limit 3

# Save the one-line listing separately from progress messages.
./rulezet.py --search powershell --list --limit 100 > matches.txt

# Save mixed formats as individual files and list their origins.
./rulezet.py --search powershell --list --save-dir downloads/powershell --limit 50

# Download a single format to nemesiis.yar or choose the destination.
./rulezet.py -yara nemesiis
./rulezet.py -suricata ransomware -o downloads/ransomware.rules
./rulezet.py --search "scheduled task" --format sigma -o downloads/tasks.yml
```

Use `--save-dir` for mixed results. Each filename includes the title and
UUID when available. A combined file (`-o` or `--output-file`) requires
a single format and keeps the first copy of each distinct source in search
order. A shortcut such as `-yara nemesiis` downloads a combined file by
default. Adding `--list`, `--print-rules`, `--save-dir`, `--yarascan` or `--suricatascan`
suppresses that implicit download.

`--yarascan` and output paths ending in `.yar` or `.yara` imply YARA.
Suricata-specific actions imply Suricata.

## Exclude rules for one command

Pass `--exclude-rule` once per rule. It works without an API key and only
affects the current command. The CLI compares full values, ignoring case.

| Value to pass | Where to find it | Scope |
| --- | --- | --- |
| Rulezet UUID | `UUID` in YARA output or `# uuid` in Suricata output from `--print-rules` | One Rulezet entry |
| Rulezet title | Second column of `--list` | All entries with that title |
| YARA identifier | Name after `rule` in the source or `in rule` in a YARA warning | Every YARA source declaring that name |

### Skip a YARA rule by name

Preview the remaining rules, then scan the directory recursively with a
30-second timeout per file. Replace `./samples` with your directory.

```bash
./rulezet.py --yara cve-2026 --list --exclude-rule CVE_2026_28466_OpenClaw_Malicious_Payload
./rulezet.py --search cve-2026 --yarascan ./samples --recursive --scan-timeout 30 --exclude-rule CVE_2026_28466_OpenClaw_Malicious_Payload
```

If one source declares several YARA rules, excluding any of them skips the
whole source before compilation. This removes its detection coverage for
that scan.

### Skip one UUID or several entries

[Inspect a rule by UUID](#view-a-rule-by-uuid) to confirm its identity.
The first command below excludes the `capa_bin_files` entry shown in that
example. The second also excludes a rule by name.

```bash
./rulezet.py --yara capa --list --exclude-rule 49a8a34f-8808-4265-9d3f-db432e341514
./rulezet.py --yara capa --yarascan ./samples --exclude-rule 49a8a34f-8808-4265-9d3f-db432e341514 --exclude-rule "Another rule title"
```

Replace `"Another rule title"` with a title from your results. Quote titles
that contain spaces or commas. A comma stays part of the title.

### Skip a Suricata rule

Copy the value after `# uuid` from the first command into the second.
Use the Rulezet UUID here, since the CLI does not filter by Suricata SID.

```bash
./rulezet.py --suricata quakbot --print-rules --limit 5
./rulezet.py --suricata quakbot --suricatascan capture.pcap --exclude-rule "RULEZET_UUID"
```

### Verify exclusions

The CLI applies `--limit` before local exclusions. If you collect 10 entries
and exclude two, the CLI uses the remaining eight. It reports the count on
stderr as `[+] Excluded 2 rule(s)`. If a value matches nothing, the CLI
warns on stderr and continues with the remaining rules. Check the spelling
and the collection limit if you expected a match.

Exclusions apply to listings, printed rules, exports, scans and Suricata
updates. If all entries are excluded, the CLI skips scans and deployment
commands, leaves existing files untouched and uses the
[empty search exit code](#exit-codes-and-tests).

## Supported formats

See the [Rulezet format catalogue](https://rulezet.org/rule/formats).

| Format | File extension |
| --- | --- |
| `yara` | `.yar` |
| `suricata`, `sagan` | `.rules` |
| `sigma`, `kunai` | `.yml` |
| `atr`, `plum` | `.yaml` |
| `splunk`, `elastic`, `nse` | `.spl`, `.toml`, `.nse` |
| `kql`, `crs`, `wazuh` | `.kql`, `.conf`, `.xml` |
| `nova`, `zeek` | `.nov`, `.zeek` |
| `no-format` | `.txt` |

YARA downloads include a source link per rule. Suricata metadata stays in
comments. Combined ATR, Sigma and Kunai exports separate documents with `---`. Other combined files
concatenate source texts for review. Use `--save-dir` when a tool expects
one document or script per file. Exports preserve rule names and dependencies.
Use YARA for files and directories and Suricata for offline packet captures.

## Optional configuration

To use one private file from any directory, install the example in your
home directory and edit it there.

```bash
test -e ~/.rulezet_config.yaml || install -m 600 rulezet_config.example.yaml ~/.rulezet_config.yaml
```

The first existing file wins. An explicit `--config PATH` must exist.

1. `--config PATH`
2. `rulezet_config.yaml` or `.rulezet_config.yaml` next to the real script
3. `~/.rulezet_config.yaml` or `~/rulezet_config.yaml`
4. Legacy `config.yaml` or `config.example.yaml` next to the script

To select your home configuration explicitly and override its limit for
one search, run

```bash
./rulezet.py --config ~/.rulezet_config.yaml --search powershell --list --limit 25
```

You can copy `rulezet.py` anywhere on your `PATH` with its dependencies
installed in the active Python environment. For `--select`, also copy
`rulezet_select.py` beside it and use an interactive terminal with Python
curses support. The CLI ignores configuration
files in unrelated working directories. Git ignores both private filenames. Missing settings use these built-in defaults.

```yaml
base_url: "https://rulezet.org"
api_key: null
timeout: 30
per_page: 100
max_rules: 1000
output_dir: "."
```

Set `base_url` to the instance root without `/api`. A quoted API key enables
content searches through `POST /api/rule/private/search`. The client sends
the key only in the `X-API-KEY` header over verified HTTPS. It rejects
redirects and refuses to forward a configured key to another `--api-base`.
Anonymous searches use `GET /api/rule/public/searchPage`, with a fallback
to `GET /api/rule/public/search` for older instances. See the
[Rulezet API](https://rulezet.org/api/).

Use `--timeout SECONDS` or `--api-base URL` to override settings.
`--insecure` disables certificate verification for anonymous requests.
Choose a `per_page` value from 1 to 100. The client collects at most
1,000 matching rules by default, counting duplicate hits before export.
Set a positive `max_rules` in YAML or override it for one run with
`--limit N` (alias `--max-rules N`). For example, `./rulezet.py -yara demo --limit 50`
collects up to 50 YARA rules. A warning on stderr indicates that more
matches may exist. Scans, exports and Suricata updates use only the collected
subset. Check the limit before replacing a production ruleset.

The client rejects responses above 64 MiB or searches above 512 MiB of
decoded HTTP bodies. These limits apply even with a larger rule count.
It refuses to export over the active settings file or reserved config names.
Terminal output strips control characters. Redirected rule text keeps them.
Relative output paths use the working directory. `-o` overrides `output_dir`.

## Scan with YARA

Use `--yarascan PATH` to scan a local file or directory with the matching rules.
Existing scripts can still use `--run`.

Install the optional binding in the same Python environment.

```bash
python -m pip install yara-python
./rulezet.py --search CVE-2025-53521 --format yara --print-rules
./rulezet.py --search CVE-2025-53521 --yarascan /path/to/file
./rulezet.py --search CVE-2025-53521 --yarascan /path/to/dir --recursive --fast --scan-timeout 30 --json
```

The scanner isolates duplicate rule names in separate namespaces, disables
local includes and reports unusable sources on stderr. A directory scan
only visits its top level unless you pass `--recursive`. The timeout applies
per file. JSON output contains the target, matching files, rule identifiers,
URLs, tags, metadata and per-file errors. With `--json`, progress and
`--list` or `--print-rules` go to stderr so stdout contains only the JSON report.

A `RuntimeWarning: too many matches for string` means that a pattern
occurred too often in the scanned data. YARA continues scanning, but counts
and offsets for that pattern may be incomplete. The warning alone does
not mean the rule matched. Look for `rule=...` in the report. The CLI's
`--limit` controls how many rules are collected, not how many occurrences
YARA records. See [YARA scan warnings](https://yara.readthedocs.io/en/stable/yarapython.html).

To skip a rule that produces this warning, [exclude it by its YARA identifier](#exclude-rules-for-one-command).
For example, use the name after `in rule` in the warning. A string such as
`$base64_payload` identifies a pattern inside the rule and cannot select the rule itself.

### Test YARA with EICAR

The animation above replays excerpts from a public search and a local
scan with `yara-python`. To reproduce the match, place the standard
[EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)
in your working directory as `eicar.com.txt`. Antivirus software may
quarantine it. The test file is not included in this repository.

```bash
./rulezet.py --yara eicar --list
./rulezet.py --yara TRELLIX_ARC_Malw_Eicar --print-rules
./rulezet.py --yara TRELLIX_ARC_Malw_Eicar --yarascan eicar.com.txt
```

Look for `rule=TRELLIX_ARC_Malw_Eicar` under the filename. The CLI
downloads the rule and scans the file locally. The match in this demo
confirms that YARA recognized the test pattern.

## Scan a capture with Suricata

Install the `suricata` executable on your `PATH` and enable the standard
`fast.log` output in its local configuration. Run as an unprivileged user.
The capture stays on your machine.

```bash
./rulezet.py --suricata quakbot --list --limit 10
./rulezet.py --suricata quakbot --suricatascan capture.pcap
./rulezet.py --search quakbot --suricatascan capture.pcap > alerts.txt
```

To skip a signature, [exclude its Rulezet UUID or title](#skip-a-suricata-rule).
Both scan commands select Suricata rules. The CLI passes the capture to
`suricata -r` and loads only the collected signatures with `-S`. It prints
alerts to stdout and diagnostics to stderr. Temporary rules and logs are
removed after the scan. Use `--save rules.rules` to keep a copy of the rules.

A scan leaves the running service alone. Run deployment commands separately.
The `--recursive`, `--fast`, `--scan-timeout` and `--json` options apply to YARA only.

## Validate and reload Suricata

Review downloaded rules before activating them. Use the Suricata tools
installed on your system and paths writable by your account.

```bash
./rulezet.py --format suricata --search ransomware --print-rules
./rulezet.py --format suricata --search ransomware \
  --suricata-rules-dir /etc/suricata/rules \
  --output-file /etc/suricata/rules/rulezet.rules \
  --test-command "suricata -T -c /etc/suricata/suricata.yaml -S /etc/suricata/rules/rulezet.rules" \
  --reload-command "suricatasc -c reload-rules"
```

`--suricata-rules-dir` creates the directory if needed. Set the destination
separately. Commands run without a shell after writing the files. A failed
test prevents reload and leaves the written file available for inspection.

## Upgrading from the separate scripts

Both `bin/rulezet-yara.py` and `bin/rulezet-suricata.py` now link to
`../rulezet.py`. Keep that layout if you use the old commands. For a
standalone installation, copy `rulezet.py` and select the format explicitly.

| Previous command | Equivalent command |
| --- | --- |
| `bin/rulezet-yara.py --search quakbot --print-rules` | `./rulezet.py --search quakbot --format yara --print-rules` |
| `bin/rulezet-suricata.py --search quakbot --print-rules` | `./rulezet.py --search quakbot --format suricata --print-rules` |

## Exit codes and tests

Files are replaced atomically after the full search succeeds. Empty searches
leave existing files untouched and skip commands. Success returns 0, including
an empty `-FORMAT` download. An empty `--search` result or invalid arguments
return 2. Configuration, network, export or scan setup errors return 1.
Failed Suricata commands return their own status.

Run the offline suite with `python -m unittest discover -s test -v`.
Install `yara-python` to include the native scan tests.
