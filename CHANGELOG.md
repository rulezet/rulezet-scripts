# Changelog

## Unreleased

### Added

- Accept `--print` as an alias for `--print-rules` across all rule formats.
- Preview rules and check the entries to export with `--select`. Press Esc
  in the list to finish or Ctrl+C to cancel without saving.

## 202612.01 - 2026-12-16

### Added

- Exclude rules by UUID, title or YARA identifier with repeatable `--exclude-rule` options.
- Scan a local packet capture with `--suricatascan PCAP` and print Suricata alerts.
- Show a local EICAR detection in an animated CLI demo.
- Group query options under `help search` and output, scan and Suricata
  options under `help output`. Keep `--help` for the complete reference.
- Support public and authenticated author filtering. Add authenticated
  filters for tags, licenses, sources, exact matching and search fields.
- Accept comma-separated search formats with a shared rule limit.
- List one rule per line in four pipe-separated columns with `--list`,
  preferring upstream file URLs and declared sources.
  Resolve missing origins via public Rulezet metadata
  and show unavailable sources explicitly.
- Download matching YARA rules from Rulezet into a single UTF-8 file with
  source links, exact deduplication and atomic replacement.
- Configure the instance, optional API key, timeout, page size and output
  directory in YAML. Use authenticated search to include rule content.
- Search and export all 15 named Rulezet formats and unclassified text.
- Discover optional `rulezet_config.yaml` or `.rulezet_config.yaml` beside
  the script or in the user's home directory.

### Changed

- Rename the YARA scan option to `--yarascan PATH`. Keep `--run` as a hidden alias for existing scripts.
- Show two QuakBot examples and the full help command when invoked without
  arguments. Accept `--save FILE` as an alias for `-o FILE`.
- Search across formats by default on the main CLI for public and private queries.
- Consolidate the YARA and Suricata scripts and the standalone downloader
  into `rulezet.py`. Keep both previous entry points as symbolic links.
- Validate pagination before writing files or running Suricata commands.

### Fixed

- Save each Plum rule as its own YAML file and reject combined Plum exports.
- Read public UUID-only results, nested pagination and top-level totals
  alongside numeric-ID and authenticated search responses.
- Keep multiline Suricata metadata in comments and retain existing file
  permissions when replacing Suricata rules.

### Security

- Require verified HTTPS for API keys and refuse cross-instance overrides.
- Disable access to local include files when compiling downloaded YARA rules.
- Bound decoded response sizes and collect up to 1,000 matching rules by
  default. Override the count with `max_rules` in YAML or `--limit N`.
- Protect configuration files from rule exports, strip terminal controls
  and keep transport exception details out of diagnostics.
