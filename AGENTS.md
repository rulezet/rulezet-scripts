# Agent instructions for this project

Always use the `caveman` skill at the start of each session.

## Code and documentation

- Prefer Python for this project's code and Flask for web applications and
  HTTP APIs.
- Keep each source file below 1000 lines. Split code into modules with one
  responsibility before reaching the limit. Avoid catch-all modules.
- Give every public function and every non-trivial helper an English docstring
  or language-native documentation comment. Describe its purpose, inputs,
  outputs, and any important validation or failure behavior.
- Write repository documentation, maintainer comments, examples in commits,
  and new explanatory text in English. Use comments to explain intent and
  invariants. Preserve identifiers and literal values that form part of a
  public contract.

## Changes and compatibility

- Keep changes focused. Before changing shared behavior, trace the normal
  entry point, state transitions, and every consumer. Check how existing
  callers and previously stored data will behave.
- Preserve public APIs, field names, and stored formats. When a change
  requires a new contract, update its producers, consumers, tests, and
  documentation together. Explain the behavior change in the commit.
- For performance work, preserve observable results and measure the affected
  operation on representative data. Unit tests and operation counts alone
  cannot establish a speedup. Enabling diagnostics must preserve results and
  the operations being measured.

## Branches and releases

- Develop on `dev`. Keep `main` at the latest stable release.
- When pushing AI-assisted changes, disclose AI assistance in the commit
  message and name the model used for that work. Use the trailer
  `AI-assisted-by: OpenAI Codex (<model name>)` with the actual model name.
- At release time, promote the tested revision from `dev` to `main` and tag
  the stable commit on `main` as `YYYYMM.NN`. Use the release year and month
  for `YYYYMM`. Start `NN` at `01` each month and increment it by one for
  each subsequent release that month. For example, `202612.01` is followed
  by `202612.02`, and the first January release is `202701.01`.

## Changelog

When starting this project, create [CHANGELOG.md](CHANGELOG.md) with an
`Unreleased` section. Record each notable change there as part of the change.
Group entries under the applicable Keep a Changelog
headings (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, or
`Security`). When preparing a release, move its entries under
`## YYYYMM.NN - YYYY-MM-DD` using the exact tag and release date. Keep the
newest release first and `Unreleased` at the top.

## Code quality scores

- Every new or modified source file must score at least **8/10**. For an
  existing file, the score may drop by at most **5%** relative to its score
  before the change. Both limits apply. A file starting at 9.00/10 must
  finish at 8.55/10 or higher.
- For Python, use Pylint's score for each file individually. Measure the
  baseline before editing and score the final file with the same tool version,
  configuration, and environment. For new files, apply the 8/10 floor.

## Unit tests

- Keep unit tests under `test/`. Include unit tests with every new feature
  or behavior change. Cover expected results, relevant edge cases, and
  failure paths.
- For each bug fix, add or extend a regression test that fails on the
  original code and passes with the fix.
- Keep unit tests deterministic and isolated from application startup and
  external services. Use representative fixtures for parsing and import tests.

## Checks before committing code

- Run the unit test suite and any additional tests for the changed components.
  Exercise the affected entry points with representative inputs. If a
  relevant check cannot run, name it and explain why.
- Format every new or modified Python source with Black. From the project
  root, run these commands for each changed Python file using the project
  virtual environment. Black's `--check` must pass. Fix compilation errors
  and new Pylint findings, then verify the final score against both limits.

  ```bash
  .venv/bin/python -m black path/to/file.py
  .venv/bin/python -m black --check path/to/file.py
  .venv/bin/python -m py_compile path/to/file.py
  PYLINTHOME=/tmp/pylint .venv/bin/python -m pylint --score=y path/to/file.py
  ```

- When editing a component maintained in its own repository, also follow
  that component's documented coding and testing conventions.

## Checks for specific changes

- **Interfaces.** Check actual rendering, script loading, navigation, and
  keyboard controls in each affected theme and color mode. Share behavior
  across variants, preserve explicit user settings, and serve runtime assets
  locally with their licenses and provenance. Report which variants were tested.
- **Access control.** Check permissions on every added or changed route,
  including exports, status, and helpers. Document intentionally public routes.
  Reject unauthorized requests and verify resource ownership on the server.
- **Database migrations.** Keep imports free of writes and let the migration
  runner own the transaction. Test fresh and previously migrated schemas on
  disposable databases. Keep migration references and versioned upgrade
  instructions in sync.
