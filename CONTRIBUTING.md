# Contributing

## Development setup

```console
$ python -m venv .venv && . .venv/bin/activate
$ pip install -e ".[dev]"
$ python -m pytest
```

Python 3.9 – 3.13 are supported. The package has no runtime dependencies; please
keep it that way.

## Before opening a pull request

```console
$ python -m pytest                       # all tests must pass
$ make fixtures && make examples         # regenerate deterministic artifacts
$ git diff --exit-code                   # regeneration must not change tracked files
```

If your change alters a report field, update all of:

1. `src/breach_analyzer/reporting.py` (assembly and all three renderers),
2. `src/breach_analyzer/schemas/report.schema.json`,
3. `docs/report-schema.md`,
4. `docs/examples/` via `make examples`.

Bump `schema_version` if the change is not purely additive.

## Conventions

* Standard library only at runtime; `pytest`, `pytest-cov`, `ruff` and
  `hypothesis` are the only dev dependencies.
* Type hints on every public function; `from __future__ import annotations` for
  3.9 compatibility.
* Docstrings explain *why* a function exists and any non-obvious invariant; they
  do not restate the code.
* New behaviour needs a test that fails without the change.
* No dataset artifacts, credentials or tokens in version control.

## Scope discipline

This project analyses synthetic hash-frequency data only. Contributions that add
digest resolution, network access, breach-database queries, account
identification or credential cracking will be rejected: they contradict the
tool's purpose and its published guarantees.

## Commit messages

Short imperative subject, then a body explaining the motivation and the
verification performed. Reference the tests you ran.
