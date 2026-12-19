# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Setup

```bash
uv venv && uv pip install -e ".[dev]"     # or: python -m venv .venv && pip install -e ".[dev]"
pytest
ruff check src tests
debunk serve                              # dashboard at http://localhost:7878
```

Tests run against a throwaway `DEBUNK_HOME` and never touch the network.

## Good first contributions

- **New manifest / lockfile parser:** add a function to `src/debunk/sbom/parsers.py`, register it in `EXACT_FILES` or `parser_for`, add the bump rule in `fix/manifest.py`, and add tests in `tests/test_sbom.py` and `tests/test_fix.py`.
- **Better usage extraction for a language:** see `fix/extractor.py`. Tests go in `tests/test_fix.py`.
- **New LLM provider:** see `fix/llm.py`. Keep the "keys only go to the chosen provider" rule.

## Rules of the road

- Nothing may send user code anywhere except the configured LLM provider, and only through `fix.build_payload` (which the user sees first).
- No telemetry, analytics or phoning home.
- Keep the dashboard dependency-free (no build step). Escape everything with `esc()`.
- Add a test for every bug fix.
- Never commit API keys, tokens or `.env` files. Put your own keys in the dashboard settings or in environment variables. Tests must use obviously fake values.

## Pull requests

1. Fork, then branch from `main`.
2. Keep each PR focused on one change, and add an entry under **Unreleased** in `CHANGELOG.md` if users will notice it.
3. CI runs lint, tests on Python 3.11–3.13, a Docker build and a self-scan. All must pass before review.

## Releasing (maintainers)

1. Bump `__version__` in `src/debunk/__init__.py` (the only place the version lives).
2. Rename **Unreleased** in `CHANGELOG.md` to `## X.Y.Z — YYYY-MM-DD` and start a new empty **Unreleased** section.
3. Commit, then `git tag vX.Y.Z && git push origin main vX.Y.Z`.

The `release` workflow checks the tag matches the version, runs the tests, and publishes a GitHub release with that changelog section and the built packages. The `docker` workflow pushes `ghcr.io/hamzamhirsi/debunk:X.Y.Z` and `:latest` for amd64 and arm64. PyPI upload runs too once the `PYPI_PUBLISH` repository variable is set to `true`.

By contributing you agree that your contributions are licensed under the Apache-2.0 license.
