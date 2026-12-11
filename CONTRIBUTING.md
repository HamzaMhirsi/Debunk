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

By contributing you agree that your contributions are licensed under the Apache-2.0 license.
