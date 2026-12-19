<p align="center"><img src="src/debunk/web/logo.svg" width="72" alt=""></p>

<h1 align="center">Debunk</h1>

<p align="center"><i>The free, open-source AppSec tool from <a href="https://www.cyberdebunk.com">CyberDebunk</a>.</i></p>

<p align="center"><b>Your own CVE database, SBOM scanner and AI code fixer — running on your machine, with your key.</b></p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="Self-hosted" src="https://img.shields.io/badge/hosting-self--hosted-22D3EE">
  <img alt="BYOK" src="https://img.shields.io/badge/AI-bring%20your%20own%20key-8B5CF6">
</p>

---

Most dependency scanners tell you *what* is vulnerable. Debunk also **fixes it**:

1. **Mirror** every advisory from OSV.dev (GitHub Security Advisories, PyPA, Go, RustSec, …) plus CISA KEV and FIRST EPSS into a local SQLite file. It stays current with incremental syncs.
2. **Scan** any folder into an **SBOM** (manifests and lockfiles for 8 ecosystems). Export it as **CycloneDX 1.5** with a VEX section, or import an SBOM made by another tool.
3. **Prioritise** by real-world risk: known exploitation (KEV), exploit probability (EPSS) and CVSS, not CVSS alone.
4. **Fix**: a deterministic version bump to the release that clears *all* open advisories on the package, plus an **AI review of the code that actually uses it**. Your model adapts breaking API changes, or mitigates in code when no patched release exists.
5. **Review and apply**: unified diff, plain-English assessment, upgrade notes and test hints. Nothing touches your files until you click Apply, and every applied file is backed up.

No account. No telemetry. No code leaves your machine except the snippets you approve, sent to the provider *you* chose.

## Quick start

Python 3.11 or newer:

```bash
pipx install "cyberdebunk[anthropic] @ git+https://github.com/HamzaMhirsi/Debunk@v0.1.0"
debunk sync                # ~1 min: OSV for 8 ecosystems + KEV + EPSS
debunk serve --open        # dashboard on http://localhost:7878
```

`pip install` or `uv tool install` work the same way. Once the package is on PyPI this becomes `pipx install "cyberdebunk[anthropic]"`.

Or with Docker, no Python needed:

```bash
docker run -d --name debunk -p 127.0.0.1:7878:7878 \
  -v debunk-data:/data -v "$PWD":/workspace ghcr.io/hamzamhirsi/debunk:latest
```

`docker compose up -d` from a clone does the same and builds the image locally.

Then in the dashboard:

1. **Feeds & Sync → Sync now** (the Docker image starts with an empty database).
2. **Projects → Add project →** `/path/to/your/repo` (`/workspace/...` in Docker).
3. **AI Provider (BYOK) →** pick a provider, paste your API key, **Save**, then **Test connection**. Scanning and version-bump fixes work without a key; the key is only needed for AI code patches.

### Try it on the bundled vulnerable app

```bash
git clone https://github.com/HamzaMhirsi/Debunk && cd Debunk
debunk sync --source osv kev epss
debunk scan examples/vulnerable-app
debunk fix examples/vulnerable-app --vuln CVE-2020-14343 --show-payload   # see exactly what the AI would get
debunk fix examples/vulnerable-app --vuln CVE-2020-14343                  # bump + AI patch (needs a key)
```

## Bring your own key

| Provider | Set | Notes |
|---|---|---|
| `anthropic` (default) | `ANTHROPIC_API_KEY` | Official SDK, `claude-opus-5-5` by default, effort configurable |
| `openai` | `OPENAI_API_KEY` | |
| `openrouter` | `OPENROUTER_API_KEY` | Any model on OpenRouter |
| `ollama` | nothing | Fully offline: `DEBUNK_LLM_MODEL=qwen2.5-coder:14b` |
| `openai-compatible` | `DEBUNK_LLM_BASE_URL`, `DEBUNK_LLM_API_KEY` | LM Studio, vLLM, Groq, Mistral, Azure, … |

Select the provider with `DEBUNK_LLM_PROVIDER` and the model with `DEBUNK_LLM_MODEL`, or set both in **AI Provider (BYOK)** in the dashboard. Keys saved in the dashboard go to `~/.debunk/credentials.json` (mode 0600) and are never returned to the browser.

**What is sent to the model:** the advisory text, the package and versions, and only the functions or classes that use the vulnerable package, with their import lines. Whole files are never sent. Common secret patterns (API keys, tokens, passwords, credentials in URLs, private keys) are replaced with `[REDACTED]` first. The dashboard shows the exact payload before each request, and `debunk fix --show-payload` prints it.

## CLI

```
debunk sync  [--source osv kev epss nvd] [--full] [--nvd-since 2025-01-01]
debunk scan  PATH [--json] [--fail-on high] [--exclude GLOB]   # exit 1 at/above severity → use in CI
debunk sbom  PATH [-o bom.cdx.json] [--exclude GLOB]           # CycloneDX 1.5 + vulnerabilities
debunk fix   PATH (--finding ID | --vuln GHSA/CVE) [--no-ai] [--show-payload] [--apply]
debunk serve [--host 127.0.0.1] [--port 7878] [--open]
```

### In CI

```yaml
- run: pip install cyberdebunk && debunk sync --source osv kev epss
- run: debunk scan . --fail-on high --exclude examples --exclude '**/fixtures'
- run: debunk sbom . -o sbom.cdx.json
```

`--exclude` takes a glob relative to the scanned folder and can be repeated. Use it to skip demo apps, test fixtures or vendored code that never ships.

## Supported ecosystems

| Ecosystem | Manifests | Lockfiles |
|---|---|---|
| Python (PyPI) | `requirements*.txt`, `pyproject.toml` (PEP 621, Poetry, PEP 735) | `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` |
| JavaScript (npm) | `package.json` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |
| Go | `go.mod` | |
| Java (Maven) | `pom.xml` (with `${properties}`), `build.gradle(.kts)` | |
| Rust (crates.io) | `Cargo.toml` | `Cargo.lock` |
| Ruby | `Gemfile` | `Gemfile.lock` |
| PHP (Packagist) | `composer.json` | `composer.lock` |
| .NET (NuGet) | `*.csproj`, `*.fsproj` | `packages.lock.json` |

Import CycloneDX or SPDX JSON SBOMs from any other tool, such as Syft or Trivy, for container and OS packages.

## Data sources

| Feed | What | Refresh |
|---|---|---|
| [OSV.dev](https://osv.dev) | Package advisories with exact affected ranges (GHSA, PYSEC, GO, RUSTSEC, …) | Incremental via `modified_id.csv`; full zip on first run |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs exploited in the wild | Every sync |
| [FIRST EPSS](https://www.first.org/epss/) | Daily exploit-probability score per CVE | Every sync |
| [NVD](https://nvd.nist.gov) (optional) | Full CVE catalogue: descriptions, CVSS, CWE | Incremental by last-modified; set `NVD_API_KEY` for speed |

The dashboard re-syncs every 6 hours while it runs (`DEBUNK_SYNC_INTERVAL_HOURS`). Everything lives in `~/.debunk/debunk.db`; change the location with `DEBUNK_HOME`.

## Security model

The server can read and write files in the folders you register, so it is locked down by default:

- It binds to `127.0.0.1`. Use `--host 0.0.0.0` only together with `DEBUNK_TOKEN`.
- Requests whose `Host` header isn't local are rejected, which blocks DNS rebinding. Allow extra names with `DEBUNK_ALLOWED_HOSTS`.
- Every state-changing request needs an `X-Debunk: 1` header. A browser can't send it cross-origin without a CORS preflight, and the server never approves one (CSRF).
- A strict Content-Security-Policy is set, the dashboard has no inline scripts, and all advisory text is HTML-escaped.
- Fixes refuse to write outside the project or onto files changed since the fix was proposed. Every applied file is backed up to `~/.debunk/backups/`.

Found a vulnerability in Debunk itself? See [SECURITY.md](SECURITY.md).

## Architecture

```
src/debunk/
  feeds/      OSV · KEV · EPSS · NVD ingestion, CVSS v3 calculator, scheduler
  sbom/       manifest + lockfile parsers, CycloneDX / SPDX import & export
  matching.py ecosystem-aware range matching, fixed-version selection, risk priority
  versions.py PEP 440 / SemVer / generic version comparison
  scan.py     folder → SBOM → findings (deduped across GHSA/PYSEC aliases)
  fix/        manifest bumps, usage extractor + redaction, BYOK LLM providers, patch engine
  api.py      FastAPI (local-only guards) + static dashboard
  web/        vanilla JS dashboard, no build step
```

## Debunk vs. CyberDebunk Cloud

Debunk is the full single-user scanner and fixer, and it is free forever. [CyberDebunk](https://www.cyberdebunk.com) adds a team workspace: GitHub PRs, asset watchlists and alerting, AWS posture, and GDPR / EU AI Act / NIS2 compliance evidence mapped to your fixes.

## Contributing

Contributions are very welcome, from a new lockfile parser to a fix for a typo. Get a working dev setup in a minute:

```bash
git clone https://github.com/HamzaMhirsi/Debunk && cd Debunk
uv venv && uv pip install -e ".[dev]"      # or: python -m venv .venv && pip install -e ".[dev]"
pytest && ruff check src tests             # offline, ~1 s
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) for where things live and good first issues, and the [code of conduct](CODE_OF_CONDUCT.md). Release history is in [CHANGELOG.md](CHANGELOG.md).

Licensed under [Apache-2.0](LICENSE).
