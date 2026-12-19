# Changelog

All notable changes to Debunk are listed here. Versions follow [Semantic Versioning](https://semver.org).

## Unreleased

## 0.1.0 — 2026-12-19

First public release of **Debunk**, the free, open-source AppSec tool from CyberDebunk. It runs entirely on your machine: your own vulnerability database, an SBOM of your code, and fixes generated with your own AI key.

### Highlights

- Local vulnerability database: OSV.dev (8 ecosystems by default, incremental sync), CISA KEV and FIRST EPSS, with the NVD CVE catalogue as an option.
- SBOM generation from manifests and lockfiles for PyPI, npm, Go, Maven/Gradle, crates.io, RubyGems, Packagist and NuGet. Export as CycloneDX 1.5 with VEX; import CycloneDX or SPDX.
- Matching that understands each ecosystem's versioning (PEP 440, SemVer, multi-interval OSV ranges), with deduplication across GHSA/PYSEC aliases.
- Risk priority that combines CVSS, EPSS and KEV.
- Fix engine with a deterministic manifest bump to the version that clears every open advisory on the package, an AI code review and patch from your own LLM key, and in-code mitigation when no fixed release exists.
- BYOK providers: Anthropic, OpenAI, OpenRouter, Ollama, and any OpenAI-compatible endpoint.
- Local dashboard plus the `debunk` CLI (`sync`, `scan`, `sbom`, `fix`, `serve`), CI-friendly `--fail-on` and `--exclude`.

### Install

```bash
pipx install "cyberdebunk[anthropic] @ git+https://github.com/HamzaMhirsi/Debunk@v0.1.0"
# or
docker run -d -p 127.0.0.1:7878:7878 -v debunk-data:/data ghcr.io/hamzamhirsi/debunk:0.1.0
```

### Known limitations

- Not on PyPI yet: install from GitHub or use the Docker image.
- Single user: no accounts or roles. Run it on your machine, or on a server behind `DEBUNK_TOKEN` and HTTPS.
- The CI integration is the CLI (`debunk scan --fail-on`). SARIF output for GitHub code scanning, a packaged GitHub Action and opening pull requests are planned.
- AI patches depend on the model you choose. Every change is shown as a diff for review before it's applied.
