# Changelog

## 0.1.0 — first public release

- Local vulnerability database: OSV.dev (8 ecosystems by default, incremental sync), CISA KEV and FIRST EPSS, with the NVD CVE catalogue as an option.
- SBOM generation from manifests and lockfiles for PyPI, npm, Go, Maven/Gradle, crates.io, RubyGems, Packagist and NuGet. Export as CycloneDX 1.5 with VEX; import CycloneDX or SPDX.
- Matching that understands each ecosystem's versioning (PEP 440, SemVer, multi-interval OSV ranges), with deduplication across GHSA/PYSEC aliases.
- Risk priority that combines CVSS, EPSS and KEV.
- Fix engine with a deterministic manifest bump to the version that clears every open advisory on the package, an AI code review and patch from your own LLM key, and in-code mitigation when no fixed release exists.
- BYOK providers: Anthropic, OpenAI, OpenRouter, Ollama, and any OpenAI-compatible endpoint.
- Local dashboard plus the `debunk` CLI (`sync`, `scan`, `sbom`, `fix`, `serve`), CI-friendly `--fail-on` and `--exclude`.
