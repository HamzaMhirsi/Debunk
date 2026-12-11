# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems in Debunk.

Use GitHub's **private vulnerability reporting**: open the *Security* tab of this repository and click *Report a vulnerability*. We acknowledge reports within 3 business days and aim to ship a fix within 30 days. We'll credit you in the release notes unless you'd rather stay anonymous.

## Scope

In scope:

- Bypassing the local-only protections of `debunk serve` (Host check, CSRF header, token mode)
- Path traversal, or writing outside a registered project when applying a fix
- Leaking API keys (to the browser, to logs, or to anyone other than the configured provider)
- Secrets slipping past the redaction step and reaching an LLM
- XSS through advisory content in the dashboard

Out of scope:

- Wrong or missing advisories in upstream feeds (report those to OSV, GitHub or NVD)
- Patches that a model you configured gets wrong. Every fix is shown for human review before it's applied.

## Supported versions

Security fixes go into the latest minor release.
