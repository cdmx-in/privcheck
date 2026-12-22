# Changelog

## Unreleased

### Fixed
- Check 4 excerpts no longer echo a secret that sits on the same line as another
  finding (e.g. a token next to `verify=False`); every secret on the line is redacted.
- Check 3 found no locales when the scan root lived under a directory named
  `build`, `dist`, `venv`, ... (skip-dir names were matched against the absolute
  path). It now walks with pruning, like the other checks.
- `--consent-templates` / `consent_templates` can no longer match files outside the
  scan root (`../x`, symlinks) — those files are sent to the Anthropic API — and an
  absolute glob no longer crashes the CLI.
- A broken symlink (or FIFO) in the scanned tree no longer crashes or hangs the scan;
  symlinks and unreadable files are skipped. Files are read as UTF-8 on every OS.
- Scan results are in a stable (sorted) order.
- "No supported sources" message and the MCP tool description listed only four of
  the eight supported stacks.
- Publish workflow never installed pytest, so its test step could not pass.
- `pyproject.toml` needs `setuptools>=77` for the SPDX `license` string.
- Plugin manifest version/description were stale.

### Added
- `examples/evidence-pack.md` (referenced by the changelog, but ignored by `.gitignore`).
- `ruff` lint job and Python 3.11 in the test workflow.

## 0.3.0 — 2026-07-25

### Added
- **Four new Check 1 stacks**: Django models, SQLAlchemy models, Mongoose
  schemas, GraphQL SDL (joining Prisma, TypeORM, SQL migrations, OpenAPI).
- **CI gating**: `--fail-on fail|findings` exits non-zero for pipelines.
- **Baseline workflow**: `--baseline FILE` suppresses known findings so
  `--fail-on findings` gates only new ones; `--update-baseline` refreshes it.
- **Config file**: `[tool.privcheck]` in the scanned root's `pyproject.toml`
  (profile, consent_templates, exclude, fail_on, baseline); CLI flags override.
- **Output formats**: `--format json` (same structure as the MCP server) and
  `--format html` (self-contained, auditor-friendly page).
- **`--exclude DIR`** (repeatable) on the CLI and an `exclude` array on the
  MCP tool to skip extra directory names.
- **Inline suppression**: lines containing `privcheck-ignore` are skipped.
- **9 vendor-token rules** in Check 4 (GitHub, GitLab, Slack, Stripe, Google,
  OpenAI, Anthropic, npm — plus existing AWS), values always redacted.
- **16 new PII vocabulary entries** with `financial` and `health-biometric`
  categories (ifsc, upi, cvv, iban, imei, caste, bank+account, blood+group, …).
- Per-category summary in Check 1, with a GDPR Art. 9 note when
  health-biometric fields are present.
- **"default secret fallback" rule**: catches `process.env.JWT_SECRET ||
  'your-secret-key'` — a placeholder used as the runtime default is the bug.
- `PRIVCHECK_MODEL` env var to override the Check 2 model.
- Runnable demo in `examples/` with its generated evidence pack.
- Test workflow on push/PR (ubuntu/windows × Python 3.10/3.12).

### Fixed
- Check 4 precision (validated on a real codebase): advice-like patterns
  (TLS/crypto/config) inside comment lines no longer flag; generic
  secret-named assignments in test files are treated as fixtures (vendor
  tokens still flag everywhere — a real key in a test is still a leak).
- Single-line `CREATE TABLE (...);` no longer poisons SQL scanner state.
- Skipped directories (`node_modules`, …) are pruned before descent instead
  of walked and filtered — large JS repos scan dramatically faster.
- Version string is single-sourced from package metadata (report, server,
  and `__version__` had drifted).
- Files over 1 MB are skipped in Check 4 (bundled output is not evidence).

## 0.2.0

- ISO/IEC 27001 security-control evidence check (Check 4).
- Rename: privacy-evidence → privcheck.

## 0.1.0

- v0 evidence-pack scanner: PII inventory, consent-notice check, Eighth
  Schedule language coverage.
