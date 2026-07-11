# privacy-evidence

Code-grounded privacy-law **evidence packs**. Scans a codebase and emits one
markdown artifact with citable findings for DPDPA (India) and GDPR checks —
every claim pinned to `file:line`, every undecidable question marked
**NOT-DETERMINABLE** instead of guessed.

Built on the same DNA as [vaporcheck](https://github.com/cdmx-in/vaporcheck):
verify claims against reality; never generate advice.

> **Status: v0 / validation prototype.** Per the project design doc, this exists
> to be run on real codebases and put in front of real founders — not (yet) to
> be relied on. It is an evidence pack, not legal advice.

## The three checks

| # | Check | Output |
|---|-------|--------|
| 1 | **Personal-data inventory** — PII-named fields in Prisma models, TypeORM entities, SQL migrations, OpenAPI specs | INVENTORY (cited listing, no pass/fail) |
| 2 | **Consent-notice itemization** — your templates vs DPDPA Rule 3 / GDPR Art. 13, classified by Claude with the template cited | PASS / FAIL / NOT-DETERMINABLE |
| 3 | **Notice-language coverage** — locale files vs English + the 22 Eighth Schedule languages (DPDPA §5(3)) | PASS / FAIL / NOT-DETERMINABLE / NOT-APPLICABLE |

Anything outside the pinned v0 stack (other ORMs, other frameworks) returns
NOT-DETERMINABLE rather than a guess.

## Install & run

```sh
pip install privacy-evidence          # core scanner, zero dependencies
pip install "privacy-evidence[llm]"   # + Check 2 (Claude classification)

privacy-evidence scan . --profile dpdpa \
  --consent-templates "templates/**/*.html" \
  --out evidence-pack.md
```

- `--profile dpdpa|gdpr` (default `dpdpa`)
- `--consent-templates <glob>` — Check 2 does **not** auto-discover templates;
  no glob → NOT-DETERMINABLE
- `--local-only` — nothing ever leaves your machine; Check 2 degrades to
  NOT-DETERMINABLE

Check 2 sends template text to the Anthropic API (needs `ANTHROPIC_API_KEY`
or an `ant auth login` profile). The CLI warns before sending; scanning someone
else's codebase requires their consent to that.

## MCP server / Claude Code plugin

`privacy-evidence-mcp` is a dependency-free stdio MCP server exposing one tool,
`scan_privacy_evidence(root, profile?, consent_templates?, local_only?)`.
The `.claude-plugin/plugin.json` manifest registers it as a Claude Code plugin.

## Tests

```sh
python -m pytest privacy_evidence -q
```

## License

Apache-2.0 © Codemax IT Solutions Pvt. Ltd.
