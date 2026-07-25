# privcheck

**Check how ready your app is for compliance — privacy laws (India's DPDPA,
Europe's GDPR) and security standards (ISO 27001).**

Point privcheck at your project and it produces a single report (an "evidence
pack") that answers four questions:

1. **What personal data does my app collect?** — It finds fields like names,
   emails, and phone numbers in your database and API definitions, and lists
   exactly where each one lives.
2. **Do my consent notices say what the law requires?** — It compares your
   signup/consent pages against the DPDPA and GDPR checklists.
3. **Are my notices available in the required languages?** — DPDPA expects
   notices in English plus India's 22 official languages; privcheck checks
   which ones you have.
4. **Does my code break basic security controls?** — It spots hardcoded
   passwords and keys, weak encryption, disabled certificate checks, and
   committed `.env` files, and maps each finding to the ISO 27001 control it
   touches. (Passwords and keys are never copied into the report.)

Every finding points to the exact file and line it came from. When privcheck
can't tell for sure, it says **NOT-DETERMINABLE** instead of guessing.

> **Important:** This is an early prototype and an evidence report, not legal
> advice. Use it to prepare for a conversation with a lawyer, not to replace one.

## Getting started

You need Python installed. Then, in a terminal:

```sh
pip install privcheck
```

Run it from your project folder:

```sh
privcheck scan . --out evidence-pack.md
```

That creates `evidence-pack.md` — open it in any text editor or on GitHub.

### Options

- `--profile dpdpa` or `--profile gdpr` — which law to check against
  (default: `dpdpa`)
- `--consent-templates "templates/**/*.html"` — tell privcheck where your
  consent/signup pages are (it won't find them on its own)
- `--local-only` — guarantees nothing leaves your machine
- `--exclude vendor` — skip a directory name everywhere (repeatable);
  `node_modules`, `.git`, build output etc. are always skipped
- `--format json` — machine-readable output (same structure the MCP server
  returns); `--format html` — a self-contained page you can hand to a lawyer
  or auditor
- `--fail-on fail` — exit non-zero when any check FAILs, so CI can gate on it
  (`--fail-on findings` also fails on any inventory or security finding)
- `--baseline privcheck-baseline.json` — first run records existing findings;
  later runs suppress them so `--fail-on findings` gates only on *new* ones
  (refresh with `--update-baseline`)

To silence a false positive, add `privcheck-ignore` in a comment on that line —
it will be skipped by the scanners.

Options can also live in the scanned project's `pyproject.toml` (explicit CLI
flags win):

```toml
[tool.privcheck]
profile = "dpdpa"
exclude = ["vendor"]
fail_on = "findings"
baseline = "privcheck-baseline.json"
```

**Privacy note:** the consent-notice check (Check 2) sends your template text
to Anthropic's Claude AI for classification, and needs an API key
(`ANTHROPIC_API_KEY`). Install it with `pip install "privcheck[llm]"`.
The tool warns you before sending anything, and `--local-only` skips it
entirely. If you're scanning someone else's code, get their OK first.

## Using with Claude Code

privcheck also works as a Claude Code plugin — the included MCP server
(`privcheck-mcp`) lets Claude run scans for you.

## For developers

Built on the same idea as [vaporcheck](https://github.com/cdmx-in/vaporcheck):
verify claims against reality, never generate advice. Supported stacks:
Prisma, TypeORM, SQL migrations, OpenAPI specs, Django models, SQLAlchemy
models, Mongoose schemas, and GraphQL SDL — anything else returns
NOT-DETERMINABLE. A runnable demo lives in [examples/](examples/), with the
evidence pack it produces. Check 4 is regex-based control-deviation evidence mapped to
ISO/IEC 27001:2022 Annex A; it never claims ISMS conformity (that's
organizational, not code).

Run the tests with:

```sh
python -m pytest privcheck -q
```

## License

Apache-2.0 © Codemax IT Solutions Pvt. Ltd.
