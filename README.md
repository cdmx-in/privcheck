<div align="center">

# 🛡️ privcheck

**Code-grounded compliance evidence packs for privacy (India DPDPA, GDPR) and security (ISO 27001).**
Scans your codebase, cites every finding to `file:line`, and says **NOT-DETERMINABLE** when it can't be sure.

[![Tests](https://img.shields.io/github/actions/workflow/status/cdmx-in/privcheck/test.yml?branch=main&label=tests&logo=github)](https://github.com/cdmx-in/privcheck/actions/workflows/test.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2)
![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows-lightgrey)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

</div>

> ⚠️ **Early alpha. An evidence report, not legal advice.** Use it to prepare for a conversation with a lawyer or auditor, not to replace one.

## 🔍 What it does

Point it at a project folder. You get one report (an "evidence pack") with four checks:

| # | Check | What you learn |
|---|-------|----------------|
| 1 | 🗂️ **Personal-data inventory** | Which fields (email, phone, Aadhaar, PAN, DOB, ...) your data models and API specs hold, and where. |
| 2 | 📝 **Consent-notice itemization** | Whether your consent/signup pages list the data, purposes and rights that DPDPA Rule 3 / GDPR Arts. 12-13 expect. |
| 3 | 🌐 **Notice-language coverage** | Which of English + the 22 Eighth Schedule languages your locale files cover (DPDPA §5(3)). |
| 4 | 🔐 **Security-control evidence** | Hardcoded secrets, weak hashes, ECB mode, disabled TLS checks, committed `.env` files, mapped to ISO/IEC 27001:2022 Annex A. |

Verdicts are `PASS`, `FAIL`, `NOT-DETERMINABLE` or `NOT-APPLICABLE`. Check 1 is an inventory, not a verdict.

## 🚀 Quick start

privcheck is not on PyPI yet, so install straight from GitHub (Python 3.10+, no other dependencies):

```sh
pip install git+https://github.com/cdmx-in/privcheck.git
privcheck scan . --out evidence-pack.md
```

Open `evidence-pack.md` in any editor or on GitHub. Want Check 2 as well? Install the LLM extra (read the privacy note under Limitations first):

```sh
pip install "privcheck[llm] @ git+https://github.com/cdmx-in/privcheck.git"
export ANTHROPIC_API_KEY=...
privcheck scan . --consent-templates "templates/**/*.html"
```

## 🧰 Usage

```sh
privcheck scan [ROOT] [options]        # ROOT defaults to "."
```

| Option | What it does |
|--------|--------------|
| `--profile dpdpa\|gdpr` | Which law to check against (default `dpdpa`). Check 3 is `NOT-APPLICABLE` under `gdpr`. |
| `--consent-templates GLOB` | Consent/signup templates, relative to ROOT. Not auto-discovered. |
| `--local-only` | Never contact the Anthropic API. Check 2 becomes `NOT-DETERMINABLE`. |
| `--format markdown\|json\|html` | Output format. `json` matches the MCP server; `html` is a standalone page for auditors. |
| `--out FILE` | Also write the report to `FILE`. |
| `--exclude DIR` | Skip a directory name everywhere (repeatable). `.git`, `node_modules`, `dist`, `build`, `.venv`, `venv`, `__pycache__`, `coverage` are always skipped. |
| `--fail-on fail\|findings` | Exit 1 for CI. `fail`: any check `FAIL`s. `findings`: also any inventory or control finding. |
| `--baseline FILE` | First run records today's findings; later runs ignore them so `--fail-on findings` only trips on new ones. |
| `--update-baseline` | Rewrite the baseline from the current scan. |

Examples:

```sh
privcheck scan . --profile gdpr --local-only                       # GDPR, fully offline
privcheck scan . --format html --out evidence-pack.html            # shareable page
privcheck scan . --local-only --baseline privcheck-baseline.json --fail-on findings   # CI gate
```

**Silence a false positive:** put `privcheck-ignore` in a comment on that line.

**Config file:** options can live in the scanned project's `pyproject.toml` (explicit flags win). Needs Python 3.11+; on 3.10 this section is ignored.

```toml
[tool.privcheck]
profile = "dpdpa"
exclude = ["vendor"]
fail_on = "findings"          # or "fail"
baseline = "privcheck-baseline.json"
consent_templates = "templates/**/*.html"
```

## 📄 Sample output

Real output from the bundled [demo app](examples/) (trimmed; full pack in [`examples/evidence-pack.md`](examples/evidence-pack.md)):

**Check 1 — Personal-Data Inventory**

| Location | Field | Category | Source |
|---|---|---|---|
| `prisma/schema.prisma:11` | `aadhaarNumber` | government-id | prisma |
| `migrations/001_init.sql:4` | `pan_number` | government-id | sql |

**Check 3 — Notice-Language Coverage:** `FAIL` — present (3/23): en, hi, ta

**Check 4 — Security-Control Evidence**

| Location | Issue | Annex A control | Evidence |
|---|---|---|---|
| `src/config.js:5` | TLS verification disabled | A.8.21 Security of network services | `rejectUnauthorized: false, // disables TLS certificate verification` |
| `src/legacy.py:6` | weak hash (MD5/SHA-1) | A.8.24 Use of cryptography | `return hashlib.md5(token.encode()).hexdigest()` |
| `src/settings.py:2` | debug enabled in settings | A.8.9 Configuration management | `DEBUG = True` |

## 🔌 Claude Code / MCP

privcheck ships a dependency-free MCP server (stdio). After installing, register it with any MCP client:

```json
{ "mcpServers": { "privcheck": { "command": "privcheck-mcp" } } }
```

It exposes one tool, `privcheck_scan(root, profile?, consent_templates?, local_only?, exclude?)`, returning the markdown pack plus structured results. Without `local_only: true`, Check 2 sends the matched templates to the Anthropic API. The repo also contains a Claude Code plugin manifest at [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json).

## ⚙️ How it works

- **Check 1** matches field *names* (never values) in Prisma, TypeORM entities (`*.entity.ts`), SQL migrations, OpenAPI/Swagger specs, Django models, SQLAlchemy models, Mongoose schemas and GraphQL SDL. Other stacks give `NOT-DETERMINABLE`.
- **Check 2** asks Claude to classify each template against the legal rubric. It is told to answer `NOT-DETERMINABLE` unless it is clearly a notice. Override the model with `PRIVCHECK_MODEL`.
- **Check 3** looks for `locales`, `locale`, `i18n`, `lang`, `langs`, `translations`, `messages` folders and reads language codes from file/folder names (`hi.json`, `ta/`, `en_US.yml`). `PASS` needs English plus all 22 languages, a deliberately strict reading.
- **Check 4** is regex over source and config files (secret values are redacted in the report; files over 1 MB, lockfiles and minified files are skipped).

## ⚠️ Limitations and security notes

- 🔒 **Check 2 and privacy:** template text is sent to Anthropic's API. privcheck prints a warning first; `--local-only` skips it. Only files under the scan root are sent. Get permission before scanning code you don't own.
- 🧪 Detection is pattern-based: expect false positives and misses. "No findings" is **not** conformity. ISMS conformity is organizational and can't be read from code.
- 📁 The `.env` rule flags any non-empty `.env*` file on disk (except `.env.example`, `.sample`, `.template`, `.dist`), whether or not git ignores it.
- 🔁 `--baseline` suppresses known *findings* only. A `FAIL` verdict (for example Check 3) still trips `--fail-on`.
- 🔗 Symlinks and unreadable files are skipped.

## 🤝 Contributing

Issues and PRs welcome.

```sh
pip install pytest ruff
python -m pytest privcheck -q
ruff check privcheck
```

See [CHANGELOG.md](CHANGELOG.md) for what changed.

## 📜 License

[Apache-2.0](LICENSE) © [Codemax IT Solutions Pvt. Ltd.](https://cdmx.in)
