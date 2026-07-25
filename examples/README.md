# Examples

`demo-app/` is a tiny fictional Indian SaaS backend that is **deliberately non-compliant** — every finding in `evidence-pack.md` is planted on purpose to exercise privcheck's checks.

Regenerate the pack from the repo root with: `privcheck scan examples/demo-app --consent-templates "templates/**/*.html" --local-only --out examples/evidence-pack.md`
