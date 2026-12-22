# Examples

`demo-app/` is a tiny fictional Indian SaaS backend that is **deliberately non-compliant** — every finding in [`evidence-pack.md`](evidence-pack.md) is planted on purpose to exercise privcheck's checks.

Regenerate the pack from the repo root with:

```sh
privcheck scan examples/demo-app --consent-templates "templates/**/*.html" --local-only --out examples/evidence-pack.md
```

(The committed copy has the absolute path in its title line trimmed to `examples/demo-app`.)
