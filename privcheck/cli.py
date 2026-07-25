"""privcheck scan CLI.

    privcheck scan . --profile dpdpa --consent-templates "templates/**/*.html"
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python 3.10 — [tool.privcheck] config silently unsupported
    tomllib = None

try:
    from . import isms, languages, notice, pii, report
except ImportError:  # run as a plain script from the source tree
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from privcheck import isms, languages, notice, pii, report  # type: ignore


# ponytail: baseline keys are line-number-free — line numbers churn on every
# edit, so keying on them would invalidate the whole baseline constantly.
def _baseline_keys(findings, controls) -> list[list[str]]:
    return sorted([["pii", f.file, f.field, f.source] for f in findings]
                  + [["isms", f.file, f.issue] for f in controls.findings])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="privcheck",
                                 description="Code-grounded privacy-law evidence packs.")
    sub = ap.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a codebase and emit an evidence pack")
    scan.add_argument("root", nargs="?", default=".", help="codebase root (default: .)")
    scan.add_argument("--profile", choices=["dpdpa", "gdpr"], default="dpdpa")
    scan.add_argument("--consent-templates", metavar="GLOB",
                      help="glob (relative to root) of consent/signup templates for Check 2")
    scan.add_argument("--local-only", action="store_true",
                      help="never send anything to the Anthropic API (Check 2 becomes NOT-DETERMINABLE)")
    scan.add_argument("--out", metavar="FILE", help="also write the pack to FILE")
    scan.add_argument("--format", choices=["markdown", "json", "html"], default="markdown",
                      help="output format (json mirrors the MCP server structure; "
                           "html is a self-contained page for non-developers)")
    scan.add_argument("--exclude", metavar="DIR", action="append", default=[],
                      help="directory name to skip (repeatable), e.g. --exclude vendor")
    scan.add_argument("--fail-on", choices=["fail", "findings"],
                      help="exit 1 if any check FAILs (fail), or additionally if any "
                           "inventory/control finding exists (findings) — for CI gates")
    scan.add_argument("--baseline", metavar="FILE",
                      help="known-findings file (relative to cwd); written if missing, "
                           "otherwise suppresses findings listed in it")
    scan.add_argument("--update-baseline", action="store_true",
                      help="rewrite --baseline from this scan's findings")
    args = ap.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):  # Windows consoles default to cp1252
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    # ponytail: [tool.privcheck] fills in only where the CLI stayed at its
    # default — cheap precedence without tracking argparse provenance.
    pj = Path(args.root) / "pyproject.toml"
    if tomllib is not None and pj.is_file():
        cfg = tomllib.loads(pj.read_text(encoding="utf-8")).get("tool", {}).get("privcheck", {})
        if args.profile == "dpdpa" and "profile" in cfg:
            args.profile = cfg["profile"]
        if args.consent_templates is None:
            args.consent_templates = cfg.get("consent_templates")
        if not args.exclude:
            args.exclude = list(cfg.get("exclude", []))
        if args.fail_on is None and "fail_on" in cfg:
            args.fail_on = cfg["fail_on"]
        if args.baseline is None:
            args.baseline = cfg.get("baseline")
        if args.profile not in ("dpdpa", "gdpr") or args.fail_on not in (None, "fail", "findings"):
            print(f"error: invalid [tool.privcheck] value in {pj}", file=sys.stderr)
            return 2

    # ponytail: all scanners share pii.SKIP_DIRS (same set object) — one-shot
    # CLI process, so mutating it is the whole feature.
    pii.SKIP_DIRS.update(args.exclude)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2

    templates: list[Path] = []
    if args.consent_templates:
        templates = sorted(p for p in root.glob(args.consent_templates) if p.is_file())
        if templates and not args.local_only:
            print(f"note: Check 2 sends the text of {len(templates)} template(s) to the "
                  "Anthropic API for classification (use --local-only to skip).",
                  file=sys.stderr)

    findings, sources = pii.scan(root)
    notices = notice.check(templates, root, args.profile, local_only=args.local_only)
    langs = languages.check(root, args.profile)
    controls = isms.check(root)

    wrote_baseline = False
    if args.baseline:
        bl = Path(args.baseline)
        if args.update_baseline or not bl.exists():
            keys = _baseline_keys(findings, controls)
            bl.write_text(json.dumps({"version": 1, "findings": keys}, indent=2) + "\n",
                          encoding="utf-8")
            print(f"wrote baseline {args.baseline} ({len(keys)} finding(s)) — "
                  "future scans fail only on new findings", file=sys.stderr)
            wrote_baseline = True
        else:
            known = {tuple(k) for k in json.loads(bl.read_text(encoding="utf-8"))["findings"]}
            n = len(findings) + len(controls.findings)
            findings = [f for f in findings if ("pii", f.file, f.field, f.source) not in known]
            controls.findings = [f for f in controls.findings
                                 if ("isms", f.file, f.issue) not in known]
            print(f"baseline: suppressed {n - len(findings) - len(controls.findings)} "
                  "known finding(s)", file=sys.stderr)

    pack = report.render(str(root), args.profile, findings, sources, notices, langs, controls)
    if args.format == "json":
        out = json.dumps(report.payload(pack, findings, notices, langs, controls), indent=2)
    elif args.format == "html":
        out = report.render_html(str(root), args.profile, findings, sources, notices,
                                 langs, controls)
    else:
        out = pack
    print(out)
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)

    if args.fail_on and not wrote_baseline:
        failed = langs.verdict == "FAIL" or any(n.verdict == "FAIL" for n in notices)
        if args.fail_on == "findings":
            failed = failed or bool(findings) or bool(controls.findings)
        if failed:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
