"""privcheck scan CLI.

    privcheck scan . --profile dpdpa --consent-templates "templates/**/*.html"
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    from . import isms, languages, notice, pii, report
except ImportError:  # run as a plain script from the source tree
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from privcheck import isms, languages, notice, pii, report  # type: ignore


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
    args = ap.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):  # Windows consoles default to cp1252
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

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

    pack = report.render(str(root), args.profile, findings, sources, notices, langs, controls)
    print(pack)
    if args.out:
        Path(args.out).write_text(pack, encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
