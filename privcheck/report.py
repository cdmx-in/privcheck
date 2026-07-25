"""Evidence-pack renderer — one markdown artifact, every claim cited.

Verdict taxonomy (per the design doc): Check 1 emits an INVENTORY (evidence,
not a judgment); Checks 2-3 emit PASS / FAIL / NOT-DETERMINABLE / NOT-APPLICABLE.
"""
from __future__ import annotations

import collections
import datetime
import html

from . import __version__
from .isms import IsmsResult
from .languages import REQUIRED, LanguageResult
from .notice import NoticeResult
from .pii import Finding

DISCLAIMER = (
    "> **This is an evidence pack, not legal advice.** It reports what was found in "
    "the codebase, with citations. Verdicts marked NOT-DETERMINABLE mean the question "
    "cannot be decided from code alone and needs a human. Consult qualified counsel "
    "for compliance decisions."
)


def render(root: str, profile: str, findings: list[Finding], sources: list[str],
           notices: list[NoticeResult], languages: LanguageResult,
           isms: IsmsResult | None = None,
           generated_at: str | None = None) -> str:
    ts = generated_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# Compliance Evidence Pack — `{root}`",
        "",
        f"Profile: **{profile.upper()}** · Generated: {ts} · Tool: privcheck v{__version__}",
        "",
        DISCLAIMER,
        "",
        "## Check 1 — Personal-Data Inventory (INVENTORY)",
        "",
    ]
    if findings:
        lines += ["| Location | Field | Category | Source |", "|---|---|---|---|"]
        lines += [f"| `{f.file}:{f.line}` | `{f.field}` | {f.category} | {f.source} |"
                  for f in findings]
        by_cat = collections.Counter(f.category for f in findings)
        lines += ["", f"{len(findings)} personal-data field(s) detected across "
                      f"{len({f.file for f in findings})} file(s). "
                      f"Scanned sources present: {', '.join(sources)}.",
                  "By category: " + ", ".join(f"{c} ({n})" for c, n in sorted(by_cat.items())) + "."]
        if "health-biometric" in by_cat:
            lines.append("Note: GDPR Art. 9 treats health and biometric data as "
                         "special-category data requiring an explicit legal basis.")
    elif sources:
        lines += [f"No personal-data fields detected in the supported sources present "
                  f"({', '.join(sources)})."]
    else:
        lines += ["**NOT-DETERMINABLE** — none of the supported sources (Prisma, TypeORM "
                  "entities, SQL migrations, OpenAPI specs) were found. Other stacks are "
                  "out of scope for v0."]
    nd_bucket: list[str] = []
    if not sources:
        nd_bucket.append("Check 1: no supported data-model sources found in this codebase.")

    lines += ["", f"## Check 2 — Consent-Notice Itemization ({profile.upper()} rubric)", ""]
    for n in notices:
        lines.append(f"- `{n.file}` — **{n.verdict}**")
        if n.missing_elements:
            lines.append(f"  - Missing: {'; '.join(n.missing_elements)}")
        if n.rationale:
            lines.append(f"  - {n.rationale}")
        if n.verdict == "NOT-DETERMINABLE":
            nd_bucket.append(f"Check 2 ({n.file}): {n.rationale}")

    lines += ["", "## Check 3 — Notice-Language Coverage (DPDPA §5(3), Eighth Schedule)", "",
              f"**{languages.verdict}**"]
    if languages.evidence:
        lines.append(f"- Locale directories: {', '.join(f'`{e}`' for e in languages.evidence)}")
    if languages.present:
        lines.append(f"- Present ({len(languages.present)}/{len(REQUIRED)}): "
                     + ", ".join(languages.present))
    if languages.missing:
        lines.append(f"- Missing: " + ", ".join(
            f"{c} ({REQUIRED[c]})" for c in languages.missing))
    if languages.note:
        lines.append(f"- {languages.note}")
    if languages.verdict == "NOT-DETERMINABLE":
        nd_bucket.append(f"Check 3: {languages.note}")

    if isms is not None:
        lines += ["", "## Check 4 — Security-Control Evidence (ISO/IEC 27001:2022 Annex A)", ""]
        if isms.findings:
            lines += ["| Location | Issue | Annex A control | Evidence |", "|---|---|---|---|"]
            lines += [f"| `{f.file}:{f.line}` | {f.issue} | {f.control} | `{f.evidence}` |"
                      for f in isms.findings]
            lines += ["", f"{len(isms.findings)} control-deviation finding(s) across "
                          f"{len({f.file for f in isms.findings})} file(s); "
                          f"{isms.files_scanned} source file(s) scanned. Secret values are redacted."]
        elif isms.files_scanned:
            lines += [f"No control-deviation patterns detected in {isms.files_scanned} "
                      "scanned source file(s)."]
        else:
            lines += ["**NOT-DETERMINABLE** — no scannable source files found."]
        lines += ["", "- ISMS conformity is organizational (policies, processes, audits) and "
                      "cannot be determined from code. This check reports code-level control "
                      "deviations only; absence of findings is not conformity."]
        nd_bucket.append("Check 4: ISMS conformity beyond code-level control deviations "
                         "(policies, processes, audits) is not determinable from code.")

    lines += ["", "## Not Determinable From Code", ""]
    lines += [f"- {item}" for item in nd_bucket] if nd_bucket else \
             ["- Nothing — all checks produced findings or verdicts."]
    lines += ["", "---", "Generated by [privcheck](https://github.com/cdmx-in/privcheck).", ""]
    return "\n".join(lines)


_HTML_DISCLAIMER = (
    "<strong>This is an evidence pack, not legal advice.</strong> It reports what was "
    "found in the codebase, with citations. Verdicts marked NOT-DETERMINABLE mean the "
    "question cannot be decided from code alone and needs a human. Consult qualified "
    "counsel for compliance decisions."
)

_BADGE_CLASS = {"PASS": "pass", "FAIL": "fail",
                "NOT-DETERMINABLE": "nd", "NOT-APPLICABLE": "na"}

_CSS = """\
:root { --bg: #ffffff; --fg: #1f2933; --muted: #6b7280; --border: #e5e7eb;
        --zebra: #f9fafb; --code-bg: #f3f4f6; --callout-bg: #fffbeb;
        --callout-border: #d97706; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #111827; --fg: #e5e7eb; --muted: #9ca3af; --border: #374151;
          --zebra: #1f2937; --code-bg: #1f2937; --callout-bg: #2a2313;
          --callout-border: #b45309; }
}
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
       Helvetica, Arial, sans-serif; background: var(--bg); color: var(--fg);
       max-width: 60rem; margin: 0 auto; padding: 2.5rem 1.5rem 3rem;
       line-height: 1.6; }
h1 { font-size: 1.6rem; margin: 0 0 0.5rem; }
h2 { font-size: 1.2rem; margin: 2.5rem 0 0.75rem;
     border-bottom: 1px solid var(--border); padding-bottom: 0.35rem; }
.meta { color: var(--muted); font-size: 0.9rem; margin: 0 0 1.5rem; }
code { background: var(--code-bg); padding: 0.1rem 0.35rem; border-radius: 4px;
       font-size: 0.88em; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0;
        font-size: 0.92rem; }
th, td { border: 1px solid var(--border); padding: 0.45rem 0.7rem;
         text-align: left; vertical-align: top; }
th { background: var(--zebra); }
tbody tr:nth-child(even) { background: var(--zebra); }
ul { padding-left: 1.4rem; }
li { margin: 0.3rem 0; }
.badge { display: inline-block; padding: 0.1rem 0.6rem; border-radius: 999px;
         font-size: 0.78rem; font-weight: 600; color: #ffffff;
         vertical-align: middle; }
.badge.pass { background: #15803d; }
.badge.fail { background: #b91c1c; }
.badge.nd { background: #b45309; }
.badge.na { background: #6b7280; }
.callout { background: var(--callout-bg);
           border-left: 4px solid var(--callout-border);
           padding: 0.9rem 1.1rem; border-radius: 0 6px 6px 0;
           margin: 1.5rem 0; }
footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--border);
         color: var(--muted); font-size: 0.9rem; }
footer a { color: inherit; }
"""


def _badge(verdict: str) -> str:
    return (f'<span class="badge {_BADGE_CLASS.get(verdict, "na")}">'
            f"{html.escape(verdict)}</span>")


def render_html(root: str, profile: str, findings: list[Finding], sources: list[str],
                notices: list[NoticeResult], languages: LanguageResult,
                isms: IsmsResult | None = None,
                generated_at: str | None = None) -> str:
    """Same pack as render(), as a self-contained HTML document (no JS, no
    external assets) suitable for sending to lawyers/auditors."""
    e = html.escape
    ts = generated_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Compliance Evidence Pack — {e(root)}</title>",
        f"<style>\n{_CSS}</style>",
        "</head>",
        "<body>",
        f"<h1>Compliance Evidence Pack — <code>{e(root)}</code></h1>",
        f'<p class="meta">Profile: <strong>{e(profile.upper())}</strong> · '
        f"Generated: {e(ts)} · Tool: privcheck v{e(__version__)}</p>",
        f'<div class="callout">{_HTML_DISCLAIMER}</div>',
        "<h2>Check 1 — Personal-Data Inventory (INVENTORY)</h2>",
    ]
    if findings:
        out += ["<table>", "<thead><tr><th>Location</th><th>Field</th>"
                "<th>Category</th><th>Source</th></tr></thead>", "<tbody>"]
        out += [f"<tr><td><code>{e(f.file)}:{f.line}</code></td>"
                f"<td><code>{e(f.field)}</code></td>"
                f"<td>{e(f.category)}</td><td>{e(f.source)}</td></tr>"
                for f in findings]
        out += ["</tbody>", "</table>"]
        by_cat = collections.Counter(f.category for f in findings)
        out.append(f"<p>{len(findings)} personal-data field(s) detected across "
                   f"{len({f.file for f in findings})} file(s). "
                   f"Scanned sources present: {e(', '.join(sources))}.<br>"
                   "By category: "
                   + e(", ".join(f"{c} ({n})" for c, n in sorted(by_cat.items()))) + ".</p>")
        if "health-biometric" in by_cat:
            out.append("<p>Note: GDPR Art. 9 treats health and biometric data as "
                       "special-category data requiring an explicit legal basis.</p>")
    elif sources:
        out.append(f"<p>No personal-data fields detected in the supported sources "
                   f"present ({e(', '.join(sources))}).</p>")
    else:
        out.append(f'<p>{_badge("NOT-DETERMINABLE")} — none of the supported sources '
                   "(Prisma, TypeORM entities, SQL migrations, OpenAPI specs) were "
                   "found. Other stacks are out of scope for v0.</p>")
    nd_bucket: list[str] = []
    if not sources:
        nd_bucket.append("Check 1: no supported data-model sources found in this codebase.")

    out += [f"<h2>Check 2 — Consent-Notice Itemization ({e(profile.upper())} rubric)</h2>",
            "<ul>"]
    for n in notices:
        item = f"<code>{e(n.file)}</code> — {_badge(n.verdict)}"
        subs = []
        if n.missing_elements:
            subs.append(f"<li>Missing: {e('; '.join(n.missing_elements))}</li>")
        if n.rationale:
            subs.append(f"<li>{e(n.rationale)}</li>")
        if subs:
            item += "<ul>" + "".join(subs) + "</ul>"
        out.append(f"<li>{item}</li>")
        if n.verdict == "NOT-DETERMINABLE":
            nd_bucket.append(f"Check 2 ({n.file}): {n.rationale}")
    out.append("</ul>")

    out += ["<h2>Check 3 — Notice-Language Coverage (DPDPA §5(3), Eighth Schedule)</h2>",
            f"<p>{_badge(languages.verdict)}</p>", "<ul>"]
    if languages.evidence:
        out.append("<li>Locale directories: "
                   + ", ".join(f"<code>{e(d)}</code>" for d in languages.evidence) + "</li>")
    if languages.present:
        out.append(f"<li>Present ({len(languages.present)}/{len(REQUIRED)}): "
                   + e(", ".join(languages.present)) + "</li>")
    if languages.missing:
        out.append("<li>Missing: " + e(", ".join(
            f"{c} ({REQUIRED[c]})" for c in languages.missing)) + "</li>")
    if languages.note:
        out.append(f"<li>{e(languages.note)}</li>")
    out.append("</ul>")
    if languages.verdict == "NOT-DETERMINABLE":
        nd_bucket.append(f"Check 3: {languages.note}")

    if isms is not None:
        out.append("<h2>Check 4 — Security-Control Evidence (ISO/IEC 27001:2022 Annex A)</h2>")
        if isms.findings:
            out += ["<table>", "<thead><tr><th>Location</th><th>Issue</th>"
                    "<th>Annex A control</th><th>Evidence</th></tr></thead>", "<tbody>"]
            out += [f"<tr><td><code>{e(f.file)}:{f.line}</code></td>"
                    f"<td>{e(f.issue)}</td><td>{e(f.control)}</td>"
                    f"<td><code>{e(f.evidence)}</code></td></tr>"
                    for f in isms.findings]
            out += ["</tbody>", "</table>"]
            out.append(f"<p>{len(isms.findings)} control-deviation finding(s) across "
                       f"{len({f.file for f in isms.findings})} file(s); "
                       f"{isms.files_scanned} source file(s) scanned. "
                       "Secret values are redacted.</p>")
        elif isms.files_scanned:
            out.append(f"<p>No control-deviation patterns detected in {isms.files_scanned} "
                       "scanned source file(s).</p>")
        else:
            out.append(f'<p>{_badge("NOT-DETERMINABLE")} — no scannable source files found.</p>')
        out.append("<ul><li>ISMS conformity is organizational (policies, processes, "
                   "audits) and cannot be determined from code. This check reports "
                   "code-level control deviations only; absence of findings is not "
                   "conformity.</li></ul>")
        nd_bucket.append("Check 4: ISMS conformity beyond code-level control deviations "
                         "(policies, processes, audits) is not determinable from code.")

    out += ["<h2>Not Determinable From Code</h2>", "<ul>"]
    out += [f"<li>{e(item)}</li>" for item in nd_bucket] if nd_bucket else \
           ["<li>Nothing — all checks produced findings or verdicts.</li>"]
    out += ["</ul>",
            '<footer>Generated by <a href="https://github.com/cdmx-in/privcheck">'
            "privcheck</a>.</footer>",
            "</body>", "</html>", ""]
    return "\n".join(out)


def payload(pack: str, findings: list[Finding], notices: list[NoticeResult],
            languages: LanguageResult, isms: IsmsResult) -> dict:
    """Structured form of the pack — shared by the MCP server and --format json."""
    return {
        "pack_markdown": pack,
        "inventory": [vars(f) for f in findings],
        "notice_results": [vars(n) for n in notices],
        "language_result": vars(languages),
        "isms_findings": [vars(f) for f in isms.findings],
    }
