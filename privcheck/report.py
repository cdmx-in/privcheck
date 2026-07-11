"""Evidence-pack renderer — one markdown artifact, every claim cited.

Verdict taxonomy (per the design doc): Check 1 emits an INVENTORY (evidence,
not a judgment); Checks 2-3 emit PASS / FAIL / NOT-DETERMINABLE / NOT-APPLICABLE.
"""
from __future__ import annotations

import datetime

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
        f"Profile: **{profile.upper()}** · Generated: {ts} · Tool: privcheck v0.2.0",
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
        lines += ["", f"{len(findings)} personal-data field(s) detected across "
                      f"{len({f.file for f in findings})} file(s). "
                      f"Scanned sources present: {', '.join(sources)}."]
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
