"""Check 2 — consent-notice itemization, LLM-classified with the template cited.

v0 does not auto-discover templates: the caller passes explicit paths/globs
(--consent-templates). No paths, --local-only, missing SDK, or missing
credentials all degrade to NOT-DETERMINABLE — never to a guess.

Sends template text to the Anthropic API (the caller is warned by the CLI).
Requires `pip install privcheck[llm]` and Anthropic credentials
(ANTHROPIC_API_KEY or an `ant auth login` profile).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .pii import read_text

MODEL = os.environ.get("PRIVCHECK_MODEL", "claude-opus-4-8")
MAX_TEMPLATE_CHARS = 60_000  # per template; larger files are truncated with a note

RUBRICS = {
    "dpdpa": (
        "India DPDP Rules 2025, Rule 3 (notice for consent). A compliant notice must, "
        "in itself: (a) give an itemized description of the personal data to be "
        "collected; (b) give an itemized description of the specific purposes of "
        "processing and the goods/services enabled; (c) provide the means to withdraw "
        "consent as easily as it was given, exercise data-principal rights, and "
        "complain to the Data Protection Board of India."
    ),
    "gdpr": (
        "GDPR Articles 12-13 (information to be provided). A compliant notice must "
        "state: controller identity and contact, purposes and legal basis for each "
        "processing activity, recipients or categories of recipients, retention "
        "period or criteria, and the data subject's rights (access, rectification, "
        "erasure, complaint to a supervisory authority)."
    ),
}

SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL", "NOT-DETERMINABLE"]},
        "missing_elements": {"type": "array", "items": {"type": "string"}},
        "rationale": {"type": "string"},
    },
    "required": ["verdict", "missing_elements", "rationale"],
    "additionalProperties": False,
}


@dataclass
class NoticeResult:
    file: str
    verdict: str
    missing_elements: list[str] = field(default_factory=list)
    rationale: str = ""


def find_templates(root: Path, pattern: str) -> list[Path]:
    """Files matching `pattern` under root. Anything that resolves outside root
    (``../x``, symlinks) is dropped: matched files are sent to the Anthropic API."""
    base = root.resolve()
    try:
        return sorted(p for p in base.glob(pattern)
                      if p.is_file() and p.resolve().is_relative_to(base))
    except (NotImplementedError, ValueError):  # absolute or empty pattern
        return []


def _classify_text(client, text: str, profile: str) -> dict:
    prompt = (
        "You are classifying a consent/privacy notice template against a legal rubric. "
        "Be conservative: if the text is not actually a consent or privacy notice "
        "(e.g. unrelated page template, code without user-facing copy), or you cannot "
        "decide from the text alone, return NOT-DETERMINABLE. FAIL only when the text "
        "IS a notice and a rubric element is clearly absent. Report findings, not "
        "legal advice.\n\n"
        f"RUBRIC: {RUBRICS[profile]}\n\n"
        "TEMPLATE (may contain markup; judge the user-facing copy):\n"
        "<template>\n" + text + "\n</template>"
    )
    response = client.messages.create(
        model=MODEL,
        max_tokens=2048,
        thinking={"type": "adaptive"},
        output_config={"format": {"type": "json_schema", "schema": SCHEMA}},
        messages=[{"role": "user", "content": prompt}],
    )
    if response.stop_reason == "refusal":
        return {"verdict": "NOT-DETERMINABLE", "missing_elements": [],
                "rationale": "Model declined to classify this template."}
    out = next(b.text for b in response.content if b.type == "text")
    return json.loads(out)


def check(template_paths: list[Path], root: Path, profile: str,
          local_only: bool = False) -> list[NoticeResult]:
    def nd(reason: str) -> list[NoticeResult]:
        return [NoticeResult(p.relative_to(root).as_posix() if p.is_absolute() else str(p),
                             "NOT-DETERMINABLE", rationale=reason) for p in template_paths] \
            or [NoticeResult("(none)", "NOT-DETERMINABLE", rationale=reason)]

    if not template_paths:
        return nd("No consent templates supplied — pass --consent-templates <glob>.")
    if local_only:
        return nd("--local-only: template text was not sent for classification.")
    try:
        import anthropic
    except ImportError:
        return nd("anthropic SDK not installed — pip install privcheck[llm].")
    try:
        client = anthropic.Anthropic()
    except Exception as e:
        return nd(f"Anthropic client unavailable: {e}")

    results = []
    for p in template_paths:
        rel = p.relative_to(root).as_posix() if p.is_absolute() else str(p)
        try:
            text = read_text(p)[:MAX_TEMPLATE_CHARS]
            data = _classify_text(client, text, profile)
            results.append(NoticeResult(rel, data["verdict"],
                                        data.get("missing_elements", []),
                                        data.get("rationale", "")))
        except Exception as e:
            results.append(NoticeResult(rel, "NOT-DETERMINABLE",
                                        rationale=f"classification failed: {e}"))
    return results
