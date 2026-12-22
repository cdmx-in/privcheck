"""Check 3 — locale coverage vs the 22 Eighth Schedule languages + English.

DPDPA §5(3): the data principal must have the option to access the notice in
English or any language specified in the Eighth Schedule of the Constitution.
The strict reading is "all of them, data principal's choice" — this check is
deliberately conservative: PASS only on full coverage. Legal interpretation
varies; the report says so.

GDPR has no enumerated language list → NOT-APPLICABLE under --profile gdpr.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .pii import SKIP_DIRS

# Eighth Schedule languages, ISO 639 codes
EIGHTH_SCHEDULE = {
    "as": "Assamese", "bn": "Bengali", "brx": "Bodo", "doi": "Dogri",
    "gu": "Gujarati", "hi": "Hindi", "kn": "Kannada", "ks": "Kashmiri",
    "kok": "Konkani", "mai": "Maithili", "ml": "Malayalam", "mni": "Manipuri",
    "mr": "Marathi", "ne": "Nepali", "or": "Odia", "pa": "Punjabi",
    "sa": "Sanskrit", "sat": "Santali", "sd": "Sindhi", "ta": "Tamil",
    "te": "Telugu", "ur": "Urdu",
}
REQUIRED = {"en": "English", **EIGHTH_SCHEDULE}

_LOCALE_DIR_NAMES = {"locales", "locale", "i18n", "lang", "langs", "translations", "messages"}
_CODE = re.compile(r"^([a-z]{2,3})([_-][A-Za-z]{2,4})?$")


@dataclass
class LanguageResult:
    verdict: str                      # PASS | FAIL | NOT-DETERMINABLE | NOT-APPLICABLE
    present: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)  # locale dirs found (relative paths)
    note: str = ""


def _codes_in(dir_: Path) -> set[str]:
    codes = set()
    for child in dir_.iterdir():
        stem = child.name if child.is_dir() else child.stem
        if m := _CODE.match(stem):
            codes.add(m.group(1).lower())
    return codes


def check(root: str | Path, profile: str = "dpdpa") -> LanguageResult:
    if profile == "gdpr":
        return LanguageResult("NOT-APPLICABLE",
                              note="GDPR has no enumerated notice-language list.")
    root = Path(root)
    found: set[str] = set()
    evidence: list[str] = []
    # os.walk with pruning: skips node_modules etc. without descending, and only
    # directories *below* root are tested (root's own parents may be named "build")
    for dirpath, dirnames, _ in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for d in dirnames:
            if d.lower() in _LOCALE_DIR_NAMES:
                p = Path(dirpath) / d
                codes = _codes_in(p) & set(REQUIRED)
                if codes:
                    found |= codes
                    evidence.append(p.relative_to(root).as_posix())
    if not evidence:
        return LanguageResult("NOT-DETERMINABLE",
                              note="No locale/i18n directories found — notice-language "
                                   "coverage is not determinable from this codebase.")
    missing = sorted(set(REQUIRED) - found)
    return LanguageResult(
        "PASS" if not missing else "FAIL",
        present=sorted(found), missing=missing, evidence=sorted(evidence),
        note="Conservative reading of DPDPA §5(3): PASS requires English plus all 22 "
             "Eighth Schedule languages. Interpretations vary; treat FAIL as a coverage "
             "report, not legal advice.",
    )
