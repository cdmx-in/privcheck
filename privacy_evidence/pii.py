"""Check 1 — personal-data INVENTORY from code, with file:line citations.

v0 is pinned to one stack (see design doc): Prisma models, TypeORM entities,
SQL migrations, and OpenAPI specs. Anything else is out of scope and simply
produces no findings — the report marks unsupported stacks NOT-DETERMINABLE.

This check emits an inventory, not a verdict: an inventory is evidence,
not a judgment. Detection is field-NAME based (deterministic, citable),
never value-based.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# ponytail: token->category map, not NLP. Field names are split on snake_case
# and camelCase; a field is PII when its token set hits one of these.
# Single-token "name" is deliberately absent (too noisy); name is only flagged
# via the pair rules below.
TOKEN_CATEGORIES = {
    "email": "contact", "phone": "contact", "mobile": "contact", "telephone": "contact",
    "aadhaar": "government-id", "aadhar": "government-id", "pan": "government-id",
    "passport": "government-id", "ssn": "government-id", "voterid": "government-id",
    "dob": "demographics", "birth": "demographics", "birthdate": "demographics",
    "gender": "demographics", "age": "demographics",
    "address": "location", "pincode": "location", "zipcode": "location",
    "postcode": "location", "latitude": "location", "longitude": "location",
    "ip": "network-identifier",
}
# pairs that flag only in combination (avoids "pan" in "company", bare "name")
PAIR_CATEGORIES = {
    ("first", "name"): "identity", ("last", "name"): "identity",
    ("full", "name"): "identity", ("user", "name"): "identity",
    ("date", "birth"): "demographics", ("driving", "licence"): "government-id",
    ("driving", "license"): "government-id", ("voter", "id"): "government-id",
    ("pan", "number"): "government-id", ("pan", "no"): "government-id",
    ("ip", "address"): "network-identifier",
}

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", "coverage"}


def _tokens(identifier: str) -> list[str]:
    return [t for t in _CAMEL.sub("_", identifier).lower().replace("-", "_").split("_") if t]


def classify(identifier: str) -> str | None:
    """Return a PII category for a field/column name, or None."""
    toks = _tokens(identifier)
    tokset = set(toks)
    for pair, cat in PAIR_CATEGORIES.items():
        if pair[0] in tokset and pair[1] in tokset:
            return cat
    for tok in toks:
        if tok in TOKEN_CATEGORIES:
            # bare "pan"/"ip"/"age" only when it's the whole name or paired above
            if tok in ("pan", "ip", "age") and len(toks) > 1:
                continue
            return TOKEN_CATEGORIES[tok]
    return None


@dataclass
class Finding:
    file: str      # path relative to scan root
    line: int      # 1-indexed
    field: str
    category: str
    source: str    # prisma | typeorm | sql | openapi


# one line-pattern per supported source: captures the declared field/column name
_PRISMA_FIELD = re.compile(r"^\s*(\w+)\s+\w")                       # inside model blocks
_SQL_COLUMN = re.compile(r'^\s*[`"\[]?(\w+)[`"\]]?\s+\w+', re.I)     # inside CREATE/ALTER
_SQL_ADD = re.compile(r'ADD\s+COLUMN\s+[`"\[]?(\w+)[`"\]]?', re.I)
_OPENAPI_PROP = re.compile(r'^\s*"?([A-Za-z_][\w-]*)"?\s*:')         # yaml/json property key
_TS_PROP = re.compile(r"^\s*(?:readonly\s+)?(\w+)[?!]?\s*:\s*\w")    # TypeORM entity property


def _iter_files(root: Path):
    for p in root.rglob("*"):
        if p.is_file() and not any(part in SKIP_DIRS for part in p.parts):
            yield p


def _scan_prisma(path: Path, rel: str, out: list[Finding]):
    in_model = False
    for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("model ") and stripped.endswith("{"):
            in_model = True
            continue
        if stripped == "}":
            in_model = False
            continue
        if in_model and (m := _PRISMA_FIELD.match(line)):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "prisma"))


def _scan_sql(path: Path, rel: str, out: list[Finding]):
    in_create = False
    for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        upper = line.upper()
        if "CREATE TABLE" in upper:
            in_create = True
        if m := _SQL_ADD.search(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "sql"))
            continue
        if in_create:
            if ")" in line and "(" not in line:
                in_create = False
                continue
            if (m := _SQL_COLUMN.match(line)) and m.group(1).upper() not in (
                "CREATE", "PRIMARY", "FOREIGN", "CONSTRAINT", "UNIQUE", "INDEX", "KEY", "CHECK"
            ):
                if cat := classify(m.group(1)):
                    out.append(Finding(rel, n, m.group(1), cat, "sql"))


def _scan_openapi(path: Path, rel: str, out: list[Finding]):
    # ponytail: line-scan for property keys instead of parsing YAML (stdlib has
    # no YAML parser). Over-matches non-schema keys in theory; PII-shaped names
    # outside `properties:` are rare enough in spec files.
    text = path.read_text(errors="replace")
    if "openapi" not in text[:2000] and "swagger" not in text[:2000]:
        return
    for n, line in enumerate(text.splitlines(), 1):
        if m := _OPENAPI_PROP.match(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "openapi"))


def _scan_typeorm(path: Path, rel: str, out: list[Finding]):
    text = path.read_text(errors="replace")
    if "@Entity(" not in text:
        return
    for n, line in enumerate(text.splitlines(), 1):
        if m := _TS_PROP.match(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "typeorm"))


def scan(root: str | Path) -> tuple[list[Finding], list[str]]:
    """Return (findings, sources_seen). sources_seen tells the report which
    supported stacks were actually present, so absence of findings can be
    distinguished from absence of scannable files."""
    root = Path(root)
    findings: list[Finding] = []
    sources: set[str] = set()
    for p in _iter_files(root):
        rel = p.relative_to(root).as_posix()
        if p.suffix == ".prisma":
            sources.add("prisma"); _scan_prisma(p, rel, findings)
        elif p.suffix == ".sql":
            sources.add("sql"); _scan_sql(p, rel, findings)
        elif p.suffix in (".yaml", ".yml", ".json") and p.name.lower() in (
            "openapi.json", "openapi.yaml", "openapi.yml", "swagger.json", "swagger.yaml", "swagger.yml",
        ):
            sources.add("openapi"); _scan_openapi(p, rel, findings)
        elif p.suffix == ".ts" and ".entity." in p.name.lower():
            sources.add("typeorm"); _scan_typeorm(p, rel, findings)
    return findings, sorted(sources)
