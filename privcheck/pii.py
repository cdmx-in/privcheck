"""Check 1 — personal-data INVENTORY from code, with file:line citations.

Supported stacks (see design doc): Prisma models, TypeORM entities, SQL
migrations, OpenAPI specs, Django models, SQLAlchemy models, Mongoose schemas,
and GraphQL SDL. Anything else is out of scope and simply produces no
findings — the report marks unsupported stacks NOT-DETERMINABLE.

This check emits an inventory, not a verdict: an inventory is evidence,
not a judgment. Detection is field-NAME based (deterministic, citable),
never value-based.
"""
from __future__ import annotations

import os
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
    "cvv": "financial", "ifsc": "financial", "upi": "financial", "iban": "financial",
    "msisdn": "contact", "imei": "network-identifier",
    "nationality": "demographics", "marital": "demographics",
    "religion": "demographics", "caste": "demographics",
    "avatar": "identity", "password": "credential",
}
# pairs that flag only in combination (avoids "pan" in "company", bare "name")
PAIR_CATEGORIES = {
    ("first", "name"): "identity", ("last", "name"): "identity",
    ("full", "name"): "identity", ("user", "name"): "identity",
    ("date", "birth"): "demographics", ("driving", "licence"): "government-id",
    ("driving", "license"): "government-id", ("voter", "id"): "government-id",
    ("pan", "number"): "government-id", ("pan", "no"): "government-id",
    ("ip", "address"): "network-identifier",
    ("bank", "account"): "financial", ("credit", "card"): "financial",
    ("card", "number"): "financial", ("blood", "group"): "health-biometric",
    ("national", "id"): "government-id", ("mac", "address"): "network-identifier",
    ("user", "agent"): "network-identifier",
    ("google", "id"): "identity", ("facebook", "id"): "identity",
    ("github", "id"): "identity", ("oauth", "id"): "identity",
}

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", "coverage"}


SUPPORTED = ("Prisma, TypeORM entities, SQL migrations, OpenAPI specs, Django models, "
             "SQLAlchemy models, Mongoose schemas, GraphQL SDL")


def walk_files(root: Path):
    # ponytail: os.walk with dirnames pruning so SKIP_DIRS are never descended
    # into — rglob-then-filter still walks all of node_modules.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)  # stable report order
        for f in sorted(filenames):
            p = Path(dirpath) / f
            # regular files only: a broken symlink would crash the scan, a FIFO
            # would hang it, and a link pointing outside root is not this repo
            if p.is_file() and not p.is_symlink():
                yield p


def read_text(p: Path) -> str:
    """UTF-8 (not the Windows locale codec); unreadable files scan as empty."""
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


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
    source: str    # prisma | typeorm | sql | openapi | django | sqlalchemy | mongoose | graphql


# one line-pattern per supported source: captures the declared field/column name
_PRISMA_FIELD = re.compile(r"^\s*(\w+)\s+\w")                       # inside model blocks
_SQL_COLUMN = re.compile(r'^\s*[`"\[]?(\w+)[`"\]]?\s+\w+', re.I)     # inside CREATE/ALTER
_SQL_ADD = re.compile(r'ADD\s+COLUMN\s+[`"\[]?(\w+)[`"\]]?', re.I)
_OPENAPI_PROP = re.compile(r'^\s*"?([A-Za-z_][\w-]*)"?\s*:')         # yaml/json property key
_TS_PROP = re.compile(r"^\s*(?:readonly\s+)?(\w+)[?!]?\s*:\s*\w")    # TypeORM entity property
_DJANGO_FIELD = re.compile(r"^\s*(\w+)\s*=\s*models\.\w+Field\(")    # email = models.CharField(
_SQLA_ATTR = re.compile(r"^\s*(\w+)\s*(?::\s*Mapped\[|=\s*(?:mapped_column|Column)\()")
_GQL_FIELD = re.compile(r"^\s*(\w+)\s*(?:\([^)]*\))?\s*:")           # inside type/input/interface


def _scan_prisma(path: Path, rel: str, out: list[Finding]):
    in_model = False
    for n, line in enumerate(read_text(path).splitlines(), 1):
        if "privcheck-ignore" in line:
            continue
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
    for n, line in enumerate(read_text(path).splitlines(), 1):
        if "privcheck-ignore" in line:
            continue
        upper = line.upper()
        if "CREATE TABLE" in upper:
            # balanced single-line CREATE TABLE (...); never enters create mode
            if "(" not in line or line.count("(") > line.count(")"):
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
    text = read_text(path)
    if "openapi" not in text[:2000] and "swagger" not in text[:2000]:
        return
    for n, line in enumerate(text.splitlines(), 1):
        if "privcheck-ignore" in line:
            continue
        if m := _OPENAPI_PROP.match(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "openapi"))


def _scan_typeorm(path: Path, rel: str, out: list[Finding]):
    text = read_text(path)
    if "@Entity(" not in text:
        return
    for n, line in enumerate(text.splitlines(), 1):
        if "privcheck-ignore" in line:
            continue
        if m := _TS_PROP.match(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "typeorm"))


def _scan_django(text: str, rel: str, out: list[Finding], seen: set[int]):
    for n, line in enumerate(text.splitlines(), 1):
        if "privcheck-ignore" in line:
            continue
        if m := _DJANGO_FIELD.match(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "django"))
                seen.add(n)


def _scan_sqlalchemy(text: str, rel: str, out: list[Finding], seen: set[int]):
    for n, line in enumerate(text.splitlines(), 1):
        if n in seen or "privcheck-ignore" in line:
            continue
        if m := _SQLA_ATTR.match(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "sqlalchemy"))


def _scan_mongoose(text: str, rel: str, out: list[Finding]):
    # ponytail: reuses the OpenAPI key regex on the whole file — keys outside
    # the schema literal can match; acceptable, same tradeoff as the OpenAPI
    # scanner once the "new Schema(" sniff has passed.
    for n, line in enumerate(text.splitlines(), 1):
        if "privcheck-ignore" in line:
            continue
        if m := _OPENAPI_PROP.match(line):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "mongoose"))


def _scan_graphql(path: Path, rel: str, out: list[Finding]):
    in_type = False
    for n, line in enumerate(read_text(path).splitlines(), 1):
        if "privcheck-ignore" in line:
            continue
        stripped = line.strip()
        if stripped.endswith("{") and stripped.split()[0] in ("type", "input", "interface"):
            in_type = True
            continue
        if stripped == "}":
            in_type = False
            continue
        if in_type and (m := _GQL_FIELD.match(line)):
            if cat := classify(m.group(1)):
                out.append(Finding(rel, n, m.group(1), cat, "graphql"))


def scan(root: str | Path) -> tuple[list[Finding], list[str]]:
    """Return (findings, sources_seen). sources_seen tells the report which
    supported stacks were actually present, so absence of findings can be
    distinguished from absence of scannable files."""
    root = Path(root)
    findings: list[Finding] = []
    sources: set[str] = set()
    for p in walk_files(root):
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
        elif p.suffix == ".py":
            text = read_text(p)
            seen: set[int] = set()  # django wins on lines both scanners match
            if "models.Model" in text:
                sources.add("django"); _scan_django(text, rel, findings, seen)
            if "Column(" in text or "Mapped[" in text:
                sources.add("sqlalchemy"); _scan_sqlalchemy(text, rel, findings, seen)
        elif p.suffix in (".js", ".ts"):
            text = read_text(p)
            if "new Schema(" in text or "new mongoose.Schema(" in text:
                sources.add("mongoose"); _scan_mongoose(text, rel, findings)
        elif p.suffix in (".graphql", ".gql"):
            sources.add("graphql"); _scan_graphql(p, rel, findings)
    return findings, sorted(sources)
