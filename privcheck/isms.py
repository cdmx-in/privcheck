"""Check 4 — security-control evidence vs ISO/IEC 27001:2022 Annex A.

An ISMS is an organizational system; conformity cannot be read from code.
This check therefore emits EVIDENCE of code-level control deviations only —
hardcoded secrets, weak cryptography, disabled TLS verification, committed
env files, debug config — each pinned to file:line and mapped to the Annex A
control it touches. No findings != conformity, and the report says so.

Detection is regex over source lines — deterministic and citable.
Secret VALUES are never reproduced in the findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .pii import read_text, walk_files

SOURCE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".cs",
    ".kt", ".swift", ".c", ".cpp", ".h", ".scala", ".sh", ".ps1",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties",
}
# lockfiles/minified are full of integrity hashes ("sha1-...") — not evidence
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
              "cargo.lock", "go.sum", "composer.lock"}
_ENV_OK = re.compile(r"(?i)\.env\.(example|sample|template|dist)$")

# secret-named identifier assigned a string literal of 8+ chars
_SECRET = re.compile(
    r"""(?ix)\b(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|secret
        |passwd|password|auth[_-]?token|access[_-]?token|private[_-]?key)\b
        \s*[:=]\s*["']([^"']{8,})["']""")
_PLACEHOLDER = re.compile(
    r"(?i)^(x{4,}|\*+|\.+|change|example|placeholder|your|dummy|sample|test|todo"
    r"|redacted|none|null|<|\$\{|\{\{|%)")

# (issue label, Annex A control, pattern, redact matched value?)
RULES: list[tuple[str, str, re.Pattern, bool]] = [
    ("hardcoded secret", "A.5.17 Authentication information", _SECRET, True),
    ("AWS access key ID", "A.5.17 Authentication information",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b"), True),
    # fixed-prefix vendor tokens (formats per gitleaks/vendor docs) — near-zero FP
    ("GitHub token", "A.5.17 Authentication information",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[0-9A-Za-z_]{82})\b"), True),
    ("GitLab personal access token", "A.5.17 Authentication information",
     re.compile(r"\bglpat-[0-9a-zA-Z_-]{20}"), True),
    ("Slack token", "A.5.17 Authentication information",
     re.compile(r"\bxox[baprse]-[0-9A-Za-z-]{10,}"), True),
    ("Stripe secret key", "A.5.17 Authentication information",
     re.compile(r"\b(?:sk|rk)_(?:live|test)_[a-zA-Z0-9]{10,}\b"), True),
    ("Google API key", "A.5.17 Authentication information",
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), True),
    ("OpenAI API key", "A.5.17 Authentication information",
     re.compile(r"\bsk-[A-Za-z0-9_-]*T3BlbkFJ[A-Za-z0-9_-]*"), True),  # T3BlbkFJ = b64("OpenAI")
    ("Anthropic API key", "A.5.17 Authentication information",
     re.compile(r"\bsk-ant-[a-zA-Z0-9_-]{20,}"), True),
    ("npm access token", "A.5.17 Authentication information",
     re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), True),
    ("private key material", "A.5.17 Authentication information",
     re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), False),
    ("weak hash (MD5/SHA-1)", "A.8.24 Use of cryptography",
     re.compile(r"""(?ix)(hashlib\.(md5|sha1)\b
                    |createHash\(\s*["'](md5|sha1)["']
                    |MessageDigest\.getInstance\(\s*["'](md5|sha-?1)
                    |Digest::(MD5|SHA1)\b)"""), False),
    ("ECB cipher mode", "A.8.24 Use of cryptography",
     re.compile(r"""(MODE_ECB|["'/]ECB["'/])"""), False),
    ("TLS verification disabled", "A.8.21 Security of network services",
     re.compile(r"""(?ix)(verify\s*=\s*False
                    |rejectUnauthorized\s*:\s*false
                    |InsecureSkipVerify\s*[:=]\s*true
                    |NODE_TLS_REJECT_UNAUTHORIZED\W{0,3}0
                    |sslmode=disable
                    |SSL_VERIFYPEER\W{1,4}(false|0))"""), False),
    # env-var lookup falling back to a literal default secret (the classic
    # `process.env.JWT_SECRET || 'your-secret-key'`) — the placeholder filter
    # doesn't apply here: a placeholder USED as the runtime default is the bug
    ("default secret fallback", "A.5.17 Authentication information",
     re.compile(r"""(?ix)\benv(?:\.|\[["'])\w*(secret|token|key|passw)\w*(?:["'\]])?
                    \s*(?:\|\||\?\?)\s*["'][^"']{6,}["']"""), True),
]
_DEBUG_TRUE = re.compile(r"^\s*DEBUG\s*=\s*True\b")  # Django settings*.py only
# comment leaders — advice-like patterns (TLS/crypto/config) in comments are
# docs, not deviations; secrets stay flagged even in comments (commented-out
# creds are still a leak)
_COMMENT = re.compile(r"^\s*(#|//|--|\*|<!--|;)")
# generic secret-named assignments in test code are fixtures, not leaks;
# fixed-prefix vendor tokens still flag everywhere (a real key in a test IS a leak)
_TEST_PATH = re.compile(r"(?i)(^|/)(tests?|__tests__|fixtures)/|\.(test|spec)\.|(^|/)test_|_test\.")


@dataclass
class IsmsFinding:
    file: str      # path relative to scan root
    line: int      # 1-indexed
    issue: str
    control: str   # ISO/IEC 27001:2022 Annex A
    evidence: str  # excerpt, secrets redacted


@dataclass
class IsmsResult:
    findings: list[IsmsFinding] = field(default_factory=list)
    files_scanned: int = 0


def _excerpt(line: str, secrets: list[str]) -> str:
    text = line.strip()
    for value in sorted(secrets, key=len, reverse=True):
        text = text.replace(value, "…")  # never reproduce a secret value
    return text[:80].replace("|", "\\|").replace("`", "'")


def check(root: str | Path) -> IsmsResult:
    root = Path(root)
    result = IsmsResult()
    for p in walk_files(root):
        if p.stat().st_size > 1_000_000:
            continue  # ponytail: >1 MB is bundled/generated output, not evidence
        name = p.name.lower()
        rel = p.relative_to(root).as_posix()

        if name == ".env" or (name.startswith(".env.") and not _ENV_OK.search(name)):
            text = read_text(p)
            if "=" in text:
                result.findings.append(IsmsFinding(
                    rel, 1, "environment secrets file committed",
                    "A.5.17 Authentication information", f"non-empty {p.name} in repository"))
            result.files_scanned += 1
            continue

        if p.suffix.lower() not in SOURCE_EXTS or name in SKIP_NAMES or ".min." in name:
            continue
        result.files_scanned += 1
        is_settings = name.startswith("settings") and p.suffix == ".py"
        is_test = bool(_TEST_PATH.search(rel))
        for n, line in enumerate(read_text(p).splitlines(), 1):
            if "privcheck-ignore" in line:
                continue
            in_comment = bool(_COMMENT.match(line))
            hits: list[tuple[str, str]] = []
            secrets: list[str] = []  # every secret on the line is redacted in every finding
            for issue, control, rx, redact in RULES:
                if in_comment and not redact:
                    continue  # advice patterns in comments are docs, not code
                if issue == "hardcoded secret" and is_test:
                    continue  # test fixtures; vendor-token rules still apply
                if m := rx.search(line):
                    if issue == "hardcoded secret" and _PLACEHOLDER.match(m.group(2)):
                        continue
                    hits.append((issue, control))
                    if redact:
                        secrets.append(m.group(2) if issue == "hardcoded secret" else m.group(0))
            if is_settings and _DEBUG_TRUE.match(line):
                hits.append(("debug enabled in settings", "A.8.9 Configuration management"))
            for issue, control in hits:
                result.findings.append(IsmsFinding(rel, n, issue, control, _excerpt(line, secrets)))
    return result
