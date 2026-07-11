"""Smallest checks that fail if the scanners break. Run: python -m pytest -q"""
import textwrap
from pathlib import Path

from . import languages, notice, pii, report


def _write(tmp: Path, rel: str, text: str) -> Path:
    p = tmp / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


def test_classify_tokens():
    assert pii.classify("email") == "contact"
    assert pii.classify("userEmail") == "contact"
    assert pii.classify("aadhaar_number") == "government-id"
    assert pii.classify("panNumber") == "government-id"
    assert pii.classify("firstName") == "identity"
    assert pii.classify("date_of_birth") == "demographics"
    assert pii.classify("ipAddress") == "network-identifier"
    # non-PII must not flag
    assert pii.classify("company") is None       # contains "pan" as substring only
    assert pii.classify("name") is None          # bare name is too noisy
    assert pii.classify("package") is None
    assert pii.classify("frying_pan_count") is None  # "pan" not alone


def test_scan_prisma_sql_openapi_typeorm(tmp_path):
    _write(tmp_path, "prisma/schema.prisma", """\
        model User {
          id    Int    @id
          email String @unique
          bio   String
        }
    """)
    _write(tmp_path, "migrations/001_init.sql", """\
        CREATE TABLE users (
          id INT PRIMARY KEY,
          phone_number VARCHAR(20),
          note TEXT
        );
        ALTER TABLE users ADD COLUMN aadhaar_no VARCHAR(12);
    """)
    _write(tmp_path, "openapi.yaml", """\
        openapi: 3.0.0
        components:
          schemas:
            User:
              properties:
                email:
                  type: string
                nickname:
                  type: string
    """)
    _write(tmp_path, "src/user.entity.ts", """\
        @Entity()
        export class User {
          @Column()
          fullName: string;
          @Column()
          score: number;
        }
    """)
    findings, sources = pii.scan(tmp_path)
    got = {(f.field, f.source) for f in findings}
    assert ("email", "prisma") in got
    assert ("phone_number", "sql") in got
    assert ("aadhaar_no", "sql") in got
    assert ("email", "openapi") in got
    assert ("fullName", "typeorm") in got
    assert not any(f.field in ("bio", "note", "nickname", "score") for f in findings)
    assert sources == ["openapi", "prisma", "sql", "typeorm"]
    assert all(f.line > 0 and f.file for f in findings)


def test_language_check(tmp_path):
    loc = tmp_path / "locales"
    loc.mkdir()
    for code in ("en", "hi", "ta"):
        (loc / f"{code}.json").write_text("{}")
    r = languages.check(tmp_path, "dpdpa")
    assert r.verdict == "FAIL"
    assert r.present == ["en", "hi", "ta"]
    assert "bn" in r.missing and len(r.missing) == 20
    # full coverage -> PASS
    for code in languages.REQUIRED:
        (loc / f"{code}.json").write_text("{}")
    assert languages.check(tmp_path, "dpdpa").verdict == "PASS"
    # no locales at all -> NOT-DETERMINABLE
    assert languages.check(tmp_path / "locales", "dpdpa").verdict == "NOT-DETERMINABLE"
    # gdpr profile -> NOT-APPLICABLE
    assert languages.check(tmp_path, "gdpr").verdict == "NOT-APPLICABLE"


def test_notice_degrades_to_not_determinable(tmp_path):
    assert notice.check([], tmp_path, "dpdpa")[0].verdict == "NOT-DETERMINABLE"
    t = _write(tmp_path, "signup.html", "<p>consent</p>")
    r = notice.check([t], tmp_path, "dpdpa", local_only=True)
    assert r[0].verdict == "NOT-DETERMINABLE" and r[0].file == "signup.html"


def test_report_renders(tmp_path):
    findings = [pii.Finding("a.prisma", 3, "email", "contact", "prisma")]
    langs = languages.LanguageResult("FAIL", present=["en"], missing=["hi"], evidence=["locales"])
    notices = notice.check([], tmp_path, "dpdpa")
    pack = report.render("/repo", "dpdpa", findings, ["prisma"], notices, langs)
    assert "`a.prisma:3`" in pack
    assert "NOT-DETERMINABLE" in pack
    assert "not legal advice" in pack
    assert "hi (Hindi)" in pack
