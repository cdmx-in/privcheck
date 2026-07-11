"""Smallest checks that fail if the scanners break. Run: python -m pytest -q"""
import textwrap
from pathlib import Path

from . import isms, languages, notice, pii, report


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


def test_isms_check(tmp_path):
    _write(tmp_path, "app/config.py", """\
        password = "hunter2hunter2"
        db_password = os.environ["DB_PASSWORD"]
        api_key = "example-not-real"
    """)
    _write(tmp_path, "app/util.js", """\
        const h = crypto.createHash('md5');
        fetch(url, { rejectUnauthorized: false });
    """)
    _write(tmp_path, ".env", "SECRET=abc\n")
    _write(tmp_path, ".env.example", "SECRET=\n")
    _write(tmp_path, "settings.py", "DEBUG = True\n")
    r = isms.check(tmp_path)
    got = {(f.file, f.issue) for f in r.findings}
    assert ("app/config.py", "hardcoded secret") in got
    assert ("app/util.js", "weak hash (MD5/SHA-1)") in got
    assert ("app/util.js", "TLS verification disabled") in got
    assert (".env", "environment secrets file committed") in got
    assert ("settings.py", "debug enabled in settings") in got
    # placeholder value and env lookup must not flag; secret value never reproduced
    assert not any("example-not-real" in f.evidence for f in r.findings)
    assert not any("hunter2" in f.evidence for f in r.findings)
    assert not any(f.file == ".env.example" for f in r.findings)
    assert sum(1 for f in r.findings if f.file == "app/config.py") == 1
    assert all(f.control.startswith("A.") for f in r.findings)


def test_report_renders(tmp_path):
    findings = [pii.Finding("a.prisma", 3, "email", "contact", "prisma")]
    langs = languages.LanguageResult("FAIL", present=["en"], missing=["hi"], evidence=["locales"])
    notices = notice.check([], tmp_path, "dpdpa")
    controls = isms.IsmsResult(
        [isms.IsmsFinding("cfg.py", 7, "hardcoded secret",
                          "A.5.17 Authentication information", 'password = "…"')], 4)
    pack = report.render("/repo", "dpdpa", findings, ["prisma"], notices, langs, controls)
    assert "`a.prisma:3`" in pack
    assert "NOT-DETERMINABLE" in pack
    assert "not legal advice" in pack
    assert "hi (Hindi)" in pack
    assert "`cfg.py:7`" in pack
    assert "A.5.17" in pack
    assert "absence of findings is not conformity" in pack
