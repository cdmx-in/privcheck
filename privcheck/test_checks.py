"""Smallest checks that fail if the scanners break. Run: python -m pytest -q"""
import json
import textwrap
from pathlib import Path

from . import cli, isms, languages, notice, pii, report, server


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
    assert pii.classify("ifsc_code") == "financial"
    assert pii.classify("creditCardNumber") == "financial"
    assert pii.classify("blood_group") == "health-biometric"
    assert pii.classify("maritalStatus") == "demographics"
    assert pii.classify("avatarUrl") == "identity"
    assert pii.classify("googleId") == "identity"
    assert pii.classify("userAgent") == "network-identifier"
    assert pii.classify("password") == "credential"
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


def test_scan_new_stacks(tmp_path):
    _write(tmp_path, "app/models.py", """\
        class User(models.Model):
            email = models.EmailField()
            bio = models.TextField()
    """)
    _write(tmp_path, "db/orm.py", """\
        class User(Base):
            phone = Column(String)
    """)
    _write(tmp_path, "src/user.js", """\
        const userSchema = new Schema({
          aadhaar: { type: String },
          note: String,
        });
    """)
    _write(tmp_path, "schema.graphql", """\
        type User {
          email: String!
          score: Int
        }
    """)
    findings, sources = pii.scan(tmp_path)
    got = {(f.field, f.source) for f in findings}
    assert ("email", "django") in got
    assert ("phone", "sqlalchemy") in got
    assert ("aadhaar", "mongoose") in got
    assert ("email", "graphql") in got
    assert not any(f.field in ("bio", "note", "score") for f in findings)
    assert {"django", "graphql", "mongoose", "sqlalchemy"} <= set(sources)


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
    _write(tmp_path, "app/deploy.sh", 'curl -H "Authorization: token ghp_' + "a" * 36 + '"\n')
    _write(tmp_path, ".env", "SECRET=abc\n")
    _write(tmp_path, ".env.example", "SECRET=\n")
    _write(tmp_path, "settings.py", "DEBUG = True\n")
    r = isms.check(tmp_path)
    got = {(f.file, f.issue) for f in r.findings}
    assert ("app/config.py", "hardcoded secret") in got
    assert ("app/util.js", "weak hash (MD5/SHA-1)") in got
    assert ("app/util.js", "TLS verification disabled") in got
    assert (".env", "environment secrets file committed") in got
    assert ("app/deploy.sh", "GitHub token") in got
    assert not any("ghp_" in f.evidence for f in r.findings)  # token value redacted
    assert ("settings.py", "debug enabled in settings") in got
    # placeholder value and env lookup must not flag; secret value never reproduced
    assert not any("example-not-real" in f.evidence for f in r.findings)
    assert not any("hunter2" in f.evidence for f in r.findings)
    assert not any(f.file == ".env.example" for f in r.findings)
    assert sum(1 for f in r.findings if f.file == "app/config.py") == 1
    assert all(f.control.startswith("A.") for f in r.findings)


def test_isms_precision(tmp_path):
    # advice patterns in comments are docs, not deviations
    _write(tmp_path, "docker-compose.yml", "# do NOT use NODE_TLS_REJECT_UNAUTHORIZED=0\n")
    # generic secrets in test files are fixtures; vendor tokens still flag there
    _write(tmp_path, "src/auth.test.ts", textwrap.dedent("""\
        const password = "P@ssw0rd@123";
        const key = "AIza""" + "A" * 35 + '";\n'))
    # env fallback to a literal default secret is the bug, placeholder or not
    _write(tmp_path, "src/config.js",
           "const secret = process.env.JWT_SECRET || 'your-secret-key';\n")
    got = {(f.file, f.issue) for f in isms.check(tmp_path).findings}
    assert ("docker-compose.yml", "TLS verification disabled") not in got
    assert ("src/auth.test.ts", "hardcoded secret") not in got
    assert ("src/auth.test.ts", "Google API key") in got
    assert ("src/config.js", "default secret fallback") in got


def test_sql_single_line_create_does_not_leak(tmp_path):
    _write(tmp_path, "m.sql", """\
        CREATE TABLE t (id INT);
        -- email: contact us at support@example.com
        email_subject VARCHAR(200)
    """)
    findings, _ = pii.scan(tmp_path)
    # nothing after a self-closing CREATE TABLE may be scanned as a column
    assert findings == []


def test_ignore_marker(tmp_path):
    _write(tmp_path, "prisma/schema.prisma", """\
        model User {
          email String // privcheck-ignore: test fixture
        }
    """)
    _write(tmp_path, "cfg.py", 'password = "hunter2hunter2"  # privcheck-ignore\n')
    findings, _ = pii.scan(tmp_path)
    assert findings == []
    assert isms.check(tmp_path).findings == []


def test_cli_smoke(tmp_path, capsys):
    _write(tmp_path, "cfg.py", 'password = "hunter2hunter2"\n')
    assert cli.main(["scan", str(tmp_path), "--local-only"]) == 0
    assert "Evidence Pack" in capsys.readouterr().out
    # --fail-on findings gates on the isms finding; json output is parseable
    assert cli.main(["scan", str(tmp_path), "--local-only",
                     "--format", "json", "--fail-on", "findings"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["isms_findings"][0]["issue"] == "hardcoded secret"
    # clean tree passes the gate
    assert cli.main(["scan", str(tmp_path / "empty" ), "--local-only"]) == 2  # not a dir
    (tmp_path / "empty").mkdir()
    assert cli.main(["scan", str(tmp_path / "empty"), "--local-only",
                     "--fail-on", "findings"]) == 0
    capsys.readouterr()


def test_server_smoke(tmp_path):
    init = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "privcheck"
    _write(tmp_path, "cfg.py", 'password = "hunter2hunter2"\n')
    resp = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                          "params": {"name": "privcheck_scan",
                                     "arguments": {"root": str(tmp_path), "local_only": True}}})
    sc = resp["result"]["structuredContent"]
    assert sc["isms_findings"] and "Evidence Pack" in sc["pack_markdown"]


def test_baseline_lifecycle(tmp_path, capsys):
    _write(tmp_path, "cfg.py", 'password = "hunter2hunter2"\n')
    bl = tmp_path / "known.json"
    args = ["scan", str(tmp_path), "--local-only", "--baseline", str(bl),
            "--fail-on", "findings"]
    # missing baseline: written, and --fail-on is disarmed for this run
    assert cli.main(args) == 0
    assert "wrote baseline" in capsys.readouterr().err
    assert ["isms", "cfg.py", "hardcoded secret"] in json.loads(bl.read_text())["findings"]
    # existing baseline: known finding suppressed, gate passes
    assert cli.main(args) == 0
    assert "suppressed 1 known finding(s)" in capsys.readouterr().err
    # a NEW finding is not in the baseline -> gate fires
    _write(tmp_path, "new.py", 'api_key = "sk_live_' + 'abcdefghij123"\n')  # split: keeps secret scanners quiet
    assert cli.main(args) == 1
    capsys.readouterr()


def test_pyproject_config(tmp_path, capsys):
    import sys
    if sys.version_info < (3, 11):
        return  # no tomllib on 3.10 — cli skips config silently there
    _write(tmp_path, "cfg.py", 'password = "hunter2hunter2"\n')
    _write(tmp_path, "vendor/lib.py", 'password = "hunter2hunter2"\n')
    _write(tmp_path, "pyproject.toml", """\
        [tool.privcheck]
        exclude = ["vendor"]
        fail_on = "findings"
    """)
    # config exclude drops the vendor finding; config fail_on gates the rest
    assert cli.main(["scan", str(tmp_path), "--local-only", "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {f["file"] for f in data["isms_findings"]} == {"cfg.py"}
    # explicit CLI flag overrides config: no check FAILs, so "fail" passes
    assert cli.main(["scan", str(tmp_path), "--local-only", "--fail-on", "fail"]) == 0
    capsys.readouterr()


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


def test_excerpt_never_leaks_a_secret_from_the_same_line(tmp_path):
    # a TLS/weak-hash finding on a line that also holds a token must not echo it
    token = "ghp_" + "a" * 36
    _write(tmp_path, "a.py", f'requests.get(u, headers={{"Authorization": "Bearer {token}"}}, verify=False)\n'
                             'password = "hunter2hunter2"; h = hashlib.md5(x)\n')
    findings = isms.check(tmp_path).findings
    assert {f.issue for f in findings} >= {"TLS verification disabled", "weak hash (MD5/SHA-1)"}
    assert not any(token in f.evidence or "hunter2" in f.evidence for f in findings)


def test_language_check_ignores_skip_dir_names_above_root(tmp_path):
    loc = tmp_path / "build" / "app" / "locales"  # "build" is in SKIP_DIRS, but above the root
    loc.mkdir(parents=True)
    (loc / "en.json").write_text("{}")
    assert languages.check(tmp_path / "build" / "app", "dpdpa").present == ["en"]
    # ...while a skipped dir below the root is still pruned
    (tmp_path / "build" / "app" / "node_modules" / "x" / "locales").mkdir(parents=True)
    (tmp_path / "build" / "app" / "node_modules" / "x" / "locales" / "hi.json").write_text("{}")
    assert languages.check(tmp_path / "build" / "app", "dpdpa").present == ["en"]


def test_template_glob_cannot_escape_root(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    _write(root, "templates/ok.html", "<p>ok</p>")
    _write(tmp_path, "outside/secret.html", "<p>private</p>")
    assert [p.name for p in notice.find_templates(root, "templates/*.html")] == ["ok.html"]
    assert notice.find_templates(root, "../outside/*.html") == []
    assert notice.find_templates(root, str(tmp_path / "outside" / "*.html")) == []  # absolute


def test_broken_symlink_and_unreadable_files_do_not_crash(tmp_path):
    _write(tmp_path, "cfg.py", 'password = "hunter2hunter2"\n')
    try:
        (tmp_path / "gone.py").symlink_to(tmp_path / "missing.txt")
    except OSError:
        pass  # symlinks need privileges on Windows; the walk filter is what matters
    assert [f.issue for f in isms.check(tmp_path).findings] == ["hardcoded secret"]
    assert pii.scan(tmp_path)[0] == []
    assert pii.read_text(tmp_path / "missing.txt") == ""
