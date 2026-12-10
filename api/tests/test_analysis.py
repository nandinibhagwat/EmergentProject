"""The static analysis engine on small sample repos (no database, no network)."""

import io
import json
import tarfile

import httpx
import pytest

from app.analysis.features import feature_key_for_path
from app.analysis.repo import Repo, RepoTooLargeError
from app.analysis.report import build_report, compare, gate_verdict
from app.analysis.secrets import redact
from app.analysis.testgen import playwright_suite
from tests.samples import FAKE_STRIPE, clean_app, leaky_app


@pytest.fixture(scope="module")
def leaky():
    return build_report(Repo.from_dict(leaky_app()))


@pytest.fixture(scope="module")
def clean():
    return build_report(Repo.from_dict(clean_app()))


def rules(report):
    return {f["rule_id"] for f in report["findings"]}


def test_leaky_app_findings(leaky):
    found = rules(leaky)
    for expected in (
        "env-file-committed",
        "sql-injection-concat",
        "plaintext-password-compare",
        "cors-wildcard-credentials",
        "hardcoded-jwt-secret",
        "route-no-auth-read",
        "route-no-auth-write",
        "webhook-unsigned",
        "rls-policy-true",
        "rls-disabled",
        "xss-dangerously-set",
    ):
        assert expected in found, (expected, sorted(found))


def test_secrets_never_leak_into_report(leaky):
    blob = json.dumps(leaky)
    assert FAKE_STRIPE not in blob
    assert "hunter2pass" not in blob
    assert "s3cr3t-dev-key-91f8a2" not in blob
    assert redact(FAKE_STRIPE).startswith("sk_t")


def test_engine_falls_back_to_rules_without_model_files(tmp_path, monkeypatch):
    from app.analysis import models

    monkeypatch.setattr(models, "MODELS_DIR", tmp_path)
    for env, _ in models.MODELS.values():
        monkeypatch.delenv(env, raising=False)
    assert models.engines() == {"secret": "rules", "impact": "rules", "importance": "rules"}
    (tmp_path / "secret.json").write_text("{}")
    assert models.engines()["secret"] == "model"


def test_grades(leaky, clean):
    assert leaky["scores"]["grade"] == "F"
    assert leaky["scores"]["security"] < 40
    assert clean["scores"]["security"] >= 85, clean["findings"]
    assert clean["scores"]["overall"] > leaky["scores"]["overall"] + 30


def test_features_and_impact(leaky):
    feats = {f["key"]: f for f in leaky["features"]}
    assert {"order", "product", "checkout", "auth", "webhook"} <= feats.keys()
    assert feats["order"]["status"] != "ok"
    ranked = feats["order"]["impact"]
    impacted = {i["feature"]: i for i in ranked}
    # The trained model is calibrated to how rarely features are fixed together,
    # so check its ranking: checkout is what an order outage hits first.
    assert ranked[0]["feature"] == "checkout"
    assert 0 < impacted["checkout"]["probability"] <= 1
    assert any("Order API" in r for r in impacted["checkout"]["reasons"])
    for f in leaky["features"]:
        assert 0 <= f["importance"] <= 100
        assert f["security_grade"] in "ABCDF"


def test_priorities_put_critical_first(leaky):
    first = leaky["findings"][leaky["priorities"][0]["finding"]]
    assert first["severity"] == "critical"
    assert {p["bucket"] for p in leaky["priorities"]} <= {
        "fix_now",
        "fix_soon",
        "later",
        "safe_to_skip",
    }


def test_compare_and_gate(leaky, clean):
    assert compare(None, leaky) == {"baseline": True}
    diff = compare(clean, leaky)
    assert diff["new_counts"]["critical"] >= 1
    assert gate_verdict(leaky, diff, {})["verdict"] == "block"
    same = compare(clean, clean)
    assert same["new"] == [] and same["fixed_count"] == 0
    assert gate_verdict(clean, same, {})["verdict"] == "pass"
    lenient = {
        "block_on_critical": False,
        "block_on_secret": False,
        "min_security": 0,
        "block_on_new_high": False,
        "block_on_regression": False,
    }
    assert gate_verdict(leaky, diff, lenient)["verdict"] == "pass"


def test_feature_key_for_path():
    assert feature_key_for_path("/api/login") == "auth"
    assert feature_key_for_path("/api/orders/:id") == "order"
    assert feature_key_for_path("/admin/users") == "admin"


def test_osv_vulnerabilities_are_reported():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            n = len(json.loads(request.content)["queries"])
            results = [{"vulns": []} for _ in range(n)]
            results[0] = {"vulns": [{"id": "GHSA-test-0001"}]}
            return httpx.Response(200, json={"results": results})
        return httpx.Response(
            200,
            json={
                "id": "GHSA-test-0001",
                "summary": "Prototype pollution",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"name": "express"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.20.0"}]}],
                    }
                ],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        report = build_report(Repo.from_dict(leaky_app()), osv_client=client)
    vulns = [f for f in report["findings"] if f["rule_id"] == "deps-vulnerable"]
    assert vulns and vulns[0]["severity"] == "high"
    assert "4.20.0" in vulns[0]["fix"]


def test_tarball_extraction_is_safe():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (
            ("repo-abc/server.js", b"app.get('/x', h)"),
            ("repo-abc/../../etc/evil", b"x"),
            ("repo-abc/node_modules/x/index.js", b"x"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("repo-abc/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tar.addfile(link)
    repo = Repo.from_tarball(buf.getvalue())
    paths = set(repo.files)
    assert paths == {"server.js"}, paths
    assert repo.root == "repo-abc"


def test_tarball_size_limit():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"a" * 1024
        for i in range(30000):
            info = tarfile.TarInfo(f"r/f{i}.js")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with pytest.raises(RepoTooLargeError):
        Repo.from_tarball(buf.getvalue())


def test_generated_playwright_suite(leaky):
    suite = playwright_suite(leaky, "https://preview.example.com")
    assert "@playwright/test" in suite
    assert "preview.example.com" in suite
    assert "/checkout" in suite


def test_playwright_suite_has_no_duplicate_tests():
    report = {
        "features": [
            {
                "name": "Home",
                "importance": 28,
                "routes": ["GET /", "ANY /", "GET /api/x", "GET /api/x"],
            }
        ]
    }
    suite = playwright_suite(report, None)
    assert suite.count('test("page / loads"') == 1
    assert suite.count('test("GET /api/x does not crash"') == 1


def test_local_test_database_password_is_info_not_critical():
    ci = (
        "jobs:\n  test:\n    env:\n"
        "      DATABASE_URL: postgresql+psycopg://app_owner:Sh1pTest99@localhost:5432/app_test\n"
        "      CACHE_URL: redis://:Sh1pTest99@redis:6379\n"
    )
    prod = 'DB = "postgres://admin:Wint3rProd2024@ep-cool-123.neon.tech/main"\n'
    report = build_report(Repo.from_dict({".github/workflows/ci.yml": ci, "server/db.py": prod}))
    by_file = {}
    for f in report["findings"]:
        if f["rule_id"].startswith("secret-db-url"):
            by_file.setdefault(f["file"], []).append(f)
    assert {f["severity"] for f in by_file[".github/workflows/ci.yml"]} == {"info"}
    assert by_file["server/db.py"][0]["severity"] == "critical"
    # Fine where it is, so it is never one of the things to fix first.
    ci_ids = {
        i for i, f in enumerate(report["findings"]) if f["file"] == ".github/workflows/ci.yml"
    }
    assert not ci_ids & {p["finding"] for p in report["priorities"]}


def test_site_pulse_review_fixes():
    files = {
        "backend/server.js": (
            "function validateRequest(req) {\n" + "  if (a) { b(); }\n" * 25 + "}\n"
            "app.post('/api/v1/crawls', async (req, res) => {\n"
            "  await pool.query(`INSERT INTO crawls (${columns.join(',')}) VALUES ($1, $2)`, v);\n"
            "});\n"
        ),
        "app/auth/jwt_handler.py": 'SECRET_KEY = "kq83jfa9xz2mvnq"\n',
        "app/auth/routes.py": (
            "from fastapi import APIRouter\nrouter = APIRouter()\n"
            "@router.post('/auth/login')\ndef login(): pass\n"
        ),
    }
    report = build_report(Repo.from_dict(files))
    by_rule = {f["rule_id"]: f for f in report["findings"]}
    assert by_rule["complex-function"]["title"].startswith("Complex function `validateRequest`")
    assert "sql-injection-concat" not in by_rule
    assert by_rule["sql-identifier-interpolation"]["severity"] == "medium"
    jwt = next(f for f in report["findings"] if f["file"] == "app/auth/jwt_handler.py")
    if any(ft["key"] == "auth" for ft in report["features"]):
        assert jwt["feature"] == "auth"
    assert "starts at 100" in report["scores"]["security_note"]
    check = next(c for c in report["checks"] if c["key"] == "no_secrets")
    assert "1 serious secret found" in check["detail"]


def test_subfolder_of_a_github_archive_is_scanned_alone():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, body in {
            "o-r-abc123/.github/workflows/ci.yml": "x: postgres://u:pw1234@db.prod.example.net/x\n",
            "o-r-abc123/examples/shop/server.js": "app.get('/api/items', h)\n",
        }.items():
            data = body.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    repo = Repo.from_tarball(buf.getvalue(), subpath="examples/shop")
    assert list(repo.files) == ["server.js"]


def test_trained_models_are_loaded_from_json(tmp_path, monkeypatch):
    from app.analysis import impact, importance, secrets

    sec = tmp_path / "secret.json"
    sec.write_text(json.dumps({"bias": -10.0, "weights": {}}))
    monkeypatch.setenv("SECRET_MODEL_PATH", str(sec))
    secrets._secret_model.cache_clear()
    assert secrets.heuristic_score("API_KEY", "a8F3kL9qZ2xW7vB1nM4p", "") < 0.01

    imp = tmp_path / "impact.json"
    imp.write_text(json.dumps({"bias": 5.0, "weights": {}}))
    monkeypatch.setenv("IMPACT_MODEL_PATH", str(imp))
    impact._trained_weights.cache_clear()
    w = tmp_path / "importance.json"
    w.write_text(
        json.dumps({"weights": {"criticality": 1, "reach": 0, "blast": 0, "sensitivity": 0}})
    )
    monkeypatch.setenv("IMPORTANCE_MODEL_PATH", str(w))
    importance._weights.cache_clear()
    try:
        report = build_report(Repo.from_dict(leaky_app()))
        order = next(f for f in report["features"] if f["key"] == "order")
        assert order["importance"] == 95.0
        assert all(i["probability"] >= 0.98 for i in order["impact"] if len(i["path"]) == 2)
        assert report["engine"] == {
            "secret": "model",
            "impact": "model",
            "importance": "model",
            "triage": "off",
            "fixes": "off",
        }
    finally:
        for fn in (secrets._secret_model, impact._trained_weights, importance._weights):
            fn.cache_clear()


@pytest.mark.parametrize(
    "name,text",
    [
        ("long_word.js", "const x = '" + "a" * 200_000 + "';"),
        ("run.js", "ab_" * 70_000),
        ("dots.js", "x." * 100_000),
        ("data.json", json.dumps([{"item_name_token": "v" * 40, "id": i} for i in range(4000)])),
        (
            "bundle.js",
            ";".join(f"function f{i}(a,b){{return a.secret_value_{i}+b}}" for i in range(5000)),
        ),
    ],
)
def test_large_and_minified_files_scan_in_linear_time(name, text):
    import time

    started = time.perf_counter()
    build_report(Repo.from_dict({name: text, "package.json": "{}"}))
    assert time.perf_counter() - started < 5, "a rule is super-linear on this input (ReDoS)"


def test_findings_explain_themselves(leaky, clean):
    for f in leaky["findings"]:
        assert f["group"] and f["why"] and f["effort"] in {"S", "M", "L"}
    sqli = next(f for f in leaky["findings"] if f["rule_id"] == "sql-injection-concat")
    assert sqli["owasp"].startswith("A03") and sqli["attack"]
    hit = [ln for ln in sqli["snippet"] if ln["hit"]]
    assert len(hit) == 1 and hit[0]["n"] == sqli["line"]
    parts = leaky["scores"]["security_parts"]
    assert parts["Secrets"]["count"] >= 1 and parts["Secrets"]["score"] < 100
    assert leaky["scores"]["security_after_top3"] >= leaky["scores"]["security"]
    assert all(p["score"] == 100 for p in clean["scores"]["security_parts"].values())
