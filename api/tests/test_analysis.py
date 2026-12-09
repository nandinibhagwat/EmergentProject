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


def test_grades(leaky, clean):
    assert leaky["scores"]["grade"] == "F"
    assert leaky["scores"]["security"] < 40
    assert clean["scores"]["security"] >= 85, clean["findings"]
    assert clean["scores"]["overall"] > leaky["scores"]["overall"] + 30


def test_features_and_impact(leaky):
    feats = {f["key"]: f for f in leaky["features"]}
    assert {"order", "product", "checkout", "auth", "webhook"} <= feats.keys()
    assert feats["order"]["status"] != "ok"
    impacted = {i["feature"]: i for i in feats["order"]["impact"]}
    assert impacted["checkout"]["probability"] >= 0.5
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
