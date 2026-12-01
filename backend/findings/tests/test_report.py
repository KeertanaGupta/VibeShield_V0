"""Proof-backed reports (Feature 17)."""

import pytest
from rest_framework.test import APIClient

from agents.state_machine import transition
from findings.models import Evidence, Finding
from findings.report import build_report, render_html, render_pdf
from projects.models import User
from remediation.models import Patch, TestRun

pytestmark = pytest.mark.django_db


def walk(finding, *states):
    for state in states:
        transition(finding, state, reason="test")


@pytest.fixture
def report_scan(scan, finding):
    walk(finding, "investigating", "validating", "confirmed", "patching", "testing", "fixed")
    Evidence.objects.create(
        finding=finding,
        kind="http_exchange",
        supports="for",
        content={
            "summary": "exploit",
            "exploit": True,
            "phase": "before_fix",
            "request": {"method": "GET", "path": "/api/orders/201", "as_user": "alice"},
            "response": {"status": 200, "body": "{...}"},
        },
    )
    patch = Patch.objects.create(
        finding=finding,
        version=1,
        status="tested_ok",
        files_changed=["src/app.js"],
        rationale="Ownership check.",
        diff=(
            "diff --git a/src/app.js b/src/app.js\n@@ -1 +1,2 @@\n"
            "+  if (o.userId !== req.user.id) return res.status(403);\n"
        ),
    )
    Evidence.objects.create(
        finding=finding,
        kind="test_output",
        supports="for",
        content={
            "summary": "Verified fixed",
            "phase": "after_fix",
            "patch_id": patch.pk,
            "exploit_status": {"before": 200, "after": 403},
        },
    )
    TestRun.objects.create(
        finding=finding,
        patch=patch,
        kind="unit",
        passed=True,
        summary={"summary": {"pass": 6, "tests": 6}},
    )
    rejected = Finding.objects.create(
        scan=scan,
        category="injection",
        title="False alarm",
        severity="low",
        confidence=0.3,
        source="semgrep",
        cwe_id="CWE-89",
        owasp_category="A03:2021",
    )
    walk(rejected, "investigating", "rejected")
    failed = Finding.objects.create(
        scan=scan,
        category="auth_weakness",
        title="Forgeable token",
        severity="high",
        confidence=0.9,
        source="semgrep",
        cwe_id="CWE-287",
        owasp_category="A07:2021",
    )
    walk(failed, "investigating", "validating", "confirmed", "patching", "fix_failed")
    return scan


def test_summary_counts(report_scan):
    summary = build_report(report_scan)["summary"]
    assert summary["total"]["total"] == 3
    assert summary["confirmed"] == {
        "critical": 0,
        "high": 2,
        "medium": 0,
        "low": 0,
        "info": 0,
        "total": 2,
    }
    assert summary["fixed"]["total"] == 1 and summary["fixed"]["high"] == 1
    assert summary["pending"]["total"] == 1 and summary["pending"]["high"] == 1
    assert summary["awaiting_review"]["total"] == 1
    assert summary["rejected"]["low"] == 1


def test_every_finding_is_mapped_and_proven(report_scan):
    report = build_report(report_scan)
    for entry in report["findings"]:
        assert entry["owasp"] and entry["cwe"].startswith("CWE-")
    idor = next(e for e in report["findings"] if e["category"] == "broken_access_control")
    assert idor["owasp_name"] == "Broken Access Control"
    assert idor["proof"]["exploit_request"]["path"] == "/api/orders/201"
    assert (idor["proof"]["status_before"], idor["proof"]["status_after"]) == (200, 403)
    assert "req.user.id" in idor["patch"]["diff"]


def test_html_report_contains_the_proof(report_scan):
    html = render_html(build_report(report_scan))
    for text in [
        "A01:2021",
        "CWE-639",
        "/api/orders/201",
        ">200<",
        ">403<",
        "req.user.id",
        "Pending",
        "Forgeable token",
    ]:
        assert text in html, text


def test_pdf_report_renders(report_scan):
    pdf = render_pdf(build_report(report_scan))
    assert pdf.startswith(b"%PDF") and len(pdf) > 2000


def test_report_api_formats_and_ownership(report_scan, user):
    client = APIClient()
    client.force_authenticate(user)
    html = client.get(f"/api/scans/{report_scan.pk}/report/")
    assert html.status_code == 200 and html["Content-Type"].startswith("text/html")
    data = client.get(f"/api/scans/{report_scan.pk}/report/?output=json").json()
    assert data["summary"]["fixed"]["total"] == 1
    pdf = client.get(f"/api/scans/{report_scan.pk}/report/?output=pdf")
    assert pdf["Content-Type"] == "application/pdf" and "attachment" in pdf["Content-Disposition"]
    other = User.objects.create_user("mallory", password="test-only-password-456")
    client.force_authenticate(other)
    assert client.get(f"/api/scans/{report_scan.pk}/report/").status_code == 404
