"""Proof-backed scan reports (Feature 17): HTML, PDF and JSON.

Every finding is mapped to an OWASP Top 10 (2021) category and a CWE, and carries its proof:
the exploit request, the response status before the fix and after it, and the patch diff.
A summary counts total / confirmed / fixed / pending findings by severity.
"""

from __future__ import annotations

from django.template.loader import render_to_string
from django.utils import timezone

from findings.models import Finding, FindingStatus, Severity
from findings.taxonomy import OWASP_2021
from integrations.pull_request import proof_summary

FS = FindingStatus
CONFIRMED = {
    FS.CONFIRMED,
    FS.PATCHING,
    FS.TESTING,
    FS.FIXED,
    FS.FIX_FAILED,
    FS.MANUAL_FIX,
    FS.APPROVED,
    FS.PATCH_REJECTED,
    FS.PR_OPENED,
    FS.REGRESSED,
}
FIXED = {FS.FIXED, FS.APPROVED, FS.PR_OPENED}
SEVERITIES = [s.value for s in Severity]


def _was_confirmed(finding: Finding) -> bool:
    if finding.status in CONFIRMED:
        return True
    # a finding that errored after confirmation still counts as confirmed
    return finding.scan.transitions.filter(
        object_type="finding", object_id=finding.pk, to_state=FS.CONFIRMED
    ).exists()


def _diff_lines(diff: str) -> list[dict]:
    lines = []
    for line in diff.splitlines()[:400]:
        if line.startswith("+") and not line.startswith("+++"):
            kind = "add"
        elif line.startswith("-") and not line.startswith("---"):
            kind = "del"
        elif line.startswith("@@"):
            kind = "hunk"
        elif line.startswith(("diff ", "index ", "+++", "---")):
            kind = "meta"
        else:
            kind = ""
        lines.append({"kind": kind, "text": line})
    return lines


def finding_entry(finding: Finding) -> dict:
    patch = finding.patches.order_by("-version").first()
    proof = (
        proof_summary(finding, patch)
        if patch
        else {
            "exploit_request": None,
            "status_before": None,
            "status_after": None,
            "regression": None,
            "tests": {},
        }
    )
    if proof["exploit_request"] is None:
        exploit = finding.evidence.filter(kind="http_exchange", content__exploit=True).first()
        if exploit:
            proof["exploit_request"] = exploit.content.get("request")
            proof["status_before"] = (exploit.content.get("response") or {}).get("status")
    pr = finding.pull_requests.order_by("-id").first()
    approval = finding.approvals.order_by("-id").select_related("reviewer").first()
    return {
        "id": finding.pk,
        "title": finding.title,
        "category": finding.category,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "status": finding.status,
        "confirmed": _was_confirmed(finding),
        "fixed": finding.status in FIXED,
        "owasp": finding.owasp_category,
        "owasp_name": OWASP_2021.get(finding.owasp_category, ""),
        "cwe": finding.cwe_id,
        "location": {
            "file": finding.file_path,
            "start_line": finding.start_line,
            "route": finding.route,
            "method": finding.http_method,
        },
        "source": finding.source,
        "description": finding.description,
        "proof": proof,
        "patch": {
            "version": patch.version,
            "status": patch.status,
            "diff": patch.diff,
            "diff_lines": _diff_lines(patch.diff),
            "files": patch.files_changed,
            "rationale": patch.rationale,
        }
        if patch
        else None,
        "review": {
            "decision": approval.decision,
            "reviewer": approval.reviewer.username,
            "comment": approval.comment,
            "at": approval.created_at.isoformat(),
        }
        if approval
        else None,
        "pull_request": {
            "status": pr.status,
            "url": pr.url,
            "number": pr.number,
            "branch": pr.branch_name,
        }
        if pr
        else None,
    }


def summarize(entries: list[dict]) -> dict:
    def bucket(predicate) -> dict:
        counts = {s: 0 for s in SEVERITIES}
        for entry in entries:
            if predicate(entry):
                counts[entry["severity"]] += 1
        counts["total"] = sum(counts[s] for s in SEVERITIES)
        return counts

    return {
        "total": bucket(lambda e: True),
        "confirmed": bucket(lambda e: e["confirmed"]),
        "fixed": bucket(lambda e: e["fixed"]),
        "pending": bucket(lambda e: e["confirmed"] and not e["fixed"]),
        "awaiting_review": bucket(lambda e: e["status"] == FS.FIXED),
        "rejected": bucket(lambda e: e["status"] in {FS.REJECTED}),
    }


def build_report(scan) -> dict:
    severity_rank = {s: i for i, s in enumerate(SEVERITIES)}
    findings = sorted(scan.findings.all(), key=lambda f: (severity_rank.get(f.severity, 9), f.pk))
    entries = [finding_entry(f) for f in findings]
    return {
        "generated_at": timezone.now().isoformat(),
        "scan": {
            "id": scan.pk,
            "project": scan.project.name,
            "repository": str(scan.repository),
            "commit": scan.commit_sha,
            "status": scan.status,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "llm_tokens_used": scan.llm_tokens_used,
            "framework": (scan.app_map or {}).get("framework", {}).get("framework"),
            "routes": len((scan.app_map or {}).get("routes", [])),
        },
        "summary": summarize(entries),
        "severities": SEVERITIES,
        "findings": entries,
    }


def render_html(report: dict) -> str:
    return render_to_string("findings/report.html", {"report": report})


def render_pdf(report: dict) -> bytes:
    from weasyprint import HTML  # imported lazily: heavy

    return HTML(string=render_html(report)).write_pdf()
