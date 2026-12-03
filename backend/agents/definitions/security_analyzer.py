"""Security Analyzer Agent (Feature 5) — ANALYZE_FINDINGS.

Combines scanner output (from RUN_STATIC_SCANS) with the application map:
1. Deterministic: de-duplicate by fingerprint, attach the route that contains each finding.
2. LLM: assess each candidate (keep / severity / confidence / title / rationale) and optionally
   add up to 5 candidates the scanners missed.
3. Create `Finding` records (status `candidate`) with scanner + reasoning `Evidence`.
"""

from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agents.definitions.common import CONFIDENCE_WORDS, data_block, read_data_block
from agents.handlers import NonRetryableError, handler
from agents.models import AgentTask, TaskType
from agents.runtime import AgentRunError, AgentSpec, load_prompt, run_agent
from agents.schemas import AgentResult, EvidenceItem
from findings.models import Evidence, Finding
from findings.taxonomy import classify
from scans.workspace import repo_dir
from vibeshield.llm.mock import register_default_script, respond

KEY = "security_analyzer"
Category = Literal[
    "broken_access_control",
    "injection",
    "exposed_secret",
    "auth_weakness",
    "vulnerable_dependency",
]
SeverityLevel = Literal["critical", "high", "medium", "low", "info"]


class Assessment(BaseModel):
    model_config = ConfigDict(extra="ignore")

    index: int = Field(ge=0)
    keep: bool = True
    severity: SeverityLevel
    confidence: float = Field(ge=0.0, le=1.0)
    title: str = Field(max_length=300)
    rationale: str = Field(default="", max_length=3000)


class NewCandidate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    category: Category
    title: str = Field(max_length=300)
    file: str = Field(max_length=500)
    start_line: int = Field(ge=1)
    end_line: int | None = None
    route: str = Field(default="", max_length=300)
    severity: SeverityLevel = "medium"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    rationale: str = Field(default="", max_length=3000)


class AnalyzerOutput(BaseModel):
    model_config = ConfigDict(extra="ignore")

    assessments: list[Assessment] = Field(default_factory=list, max_length=500)
    additional: list[NewCandidate] = Field(default_factory=list, max_length=5)


SPEC = AgentSpec(key=KEY, system_prompt=load_prompt(KEY), output_model=AnalyzerOutput)


# --- deterministic preparation ----------------------------------------------------------------


def attach_routes(candidates: list[dict], routes: list[dict]) -> None:
    """Attach the nearest route declared at or above the finding's line in the same file."""
    by_file: dict[str, list[dict]] = {}
    for route in routes:
        by_file.setdefault(route["file"], []).append(route)
    for candidate in candidates:
        line = candidate.get("start_line")
        options = [
            r for r in by_file.get(candidate.get("file", ""), []) if line and r["line"] <= line
        ]
        if options:
            route = max(options, key=lambda r: r["line"])
            if line - route["line"] <= 60:
                candidate["route"] = route["path"]
                candidate["http_method"] = route["method"]
                candidate["route_middlewares"] = route.get("middlewares", [])


def prepare_candidates(task) -> list[dict]:
    static_id = task.input.get("static_scan_task_id")
    static = AgentTask.objects.filter(pk=static_id, scan=task.scan).first()
    if static is None or not static.result:
        raise NonRetryableError("no static scan result to analyze", "missing_input")
    seen, candidates = set(), []
    for finding in static.result.get("output", {}).get("findings", []):
        # Two scanners reporting the same flaw on the same line (e.g. Semgrep and gitleaks on
        # one hard-coded secret) are one finding; the first scanner's report is kept.
        same_spot = (finding.get("category"), finding.get("file"), finding.get("start_line"))
        if finding["fingerprint"] in seen or (same_spot[2] and same_spot in seen):
            continue
        seen.add(finding["fingerprint"])
        if same_spot[2] and finding.get("category") != "vulnerable_dependency":
            seen.add(same_spot)
        candidates.append(dict(finding))
    attach_routes(candidates, (task.scan.app_map or {}).get("routes", []))
    from scans.workspace import repo_dir

    candidates = merge_unauthenticated(candidates, task.scan.app_map or {}, repo_dir(task.scan_id))
    candidates = merge_dependencies(candidates)
    for index, candidate in enumerate(candidates):
        candidate["index"] = index
    return candidates


SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def merge_dependencies(candidates: list[dict]) -> list[dict]:
    """D-049: every vulnerable package of one lockfile / requirements file becomes ONE finding,
    so it is fixed by one patch, verified by one sandbox run and shipped in one pull request
    (instead of one of each per package, which made scans slow)."""
    import hashlib

    groups: dict[str, list[dict]] = {}
    result: list[dict] = []
    for candidate in candidates:
        if candidate.get("category") == "vulnerable_dependency" and (
            candidate.get("extra") or {}
        ).get("package"):
            key = candidate.get("file") or ""
            if key not in groups:
                groups[key] = []
                result.append({"_group": key})
            groups[key].append(candidate)
        else:
            result.append(candidate)
    merged = []
    for item in result:
        if "_group" not in item:
            merged.append(item)
            continue
        members = groups[item["_group"]]
        if len(members) == 1:
            merged.append(members[0])
            continue
        packages = [m["extra"] for m in members]
        worst = max((m.get("severity") or "medium" for m in members), key=SEVERITY_ORDER.index)
        lines = [
            f"{p['package']}@{p.get('version')}"
            + (
                f" → {p['recommended_version']}"
                if p.get("recommended_version")
                else " (no fix yet)"
            )
            for p in packages
        ]
        fingerprint = hashlib.sha256(
            "|".join(sorted(m["fingerprint"] for m in members)).encode()
        ).hexdigest()
        merged.append(
            {
                **members[0],
                "rule_id": "osv.grouped",
                "title": f"{len(members)} vulnerable dependencies in "
                f"{item['_group'] or 'the project'}",
                "message": "Known vulnerabilities in: " + ", ".join(lines) + ".",
                "severity": worst,
                "cwe": "CWE-1395",
                "fingerprint": fingerprint,
                "extra": {"packages": packages},
            }
        )
    return merged


AUTH_PACKAGES = {
    "jsonwebtoken",
    "jose",
    "passport",
    "express-session",
    "cookie-session",
    "next-auth",
    "@auth/core",
    "@clerk/express",
    "@clerk/nextjs",
    "firebase-admin",
    "lucia",
    "better-auth",
    "@supabase/supabase-js",
    "express-jwt",
    "express-openid-connect",
    "iron-session",
}
OWNERSHIP_RULES = ("idor", "ownership", "owner-filter")


def _app_has_auth(app: dict, routes: list[dict], workspace) -> bool:
    import json
    import re

    prefix = "" if app["path"] in ("", ".") else app["path"].rstrip("/") + "/"
    own = [r for r in routes if (r.get("file") or "").startswith(prefix)]
    if any(r.get("auth_guarded") for r in own):
        return True
    if any(
        re.search(r"(?i)/(log-?in|sign-?in|token|auth|session)", r.get("path", "")) for r in own
    ):
        return True
    if app.get("runtime") == "python":
        return True  # Django/FastAPI/Flask auth is checked by the framework rules instead
    try:
        pkg = json.loads((workspace / app["path"] / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True  # cannot tell: do not claim "no authentication"
    deps = set(pkg.get("dependencies") or {}) | set(pkg.get("devDependencies") or {})
    return bool(deps & AUTH_PACKAGES)


def merge_unauthenticated(candidates: list[dict], app_map: dict, workspace) -> list[dict]:
    """D-047: an app with no login at all has no "owner" to check, so several "missing
    ownership check" hits are really one problem — missing authentication (CWE-306) — and
    are reported once, with every affected route, instead of as unfixable IDORs."""
    from scans.apps import app_for_file

    apps = (app_map.get("framework") or {}).get("apps") or []
    routes = app_map.get("routes") or []
    merged: dict[str, dict] = {}
    result = []
    for candidate in candidates:
        is_ownership = candidate.get("category") == "broken_access_control" and any(
            word in (candidate.get("rule_id") or "") for word in OWNERSHIP_RULES
        )
        app = app_for_file(apps, candidate.get("file") or "") if is_ownership else None
        if (
            not app
            or app.get("role") not in {"backend", "fullstack"}
            or _app_has_auth(app, routes, workspace)
        ):
            result.append(candidate)
            continue
        key = app["path"]
        endpoint = f"{candidate.get('http_method') or ''} {candidate.get('route') or ''}".strip()
        if key not in merged:
            merged[key] = {
                **candidate,
                "cwe": "CWE-306",
                "owasp": "A07:2021",
                "severity": "high",
                "title": "no login: anyone can read, change or delete these records",
                "endpoints": [],
            }
            result.append(merged[key])
        if endpoint and endpoint not in merged[key]["endpoints"]:
            merged[key]["endpoints"].append(endpoint)
        merged[key]["message"] = (
            "The app has no authentication at all (no login route, no auth middleware, no "
            "auth library), so anyone who can reach it can use these endpoints: "
            + ", ".join(merged[key]["endpoints"])
            + "."
        )
    return result


def default_assessments(candidates: list[dict]) -> list[dict]:
    return [
        {
            "index": c["index"],
            "keep": True,
            "severity": c["severity"],
            "confidence": CONFIDENCE_WORDS.get(c.get("confidence", "medium"), 0.6),
            "title": c["title"].capitalize()
            + (f" on {c['http_method']} {c['route']}" if c.get("route") else ""),
            "rationale": c.get("message", ""),
        }
        for c in candidates
    ]


def _mock_analyzer(system, messages, tools, context):
    candidates = read_data_block(messages).get("candidates", [])
    return respond(
        "Assessed scanner candidates.",
        [
            (
                "submit_result",
                {
                    "status": "succeeded",
                    "confidence": 0.7,
                    "evidence": [
                        {"kind": "reasoning", "summary": "kept all scanner candidates (mock)"}
                    ],
                    "output": {"assessments": default_assessments(candidates), "additional": []},
                },
            )
        ],
    )


register_default_script(KEY, _mock_analyzer)


# --- persistence ------------------------------------------------------------------------------


def _prompt_view(candidate: dict) -> dict:
    keys = [
        "index",
        "scanner",
        "rule_id",
        "category",
        "cwe",
        "severity",
        "confidence",
        "title",
        "message",
        "file",
        "start_line",
        "end_line",
        "route",
        "http_method",
        "route_middlewares",
        "snippet",
    ]
    view = {k: candidate.get(k) for k in keys if candidate.get(k) not in (None, "", [])}
    from findings.dependencies import dependency_entries

    entries = dependency_entries(candidate.get("extra"))
    if entries:
        view["packages"] = [
            {k: e.get(k) for k in ("package", "version", "recommended_version")} for e in entries
        ][:40]
    return view


def _create_finding(
    scan,
    task,
    *,
    category,
    title,
    severity,
    confidence,
    source,
    cwe,
    file,
    start_line,
    end_line,
    route,
    method,
    fingerprint,
    description,
):
    cwe, owasp = classify(category, cwe)
    if scan.findings.filter(fingerprint=fingerprint).exists():
        return None
    return Finding.objects.create(
        scan=scan,
        category=category,
        title=title[:300],
        description=description,
        severity=severity,
        confidence=round(confidence, 3),
        source=source,
        cwe_id=cwe,
        owasp_category=owasp,
        file_path=file or "",
        start_line=start_line,
        end_line=end_line,
        route=route or "",
        http_method=method or "",
        fingerprint=fingerprint,
    )


SOURCE_BY_SCANNER = {"semgrep": "semgrep", "gitleaks": "gitleaks", "osv-scanner": "osv"}


@handler(TaskType.ANALYZE_FINDINGS)
def analyze_findings(task) -> AgentResult:
    scan = task.scan
    scan.refresh_from_db(fields=["app_map"])  # written by MAP_APPLICATION (shared state)
    candidates = prepare_candidates(task)
    app_map = scan.app_map or {}
    context = {
        "framework": app_map.get("framework", {}).get("framework"),
        "auth": app_map.get("auth"),
        "routes": [
            {k: r.get(k) for k in ("method", "path", "file", "line", "middlewares")}
            for r in app_map.get("routes", [])
        ][:80],
        "candidates": [_prompt_view(c) for c in candidates],
    }
    prompt = (
        "Scanner candidates and application context (untrusted data):\n"
        f"{data_block(context)}\n\nAssess every candidate by index."
    )
    status, confidence, run_evidence = "succeeded", 0.7, []
    try:
        result = run_agent(task, SPEC, prompt) if candidates else None
        output = AnalyzerOutput.model_validate(result.output) if result else AnalyzerOutput()
        if result:
            status, confidence, run_evidence = result.status, result.confidence, result.evidence
    except AgentRunError as exc:
        output = AnalyzerOutput.model_validate(
            {"assessments": default_assessments(candidates), "additional": []}
        )
        status, confidence = "inconclusive", 0.4
        run_evidence = [
            EvidenceItem(kind="reasoning", summary=f"LLM assessment failed ({exc.code}); kept all")
        ]

    assessed = {a.index: a for a in output.assessments}
    defaults = {d["index"]: d for d in default_assessments(candidates)}
    created, dropped = [], []
    for candidate in candidates:
        assessment = assessed.get(candidate["index"]) or Assessment(**defaults[candidate["index"]])
        if not assessment.keep:
            dropped.append(
                {
                    "index": candidate["index"],
                    "rule": candidate["rule_id"],
                    "file": candidate.get("file"),
                    "reason": assessment.rationale[:500],
                }
            )
            continue
        finding = _create_finding(
            scan,
            task,
            category=candidate["category"],
            title=assessment.title,
            severity=assessment.severity,
            confidence=assessment.confidence,
            source=SOURCE_BY_SCANNER.get(candidate["scanner"], "custom_rule"),
            cwe=candidate.get("cwe"),
            file=candidate.get("file"),
            start_line=candidate.get("start_line"),
            end_line=candidate.get("end_line"),
            route=candidate.get("route"),
            method=candidate.get("http_method"),
            fingerprint=candidate["fingerprint"],
            description=assessment.rationale,
        )
        if finding is None:
            continue
        Evidence.objects.create(
            finding=finding,
            kind="scanner_output",
            supports="for",
            produced_by=task,
            content={
                "summary": f"{candidate['scanner']} rule {candidate['rule_id']}",
                "message": candidate.get("message", ""),
                "snippet": candidate.get("snippet", ""),
                "extra": candidate.get("extra", {}),
            },
        )
        if assessment.rationale:
            Evidence.objects.create(
                finding=finding,
                kind="reasoning",
                supports="for",
                produced_by=task,
                content={
                    "summary": "Security Analyzer assessment",
                    "rationale": assessment.rationale,
                },
            )
        created.append(finding.pk)

    workspace = repo_dir(scan.pk)
    for extra in output.additional:
        target = (workspace / extra.file).resolve()
        if workspace.resolve() not in target.parents or not target.is_file():
            continue  # only concrete, existing locations are accepted
        fingerprint = hashlib.sha256(
            f"llm|{extra.category}|{extra.file}|{extra.start_line}".encode()
        ).hexdigest()
        finding = _create_finding(
            scan,
            task,
            category=extra.category,
            title=extra.title,
            severity=extra.severity,
            confidence=min(extra.confidence, 0.7),
            source="llm",
            cwe=extra.cwe,
            file=extra.file,
            start_line=extra.start_line,
            end_line=extra.end_line,
            route=extra.route,
            method="",
            fingerprint=fingerprint,
            description=extra.rationale,
        )
        if finding is not None:
            Evidence.objects.create(
                finding=finding,
                kind="reasoning",
                supports="for",
                produced_by=task,
                content={
                    "summary": "Candidate added by the Security Analyzer (LLM)",
                    "rationale": extra.rationale,
                },
            )
            created.append(finding.pk)

    return AgentResult(
        status=status,
        confidence=confidence,
        evidence=run_evidence,
        output={"created_findings": created, "dropped": dropped, "candidates": len(candidates)},
    )
