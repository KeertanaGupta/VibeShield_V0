"""Security tools (design doc §11): run_semgrep, run_secret_scan, run_dependency_scan.

Each scanner runs with a fixed argv (no shell, no user-supplied flags) against the scan
workspace and returns findings in one normalized shape:

    {scanner, rule_id, title, message, category, cwe, owasp, severity, confidence,
     file, start_line, end_line, snippet, fingerprint, extra}

Secrets are never returned: gitleaks runs with --redact=100 and only rule/file/line are kept.
No scanner executes repository code (dependency scanning reads lockfiles only, D-008).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings
from pydantic import Field

from findings.taxonomy import classify
from tools.guards import relative_to_workspace, resolve_in_workspace
from tools.registry import ToolArgs, ToolContext, ToolError, tool

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
SEMGREP_RULES = RULES_DIR / "semgrep" / "vibeshield.yml"
GITLEAKS_CONFIG = RULES_DIR / "gitleaks.toml"
# Lockfiles osv-scanner understands (D-041): Node, Python, Go, Rust, Ruby, PHP, Java, .NET.
LOCKFILES = (
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock",
    "go.mod", "Cargo.lock", "Gemfile.lock", "composer.lock", "pom.xml", "gradle.lockfile",
    "packages.lock.json",
)
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "coverage", ".venv", "venv",
             "site-packages", "vendor", "target"}
MAX_FINDINGS = 500


def _run(argv: list[str], timeout: int, ok_codes: tuple[int, ...] = (0,)) -> str:
    from tools.executor import ToolTimeout

    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", "/tmp"),
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    try:
        done = subprocess.run(  # noqa: S603 — fixed argv, no shell
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd="/tmp",
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolTimeout(f"{argv[0]} timed out after {timeout}s") from exc
    except FileNotFoundError as exc:
        raise ToolError(f"{argv[0]} is not installed") from exc
    if done.returncode not in ok_codes:
        raise ToolError(f"{argv[0]} failed ({done.returncode}): {done.stderr.strip()[-500:]}")
    return done.stdout


def _fingerprint(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


def _snippet(ctx: ToolContext, rel: str, start: int, end: int) -> str:
    try:
        path = resolve_in_workspace(ctx, rel)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return ""
    first = max(start - 2, 1)
    last = min(max(end, start) + 2, len(lines), first + 12)
    return "\n".join(f"{n:>4} | {lines[n - 1]}" for n in range(first, last + 1))


def _finding(**fields) -> dict:
    category = fields["category"]
    cwe, owasp = classify(category, fields.get("cwe"))
    fields.update(cwe=cwe, owasp=owasp)
    fields.setdefault("extra", {})
    fields["fingerprint"] = _fingerprint(
        fields["scanner"],
        fields["rule_id"],
        fields["file"],
        fields.get("start_line"),
        fields["extra"].get("package", ""),
    )
    return fields


# --- run_semgrep ------------------------------------------------------------------------------

SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


class SemgrepArgs(ToolArgs):
    paths: list[str] = Field(default_factory=lambda: ["."], min_length=1, max_length=20)


@tool("run_semgrep", SemgrepArgs, timeout_seconds=600, needs_workspace=True)
def run_semgrep(ctx: ToolContext, args: SemgrepArgs) -> dict:
    targets = [str(resolve_in_workspace(ctx, p)) for p in args.paths]
    argv = [
        "semgrep",
        "scan",
        "--config",
        str(SEMGREP_RULES),
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--timeout",
        "30",
        *[f"--exclude={d}" for d in SKIP_DIRS],
        "--",
        *targets,
    ]
    raw = _run(argv, timeout=540, ok_codes=(0, 1))
    data = json.loads(raw[raw.index("{") :]) if "{" in raw else {"results": [], "errors": []}
    findings = []
    for result in data.get("results", [])[:MAX_FINDINGS]:
        meta = result.get("extra", {}).get("metadata", {})
        rel = relative_to_workspace(ctx, Path(result["path"]))
        start, end = result["start"]["line"], result["end"]["line"]
        findings.append(
            _finding(
                scanner="semgrep",
                rule_id=result["check_id"],
                title=result["check_id"].rsplit(".", 1)[-1].replace("-", " "),
                message=result.get("extra", {}).get("message", "").strip(),
                category=meta.get("category", "injection"),
                cwe=meta.get("cwe"),
                severity=SEMGREP_SEVERITY.get(result.get("extra", {}).get("severity"), "medium"),
                confidence=meta.get("confidence", "MEDIUM").lower(),
                file=rel,
                start_line=start,
                end_line=end,
                snippet=_snippet(ctx, rel, start, end),
            )
        )
    return {
        "scanner": "semgrep",
        "rules": SEMGREP_RULES.name,
        "findings": findings,
        "errors": [str(e.get("message", ""))[:300] for e in data.get("errors", [])][:20],
    }


# --- run_secret_scan --------------------------------------------------------------------------


class SecretScanArgs(ToolArgs):
    include_history: bool = True


@tool("run_secret_scan", SecretScanArgs, timeout_seconds=300, needs_workspace=True)
def run_secret_scan(ctx: ToolContext, args: SecretScanArgs) -> dict:
    assert ctx.workspace is not None
    is_git = (ctx.workspace / ".git").is_dir()
    mode = "git" if (args.include_history and is_git) else "dir"
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        _run(
            [
                "gitleaks",
                mode,
                str(ctx.workspace),
                "--config",
                str(GITLEAKS_CONFIG),
                "--report-format",
                "json",
                "--report-path",
                str(report),
                "--redact=100",
                "--no-banner",
                "--exit-code",
                "0",
                "--max-target-megabytes",
                "5",
            ],
            timeout=240,
        )
        leaks = json.loads(report.read_text() or "[]")
    findings, seen = [], set()
    for leak in leaks[:MAX_FINDINGS]:
        rel = leak.get("File", "")
        if rel.startswith(str(ctx.workspace)):
            rel = relative_to_workspace(ctx, Path(rel))
        key = (leak.get("RuleID"), rel, leak.get("StartLine"))
        if key in seen:  # the same secret in several commits
            continue
        seen.add(key)
        in_tree = (ctx.workspace / rel).is_file()
        findings.append(
            _finding(
                scanner="gitleaks",
                rule_id=leak.get("RuleID", "secret"),
                title=f"Hardcoded secret ({leak.get('Description') or leak.get('RuleID')})",
                message="A credential is committed to the repository. Move it to an environment "
                "variable and rotate it.",
                category="exposed_secret",
                cwe="CWE-798",
                severity="high",
                confidence="high" if leak.get("Entropy", 0) >= 4 else "medium",
                file=rel,
                start_line=leak.get("StartLine"),
                end_line=leak.get("EndLine"),
                # the snippet is the redacted line only, never the secret
                snippet=(
                    f"{leak.get('StartLine'):>4} | {leak.get('Match', '')}"
                    if leak.get("Match")
                    else ""
                ),
                extra={
                    "commit": (leak.get("Commit") or "")[:12],
                    "in_working_tree": in_tree,
                    "entropy": round(float(leak.get("Entropy", 0)), 2),
                },
            )
        )
    return {"scanner": "gitleaks", "mode": mode, "findings": findings}


# --- run_dependency_scan ----------------------------------------------------------------------

OSV_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _version_key(version: str) -> tuple:
    parts = []
    for piece in version.split("-")[0].split("."):
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts)


def _fixed_versions(advisory: dict, package: str) -> list[str]:
    fixed = set()
    for affected in advisory.get("affected", []):
        if affected.get("package", {}).get("name") != package:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    fixed.add(event["fixed"])
    return sorted(fixed, key=_version_key)


def _find_lockfiles(root: Path) -> list[Path]:
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        found.extend(Path(dirpath) / f for f in filenames if f in LOCKFILES)
        if len(found) >= 10:
            break
    return sorted(found)


class NoArgs(ToolArgs):
    pass


@tool("run_dependency_scan", NoArgs, timeout_seconds=600, needs_workspace=True)
def run_dependency_scan(ctx: ToolContext, args: NoArgs) -> dict:
    assert ctx.workspace is not None
    lockfiles = _find_lockfiles(ctx.workspace)
    if not lockfiles:
        return {
            "scanner": "osv-scanner",
            "lockfiles": [],
            "findings": [],
            "note": "no lockfile found; dependency scan skipped (npm install is never run)",
        }
    argv = ["osv-scanner", "scan", "source", "--format", "json"]
    if settings.OSV_OFFLINE:
        argv += ["--offline-vulnerabilities", "--local-db-path", str(settings.OSV_DB_PATH)]
        if settings.OSV_DOWNLOAD_DB:
            argv.append("--download-offline-databases")
    for lockfile in lockfiles:
        argv += ["-L", str(lockfile)]
    raw = _run(argv, timeout=540, ok_codes=(0, 1, 128))
    data = json.loads(raw) if raw.strip() else {}

    findings = []
    for result in data.get("results", []):
        source = Path(result.get("source", {}).get("path", ""))
        rel = relative_to_workspace(ctx, source) if source.is_absolute() else str(source)
        for pkg in result.get("packages", []):
            name = pkg["package"]["name"]
            version = pkg["package"]["version"]
            advisories, cwes, fixed, worst = [], [], set(), "low"
            for vuln in pkg.get("vulnerabilities", []):
                meta = vuln.get("database_specific", {}) or {}
                severity = OSV_SEVERITY.get(str(meta.get("severity", "")).upper(), "medium")
                if SEVERITY_RANK[severity] > SEVERITY_RANK[worst]:
                    worst = severity
                cwes.extend(meta.get("cwe_ids") or [])
                fixed.update(_fixed_versions(vuln, name))
                advisories.append(
                    {
                        "id": vuln["id"],
                        "aliases": vuln.get("aliases", [])[:3],
                        "summary": (vuln.get("summary") or "")[:200],
                        "severity": severity,
                    }
                )
            if not advisories:
                continue
            fixes = sorted(fixed, key=_version_key)
            recommended = fixes[-1] if fixes else None
            findings.append(
                _finding(
                    scanner="osv-scanner",
                    rule_id=f"osv.{name}",
                    title=f"Vulnerable dependency {name}@{version}",
                    message=f"{len(advisories)} known advisories ("
                    + ", ".join(a["id"] for a in advisories[:5])
                    + (f"); upgrade to >= {recommended}." if recommended else ")."),
                    category="vulnerable_dependency",
                    cwe=max(set(cwes), key=cwes.count) if cwes else None,
                    severity=worst,
                    confidence="high",
                    file=rel,
                    start_line=None,
                    end_line=None,
                    snippet="",
                    extra={
                        "package": name,
                        "version": version,
                        "advisories": advisories,
                        "fixed_versions": fixes,
                        "recommended_version": recommended,
                    },
                )
            )
    return {
        "scanner": "osv-scanner",
        "lockfiles": [relative_to_workspace(ctx, p) for p in lockfiles],
        "findings": findings,
    }
