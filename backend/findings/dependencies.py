"""Vulnerable-dependency findings may cover one package or a group (D-049).

All vulnerable packages of one lockfile / requirements file are one finding, fixed by one patch and
verified by one sandbox run, instead of one finding, patch and sandbox run per package.
"""

from __future__ import annotations


def dependency_entries(extra: dict | None) -> list[dict]:
    """[{package, version, recommended_version, ...}] for a single or a grouped finding."""
    extra = extra or {}
    if isinstance(extra.get("packages"), list):
        return [e for e in extra["packages"] if isinstance(e, dict) and e.get("package")]
    return [extra] if extra.get("package") else []


def finding_entries(finding) -> list[dict]:
    evidence = finding.evidence.filter(kind="scanner_output").first()
    return dependency_entries((evidence.content if evidence else {}).get("extra"))


def fixable(entries: list[dict]) -> list[dict]:
    """Packages that have a published fixed version."""
    return [e for e in entries if e.get("recommended_version")]
