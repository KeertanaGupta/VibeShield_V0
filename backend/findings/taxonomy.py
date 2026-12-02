"""OWASP Top 10 (2021) and CWE mapping for the five MVP categories (Feature 17 needs both)."""

from __future__ import annotations

OWASP_2021 = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}

CATEGORY_DEFAULTS: dict[str, tuple[str, str]] = {
    "broken_access_control": ("CWE-284", "A01:2021"),
    "injection": ("CWE-74", "A03:2021"),
    "exposed_secret": ("CWE-798", "A07:2021"),
    "auth_weakness": ("CWE-287", "A07:2021"),
    "vulnerable_dependency": ("CWE-1104", "A06:2021"),
}

# CWE -> OWASP 2021 (subset relevant to the five categories, from the OWASP mapping lists).
CWE_TO_OWASP: dict[str, str] = {
    "CWE-22": "A01:2021",
    "CWE-200": "A01:2021",
    "CWE-922": "A04:2021",
    "CWE-284": "A01:2021",
    "CWE-285": "A01:2021",
    "CWE-639": "A01:2021",
    "CWE-862": "A01:2021",
    "CWE-306": "A07:2021",  # missing authentication for a critical function
    "CWE-863": "A01:2021",
    "CWE-942": "A05:2021",
    "CWE-74": "A03:2021",
    "CWE-77": "A03:2021",
    "CWE-78": "A03:2021",
    "CWE-79": "A03:2021",
    "CWE-89": "A03:2021",
    "CWE-94": "A03:2021",
    "CWE-943": "A03:2021",
    "CWE-798": "A07:2021",
    "CWE-259": "A07:2021",
    "CWE-287": "A07:2021",
    "CWE-307": "A07:2021",
    "CWE-330": "A02:2021",
    "CWE-347": "A02:2021",
    "CWE-384": "A07:2021",
    "CWE-521": "A07:2021",
    "CWE-1104": "A06:2021",
}


def classify(category: str, cwe: str | None = None) -> tuple[str, str]:
    """Return (cwe, owasp) for a finding, falling back to the category defaults."""
    default_cwe, default_owasp = CATEGORY_DEFAULTS[category]
    if category == "vulnerable_dependency":
        # A component's own CWE (e.g. CWE-1321) describes the bug inside the library; the
        # finding itself is "using a vulnerable component", which OWASP files under A06.
        return (cwe or default_cwe), "A06:2021"
    cwe = cwe or default_cwe
    return cwe, CWE_TO_OWASP.get(cwe, default_owasp)
