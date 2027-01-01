"""Explainable heuristic risk scoring engine.

Formula (normalized 0.0 to 1.0):
    Risk = 0.4 * S + 0.3 * C + 0.2 * E + 0.1 * X

Where:
    S = severity
    C = confidence
    E = exploitability indicator (rule/CWE/category heuristic)
    X = contextual exposure (file path heuristic)

This is explicitly a deterministic heuristic score, NOT a trained ML model prediction.
"""

from __future__ import annotations

from typing import Literal

SeverityLevel = Literal["critical", "high", "medium", "low"]

SEVERITY_VALUES: dict[str, float] = {
    "critical": 1.0,
    "high": 0.8,
    "medium": 0.5,
    "low": 0.25,
}

CONFIDENCE_VALUES: dict[str, float] = {
    "high": 0.95,
    "medium": 0.65,
    "low": 0.35,
}

# High-exploitability CWEs (RCE, SQLi, cmd injection, deserialization, creds, SSRF, path traversal, XXE)
_CRITICAL_CWES: dict[str, tuple[float, str]] = {
    "CWE-78": (0.95, "OS command injection can lead to remote code execution."),
    "CWE-77": (0.92, "Command injection enables arbitrary command execution."),
    "CWE-89": (0.92, "SQL injection can expose or modify backend databases."),
    "CWE-502": (
        0.90,
        "Unsafe deserialization frequently enables arbitrary code execution.",
    ),
    "CWE-94": (
        0.92,
        "Code injection / dynamic eval can lead to arbitrary code execution.",
    ),
    "CWE-95": (0.90, "Dynamic evaluation of untrusted input risks code execution."),
    "CWE-798": (
        0.88,
        "Hardcoded credentials or exposed secrets permit unauthorized access.",
    ),
    "CWE-918": (0.82, "SSRF can reach internal services or cloud metadata endpoints."),
    "CWE-22": (0.80, "Path traversal can disclose or overwrite arbitrary files."),
    "CWE-79": (
        0.76,
        "Cross-site scripting enables session theft or arbitrary browser actions.",
    ),
    "CWE-611": (0.82, "XXE injection can read local files or trigger SSRF."),
    "CWE-327": (
        0.60,
        "Weak cryptographic primitives weaken confidentiality/integrity.",
    ),
    "CWE-328": (
        0.58,
        "Weak hash algorithms are vulnerable to collisions or fast brute force.",
    ),
    "CWE-295": (
        0.70,
        "Disabled TLS certificate validation allows man-in-the-middle attacks.",
    ),
    "CWE-601": (0.65, "Open redirects facilitate phishing and token leakage."),
    "CWE-377": (
        0.55,
        "Insecure temporary files can suffer symlink or race conditions.",
    ),
}

_HIGH_EXPLOIT_KEYWORDS: list[tuple[tuple[str, ...], float, str]] = [
    (
        (
            "command injection",
            "subprocess",
            "shell=true",
            "child_process",
            "os.system",
            "popen",
        ),
        0.92,
        "Command execution primitive detected.",
    ),
    (
        ("sql injection", "sqli", "raw sql", "formatted sql", "string concat"),
        0.90,
        "Query construction pattern associated with SQL injection.",
    ),
    (
        ("deserializ", "pickle", "yaml.load", "unserialize"),
        0.88,
        "Unsafe deserialization sink detected.",
    ),
    (
        ("eval(", "exec(", "code injection", "vm.run", "new function"),
        0.88,
        "Dynamic code execution sink detected.",
    ),
    (
        (
            "secret",
            "api key",
            "private key",
            "token",
            "password",
            "credential",
            "aws",
            "github_pat",
        ),
        0.85,
        "Potential credential or secret exposure.",
    ),
    (
        ("xss", "innerhtml", "dangerouslysetinnerhtml", "document.write"),
        0.75,
        "Potential DOM/reflected XSS sink detected.",
    ),
    (
        ("path traversal", "directory traversal", "zip slip"),
        0.80,
        "Unvalidated file path manipulation pattern.",
    ),
    (("ssrf", "server-side request forgery"), 0.82, "Outbound request forgery vector."),
    (
        ("tls", "ssl", "verify=false", "rejectunauthorized"),
        0.68,
        "Certificate validation bypass.",
    ),
    (
        ("md5", "sha1", "weak hash", "weak crypto"),
        0.55,
        "Deprecated cryptographic algorithm.",
    ),
    (
        ("cve-", "ghsa-", "pysec-", "vulnerable dependency"),
        0.72,
        "Known advisory affecting declared dependency.",
    ),
]

_HIGH_EXPOSURE_PATH_TOKENS = (
    "api/",
    "routes/",
    "route",
    "controller",
    "handler",
    "endpoint",
    "views.py",
    "server.",
    "app.py",
    "main.py",
    "index.js",
    "index.ts",
    "auth",
    "login",
    "upload",
    "webhook",
    "public/",
    "middleware",
    "config",
    ".env",
    "settings",
)

_LOW_EXPOSURE_PATH_TOKENS = (
    "test/",
    "tests/",
    "__tests__",
    "_test.",
    "test_",
    ".spec.",
    "mock",
    "fixture",
    "example",
    "demo",
    "docs/",
    "benchmark",
    "migrations/",
)


def estimate_exploitability(
    cwe_id: str | None,
    title: str,
    description: str,
    category: str,
    is_secret: bool = False,
) -> tuple[float, str]:
    """Estimate exploitability indicator E in [0.0, 1.0]."""
    if is_secret:
        return (
            0.88,
            "Exposed secret/credential pattern directly increases unauthorized access risk.",
        )

    if category == "supply-chain":
        return (
            0.20,
            "Mutable build input requires review. No compromised artifact was established.",
        )

    if cwe_id:
        normalized_cwe = cwe_id.upper().split(":")[0].strip()
        if normalized_cwe in _CRITICAL_CWES:
            return _CRITICAL_CWES[normalized_cwe]

    haystack = f"{title} {description}".lower()
    for keywords, score, reason in _HIGH_EXPLOIT_KEYWORDS:
        if any(kw in haystack for kw in keywords):
            return score, reason

    if category == "dependency":
        return (
            0.70,
            "Declared dependency advisory; reachability must be confirmed manually.",
        )
    if category == "quality":
        return 0.25, "Code-quality issue with limited direct exploitability."
    return (
        0.48,
        "General security weakness; exploitability depends on runtime reachability.",
    )


def estimate_contextual_exposure(
    file_path: str, is_secret: bool = False
) -> tuple[float, str]:
    """Estimate contextual exposure X in [0.0, 1.0] from repository path semantics."""
    normalized = f"/{file_path.replace('\\', '/').lower()}"

    if any(tok in normalized for tok in _LOW_EXPOSURE_PATH_TOKENS):
        base = 0.25
        reason = "Located in test, example, migration, or documentation path (lower runtime exposure)."
    elif any(tok in normalized for tok in _HIGH_EXPOSURE_PATH_TOKENS):
        base = 0.90
        reason = (
            "Located in an API, auth, handler, server entry, or configuration path."
        )
    elif normalized.endswith(
        ("requirements.txt", "package-lock.json", "package.json", "pyproject.toml")
    ):
        base = 0.75
        reason = "Dependency manifest affects the runtime supply chain."
    else:
        base = 0.55
        reason = "Standard application module path."

    if is_secret and base < 0.75:
        base = 0.75
        reason = (
            "Secrets committed anywhere in repository history carry elevated exposure."
        )
    return base, reason


def map_score_to_severity(score: float) -> SeverityLevel:
    """Map normalized risk score [0.0, 1.0] to discrete severity bucket."""
    if score >= 0.75:
        return "critical"
    if score >= 0.55:
        return "high"
    if score >= 0.35:
        return "medium"
    return "low"


def compute_risk_score(
    severity: str,
    confidence: str,
    file_path: str,
    cwe_id: str | None = None,
    title: str = "",
    description: str = "",
    category: str = "security",
    is_secret: bool = False,
) -> tuple[float, dict]:
    """Compute explainable heuristic risk score: Risk = 0.4S + 0.3C + 0.2E + 0.1X."""
    sev_key = (severity or "medium").lower()
    conf_key = (confidence or "medium").lower()

    s_val = SEVERITY_VALUES.get(sev_key, 0.5)
    c_val = CONFIDENCE_VALUES.get(conf_key, 0.65)
    e_val, e_reason = estimate_exploitability(
        cwe_id, title, description, category, is_secret=is_secret
    )
    x_val, x_reason = estimate_contextual_exposure(file_path, is_secret=is_secret)

    raw_score = (0.4 * s_val) + (0.3 * c_val) + (0.2 * e_val) + (0.1 * x_val)
    clamped = round(max(0.0, min(1.0, raw_score)), 4)
    mapped = map_score_to_severity(clamped)

    factors = {
        "contributions": {
            "severity": round(0.4 * s_val, 4),
            "confidence": round(0.3 * c_val, 4),
            "exploitability": round(0.2 * e_val, 4),
            "exposure": round(0.1 * x_val, 4),
        },
        "formula": "0.4*S + 0.3*C + 0.2*E + 0.1*X",
        "scoring_method": "heuristic",
        "is_ml_prediction": False,
        "severity_s": round(s_val, 3),
        "confidence_c": round(c_val, 3),
        "exploitability_e": round(e_val, 3),
        "exposure_x": round(x_val, 3),
        "raw_score": clamped,
        "mapped_severity": mapped,
        "exploitability_reason": e_reason,
        "exposure_reason": x_reason,
    }
    return clamped, factors


def compute_overall_scan_risk(
    finding_scores: list[float],
) -> tuple[float, SeverityLevel]:
    """Aggregate individual finding heuristic risk scores into a scan-level score [0, 1].

    Blends peak finding risk (60%) with mean of top 5 findings (40%) so a single
    critical flaw cannot be drowned out by dozens of low-severity style warnings.
    """
    if not finding_scores:
        return 0.0, "low"
    ordered = sorted(finding_scores, reverse=True)
    peak = ordered[0]
    top_slice = ordered[:5]
    top_mean = sum(top_slice) / len(top_slice)
    score = round(max(0.0, min(1.0, 0.6 * peak + 0.4 * top_mean)), 4)
    return score, map_score_to_severity(score)
