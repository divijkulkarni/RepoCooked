"""Sanitized downloadable JSON and HTML security report generator."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from jinja2 import Environment, select_autoescape

from app.core.display import coverage
from app.core.security import redact_secrets

if TYPE_CHECKING:
    from app.models.entities import Finding, Repository, Scan


def _clean(value):
    """Apply pattern-based masking to nested metadata and explanations too."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if isinstance(value, dict):
        return {_clean(k): _clean(v) for k, v in value.items()}
    return value


def _coverage(scan):
    summary = getattr(scan, "intelligence_summary", None) or {}
    return {
        **coverage(scan.analyzer_statuses or []),
        "skipped_files": summary.get("skipped_files"),
        "skipped_reasons": summary.get("skipped_reasons", {}),
    }


# Strict Jinja2 autoescaping guarantees XSS-safe HTML reports even for malicious repo code/comments
_JINJA_ENV = Environment(autoescape=select_autoescape(["html", "xml"]))

_HTML_TEMPLATE = _JINJA_ENV.from_string("""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>RepoCooked Security Report — {{ repo.owner }}/{{ repo.name }}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#090f1b; color:#e2e8f0; margin:0; padding:32px; line-height:1.5; }
    .container { max-width: 1080px; margin: 0 auto; }
    h1 { border-left:4px solid #ff833b; padding-left:16px } h1, h2, h3 { color:#f8fafc; margin-top:0; }
    .card { background:#101a2a; border:1px solid #1e293b; border-radius:10px; padding:20px; margin-bottom:20px; }
    .meta-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap:12px; }
    .stat { background:#0f172a; border:1px solid #1e293b; border-radius:8px; padding:12px; }
    .stat-label { font-size:12px; color:#94a3b8; text-transform:uppercase; letter-spacing:.05em; }
    .stat-val { font-size:22px; font-weight:700; margin-top:4px; }
    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; text-transform:uppercase; }
    .sev-critical { background:rgba(239,68,68,.2); color:#fca5a5; border:1px solid #ef4444; }
    .sev-high { background:rgba(249,115,22,.2); color:#fdba74; border:1px solid #f97316; }
    .sev-medium { background:rgba(245,158,11,.2); color:#fcd34d; border:1px solid #f59e0b; }
    .sev-low { background:rgba(56,189,248,.2); color:#7dd3fc; border:1px solid #38bdf8; }
    .tag { display:inline-block; padding:2px 6px; border-radius:4px; font-size:11px; background:#1e293b; color:#cbd5e1; margin-right:6px; }
    .tag-ai { background:rgba(255,131,59,.22); color:#ffc497; border:1px solid rgba(255,131,59,.5); }
    pre { background:#020617; border:1px solid #1e293b; border-radius:6px; padding:12px; overflow-x:auto; font-size:12px; color:#cbd5e1; white-space:pre-wrap; word-break:break-word; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #1e293b; }
    th { color:#94a3b8; font-weight:600; }
    .notice { border-left:3px solid #ff833b; padding:10px 14px; background:rgba(255,131,59,.08); font-size:13px; color:#cbd5e1; }
    body { font-family: "Segoe UI", system-ui, sans-serif; background: #090f1b; padding: clamp(12px, 3vw, 36px); }
    .card { background:#101a2a; border:1px solid #263347; border-radius:14px; overflow-x:auto; }
    .stat { background:#0b1321; }
    h1,h2 { letter-spacing:-.04em; }
    td,code { overflow-wrap:anywhere; }
    @media print { body,.card,.stat,pre,.notice { background:white; color:black; } .card { overflow:visible; } h1,h2,h3,th,td,p,span,div {color:black!important} table{table-layout:fixed;font-size:10px} pre{white-space:pre-wrap} }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>RepoCooked — Security Audit Report</h1>
      <p style="color:#94a3b8;margin-bottom:16px;">
        <p>Analyzer results &middot; {{ coverage.completed }} of {{ coverage.applicable }} applicable checks completed ({{ coverage.state }}). {{ coverage.not_applicable }} not applicable, {{ coverage.skipped }} skipped.</p>
        {% if coverage.skipped_files %}
        <p>{{ coverage.skipped_files }} files excluded before analysis.
        {% for reason, count in coverage.skipped_reasons.items() %}
        {{ reason|replace('_', ' ') }} ({{ count }})
        {% endfor %}</p>
        {% endif %}
        Repository: <strong>{{ repo.owner }}/{{ repo.name }}</strong> &middot;
        Branch: <strong>{{ scan.branch or repo.default_branch }}</strong> &middot;
        Scan ID: <code>{{ scan.id }}</code> &middot;
        Generated: {{ generated_at }}
      </p>
      <div class="meta-grid">
        <div class="stat">
          <div class="stat-label">Heuristic Risk Score</div>
          <div class="stat-val">{{ "%.2f"|format(scan.overall_risk_score) }} <span class="badge sev-{{ scan.overall_severity }}">{{ scan.overall_severity }}</span></div>
        </div>
        <div class="stat">
          <div class="stat-label">Unique Findings</div>
          <div class="stat-val">{{ scan.total_findings }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">Files Scanned</div>
          <div class="stat-val">{{ scan.files_scanned }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">Primary Language</div>
          <div class="stat-val">{{ scan.detected_languages.get("primary_language", "Unknown") }}</div>
        </div>
      </div>
      <div class="notice" style="margin-top:16px;">
        <strong>Methodology Notice:</strong> Risk scores use an explainable heuristic formula
        (<code>0.4*S + 0.3*C + 0.2*E + 0.1*X</code>), not a trained ML vulnerability prediction.
        Sections marked <em>AI-selected review checks</em> or <em>Deterministic Fallback</em> are clearly separated from raw static analyzer findings.
        Review sensitive data before sharing. No static tool guarantees 100% vulnerability detection.
      </div>
    </div>

    <div class="card">
      {% if exposure %}<p>Contextual exposure {{ exposure.score if exposure.score is not none else 'unscored' }}. Raw risk above retains every finding. Credential reviews retain full weight. Context cannot establish deployment.</p>{% endif %}
      <h2>Analyzer Execution Status</h2>
      <table>
        <thead><tr><th>Analyzer</th><th>Status</th><th>Version</th><th>Findings</th><th>Duration</th><th>Details</th></tr></thead>
        <tbody>
          {% for a in scan.analyzer_statuses %}
          <tr>
            <td>{{ a.display_name }}</td>
            <td><span class="tag">{{ a.status | replace("_", " ") }}</span></td>
            <td>{{ a.version or "—" }}</td>
            <td>{{ a.findings_count }}</td>
            <td>{{ "%.2f"|format(a.duration_seconds) }}s</td>
            <td>{{ a.message }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Findings ({{ findings|length }})</h2>
      {% if not findings %}
        <p style="color:#94a3b8;">No findings were reported by the executed analyzers.</p>
      {% endif %}
      {% for f in findings %}
        <div style="border-top:1px solid #1e293b;padding-top:16px;margin-top:16px;">
          <div>
            <span class="badge sev-{{ f.severity }}">{{ f.severity }}</span>
            <span class="tag">{{ f.analyzer }}</span>
            {% if f.cwe_id %}<span class="tag">{{ f.cwe_id }}</span>{% endif %}
            <span class="tag">Risk {{ "%.2f"|format(f.risk_score) }} (heuristic)</span>
          </div>
          <h3 style="margin:8px 0 4px;">{{ f.title }}</h3>
          <p style="color:#94a3b8;font-size:13px;margin:0 0 8px;">
            {% if f.exposure %}{{ f.exposure.context }} · {{ f.exposure.review }} · weight {{ f.exposure.weight }} · {{ f.exposure.reason }}<br>{% endif %}<code>{{ f.file_path }}:{{ f.start_line }}</code> &middot; {{ f.origin }} · Rule: <code>{{ f.rule_id }}</code> &middot; Confidence: {{ f.confidence }}
          </p>
          <p>{{ f.description }}</p>
          {% if f.evidence %}
            <div style="font-size:12px;color:#94a3b8;margin-bottom:4px;">Static Analyzer Evidence (redacted if secret):</div>
            <pre>{{ f.evidence }}</pre>
          {% endif %}
          {% if f.code_snippet %}
            <div style="font-size:12px;color:#94a3b8;margin-bottom:4px;">Source Context:</div>
            <pre>{{ f.code_snippet }}</pre>
          {% endif %}
          <p><strong>Remediation:</strong> {{ f.remediation }}</p>
          {% if f.ai_explanation %}
            <div class="notice" style="margin-top:8px;">
              <div>
                {% if f.ai_explanation.is_ai_generated %}
                  <span class="tag tag-ai">AI-selected review checks ({{ f.ai_explanation.provider }})</span>
                {% else %}
                  <span class="tag">Deterministic Fallback ({{ f.ai_explanation.provider }})</span>
                {% endif %}
                <span class="tag">False-Positive Risk: {{ f.ai_explanation.false_positive_risk }}</span>
              </div>
              <p style="margin:8px 0 4px;"><strong>Summary:</strong> {{ f.ai_explanation.summary }}</p>
              <p style="margin:4px 0;"><strong>Potential Impact:</strong> {{ f.ai_explanation.potential_impact }}</p>
              <p style="margin:4px 0;"><strong>Review guidance</strong> {{ f.ai_explanation.remediation_recommendation }}</p><p><strong>Evidence Assessment:</strong> {{ f.ai_explanation.evidence_assessment }}</p>
              {% if f.ai_explanation.suggested_code_fix %}
                <div style="font-size:12px;color:#94a3b8;margin-top:6px;">Suggested Fix (AI-generated, verify before use):</div>
                <pre>{{ f.ai_explanation.suggested_code_fix }}</pre>
              {% endif %}
            </div>
          {% endif %}
        </div>
      {% endfor %}
    </div>
  </div>
</body>
</html>
""")


def build_json_report(
    repo: Repository, scan: Scan, findings: list[Finding]
) -> dict[str, Any]:
    """Build structured JSON report clearly distinguishing analyzer facts from AI/heuristic fields."""
    return _clean(
        {
            "schema_version": "1.0",
            "generated_at": datetime.now(UTC).isoformat(),
            "tool": "RepoCooked",
            "disclaimer": (
                "Static analysis cannot guarantee 100% vulnerability detection. Risk scores are heuristic "
                "(0.4*S + 0.3*C + 0.2*E + 0.1*X), not trained ML predictions. Pattern masking is best effort. Review before sharing."
            ),
            "repository": {
                "id": repo.id,
                "owner": repo.owner,
                "name": repo.name,
                "url": repo.url,
                "branch": scan.branch or repo.default_branch,
                "commit_sha": scan.commit_sha,
            },
            "scan": {
                "id": scan.id,
                "status": scan.status,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "completed_at": scan.completed_at.isoformat()
                if scan.completed_at
                else None,
                "duration_seconds": scan.duration_seconds,
                "files_scanned": scan.files_scanned,
                "overall_risk_score": scan.overall_risk_score,
                "overall_severity": scan.overall_severity,
                "exposure": (getattr(scan, "intelligence_summary", None) or {}).get(
                    "exposure"
                ),
                "risk_scoring_method": "heuristic",
                "total_findings": scan.total_findings,
                "severity_counts": scan.severity_counts,
                "detected_languages": scan.detected_languages,
                "coverage": coverage(scan.analyzer_statuses or []),
                "import_coverage": {
                    key: value
                    for key, value in _coverage(scan).items()
                    if key in ("skipped_files", "skipped_reasons")
                },
                "analyzer_statuses": scan.analyzer_statuses,
                "ml_summary": scan.ml_summary,
                "source_groups": (
                    getattr(scan, "intelligence_summary", None) or {}
                ).get("source_groups", {}),
            },
            "findings": [
                {
                    "id": f.id,
                    "source_type": "static_analyzer",
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "description": redact_secrets(f.description),
                    "category": f.category,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "analyzer": f.analyzer,
                    "merged_analyzers": f.merged_analyzers,
                    "duplicate_count": f.duplicate_count,
                    "file_path": f.file_path,
                    "exposure": (getattr(f, "context_info", None) or {}).get(
                        "exposure"
                    ),
                    "origin": (getattr(f, "context_info", None) or {})
                    .get("origin", {})
                    .get("kind", "unclassified"),
                    "start_line": f.start_line,
                    "end_line": f.end_line,
                    "cwe_id": f.cwe_id,
                    "owasp_category": f.owasp_category,
                    "is_secret": f.is_secret,
                    "evidence": "[withheld]"
                    if f.is_secret
                    else redact_secrets(f.evidence),
                    "code_snippet": "[withheld]"
                    if f.is_secret
                    else redact_secrets(f.code_snippet),
                    "risk_score_heuristic": f.risk_score,
                    "risk_factors": f.risk_factors,
                    "cluster_id": f.cluster_id,
                    "remediation": f.remediation,
                    "ai_assessment": f.ai_explanation,
                }
                for f in findings
            ],
        }
    )


def build_html_report(repo: Repository, scan: Scan, findings: list[Finding]) -> str:
    """Render autoescaped XSS-safe HTML security report."""
    # Ensure secret redaction even if older rows existed
    sanitized_findings = []
    for f in findings:
        sanitized_findings.append(
            {
                "severity": f.severity,
                "analyzer": f.analyzer,
                "cwe_id": f.cwe_id,
                "risk_score": f.risk_score,
                "title": f.title,
                "file_path": f.file_path,
                "exposure": (getattr(f, "context_info", None) or {}).get("exposure"),
                "origin": (getattr(f, "context_info", None) or {})
                .get("origin", {})
                .get("kind", "unclassified"),
                "start_line": f.start_line,
                "rule_id": f.rule_id,
                "confidence": f.confidence,
                "description": redact_secrets(f.description),
                "evidence": "[withheld]" if f.is_secret else redact_secrets(f.evidence),
                "code_snippet": "[withheld]"
                if f.is_secret
                else redact_secrets(f.code_snippet),
                "remediation": f.remediation,
                "ai_explanation": f.ai_explanation,
            }
        )
    return _HTML_TEMPLATE.render(
        repo={
            key: _clean(getattr(repo, key))
            for key in ("name", "owner", "default_branch")
        },
        scan={
            key: _clean(getattr(scan, key))
            for key in (
                "id",
                "branch",
                "overall_risk_score",
                "overall_severity",
                "total_findings",
                "files_scanned",
                "detected_languages",
                "analyzer_statuses",
            )
        },
        findings=_clean(sanitized_findings),
        exposure=_clean(
            (getattr(scan, "intelligence_summary", None) or {}).get("exposure")
        ),
        coverage=_coverage(scan),
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
    )
