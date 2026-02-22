from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Template

from core.models import ScanReport


class ReportRenderer:
    def __init__(self, output_dir: str) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def to_json(self, report: ScanReport, filename: str) -> Path:
        path = self.output_dir / f"{filename}.report.json"
        data = {
            "metadata": {
                "mode": report.metadata.mode,
                "targets": report.metadata.targets,
                "started_at": report.metadata.started_at.isoformat(),
                "completed_at": report.metadata.completed_at.isoformat()
                if report.metadata.completed_at
                else None,
                "templates_used": report.metadata.templates_used,
            },
            "summary": report.summary,
            "findings": [f.__dict__ for f in report.findings],
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def to_markdown(self, report: ScanReport, filename: str) -> Path:
        path = self.output_dir / f"{filename}.report.md"
        lines = [
            "# AI-Powered Nuclei Scan Report",
            f"- Mode: **{report.metadata.mode}**",
            f"- Targets: {', '.join(report.metadata.targets)}",
            f"- Findings: **{len(report.findings)}**",
            "",
            "## Summary",
            f"- By severity: {report.summary.get('by_severity', {})}",
            "",
            "## Findings",
        ]
        for finding in report.findings:
            lines.extend(
                [
                    f"### [{finding.severity.upper()}] {finding.title}",
                    f"- Target: `{finding.target}`",
                    f"- Template: `{finding.template_id}`",
                    f"- CVSS-like score: `{finding.cvss_score}`",
                    f"- Confidence: `{finding.confidence}`",
                    f"- Business risk: {finding.business_risk}",
                    f"- Insight: {finding.exploitation_insight}",
                    f"- Remediation: {'; '.join(finding.remediation)}",
                    "",
                ]
            )
        path.write_text("\n".join(lines), encoding="utf-8")
        return path

    def to_html(self, report: ScanReport, filename: str) -> Path:
        path = self.output_dir / f"{filename}.report.html"
        template = Template(
            """
            <html><head><title>Nuclei Scan Report</title></head><body>
              <h1>Risk Dashboard Summary</h1>
              <p>Mode: {{ mode }}</p>
              <p>Targets: {{ targets }}</p>
              <h2>Severity Breakdown</h2>
              <pre>{{ by_severity }}</pre>
              <h2>Findings</h2>
              <ul>
                {% for f in findings %}
                  <li><strong>[{{ f.severity|upper }}]</strong> {{ f.title }} - {{ f.target }} (CVSS {{ f.cvss_score }})</li>
                {% endfor %}
              </ul>
            </body></html>
            """
        )
        html = template.render(
            mode=report.metadata.mode,
            targets=", ".join(report.metadata.targets),
            by_severity=report.summary.get("by_severity", {}),
            findings=report.findings,
        )
        path.write_text(html, encoding="utf-8")
        return path
