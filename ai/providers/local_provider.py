from __future__ import annotations

import hashlib

from ai.base import AIProvider
from core.models import Finding


class LocalHeuristicProvider(AIProvider):
    """Fallback provider with deterministic heuristics for offline usage."""

    async def enrich_finding(self, finding: Finding) -> Finding:
        severity_to_cvss = {
            "critical": 9.4,
            "high": 8.0,
            "medium": 5.8,
            "low": 3.1,
            "info": 0.1,
        }
        finding.cvss_score = severity_to_cvss.get(finding.severity.lower(), 0.0)
        finding.confidence = "medium" if finding.cvss_score < 8 else "high"
        finding.business_risk = (
            "Immediate patching advised for internet-facing assets."
            if finding.cvss_score >= 8
            else "Prioritize based on exposure and compensating controls."
        )
        finding.exploitation_insight = "Template-based indicator detected; validate manually."
        if not finding.remediation:
            finding.remediation = [
                "Apply vendor patch or upgrade.",
                "Harden configuration and reduce attack surface.",
                "Add detection and monitoring for exploit attempts.",
            ]
        finding.cluster_key = hashlib.sha1(
            f"{finding.template_id}:{finding.target}:{finding.title}".encode(),
            usedforsecurity=False,
        ).hexdigest()
        return finding

    async def select_templates(
        self,
        targets: list[str],
        detected_tech: dict[str, list[str]],
        previous_findings: list[Finding],
    ) -> list[str]:
        templates = ["cves", "misconfiguration", "exposed-panels", "takeovers"]
        tech_index = ",".join(
            tech.lower() for stacks in detected_tech.values() for tech in stacks
        )
        if "wordpress" in tech_index:
            templates.append("http/technologies/wordpress")
        if any(f.severity.lower() in {"critical", "high"} for f in previous_findings):
            templates.append("http/vulnerabilities")
        return templates
