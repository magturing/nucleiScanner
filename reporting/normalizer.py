from __future__ import annotations

import hashlib

from core.models import Finding, RawNucleiResult


class FindingNormalizer:
    def normalize(self, raw_results: list[RawNucleiResult]) -> list[Finding]:
        findings: list[Finding] = []
        for row in raw_results:
            finding_id = hashlib.sha1(
                f"{row.template_id}:{row.host}:{row.url}".encode(),
                usedforsecurity=False,
            ).hexdigest()
            findings.append(
                Finding(
                    finding_id=finding_id,
                    title=row.info_name,
                    target=row.host,
                    template_id=row.template_id,
                    severity=row.severity,
                    cvss_score=0.0,
                    confidence="unknown",
                    description=row.description or "No template description provided.",
                    evidence=row.extracted_results,
                    tags=row.tags,
                )
            )
        return findings
