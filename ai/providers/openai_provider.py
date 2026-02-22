from __future__ import annotations

import json
import os

from openai import AsyncOpenAI

from ai.base import AIProvider
from core.exceptions import AIProcessingError
from core.models import Finding


class OpenAIProvider(AIProvider):
    def __init__(self, model: str, temperature: float) -> None:
        api_key = os.getenv("OPENAI_API_KEY")
        if not api_key:
            raise AIProcessingError("OPENAI_API_KEY is required when provider=openai")
        self.client = AsyncOpenAI(api_key=api_key)
        self.model = model
        self.temperature = temperature

    async def enrich_finding(self, finding: Finding) -> Finding:
        prompt = (
            "Return JSON with keys: cvss_score (0-10), confidence, business_risk, "
            "safe_exploitation_insight, remediation(list), dedupe_cluster_key. "
            f"Finding: {json.dumps(finding.__dict__, default=str)}"
        )
        try:
            response = await self.client.responses.create(
                model=self.model,
                temperature=self.temperature,
                input=prompt,
            )
            data = json.loads(response.output_text)
        except Exception as exc:  # noqa: BLE001
            raise AIProcessingError(f"OpenAI enrichment failed: {exc}") from exc

        finding.cvss_score = float(data.get("cvss_score", finding.cvss_score))
        finding.confidence = str(data.get("confidence", finding.confidence))
        finding.business_risk = str(data.get("business_risk", finding.business_risk))
        finding.exploitation_insight = str(data.get("safe_exploitation_insight", ""))
        finding.remediation = list(data.get("remediation", finding.remediation))
        finding.cluster_key = str(data.get("dedupe_cluster_key", finding.cluster_key))
        return finding

    async def select_templates(
        self,
        targets: list[str],
        detected_tech: dict[str, list[str]],
        previous_findings: list[Finding],
    ) -> list[str]:
        prompt = (
            "Return JSON array of nuclei template ids ordered by risk priority. "
            f"Targets={targets}, tech={detected_tech}, "
            f"previous={[f.template_id for f in previous_findings]}"
        )
        try:
            response = await self.client.responses.create(
                model=self.model,
                temperature=0,
                input=prompt,
            )
            selected = json.loads(response.output_text)
        except Exception as exc:  # noqa: BLE001
            raise AIProcessingError(f"OpenAI template selection failed: {exc}") from exc
        return [str(item) for item in selected][:100]
