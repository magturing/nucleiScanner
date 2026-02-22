from __future__ import annotations

import asyncio

from ai.base import AIProvider
from core.models import Finding


class AIEngine:
    def __init__(self, provider: AIProvider) -> None:
        self.provider = provider

    async def enrich_findings(self, findings: list[Finding]) -> list[Finding]:
        return await asyncio.gather(*(self.provider.enrich_finding(f) for f in findings))

    async def prioritize_templates(
        self,
        targets: list[str],
        detected_tech: dict[str, list[str]],
        previous_findings: list[Finding],
    ) -> list[str]:
        return await self.provider.select_templates(targets, detected_tech, previous_findings)
