from __future__ import annotations

from abc import ABC, abstractmethod

from core.models import Finding


class AIProvider(ABC):
    @abstractmethod
    async def enrich_finding(self, finding: Finding) -> Finding:
        """Apply AI reasoning to improve finding quality."""

    @abstractmethod
    async def select_templates(
        self,
        targets: list[str],
        detected_tech: dict[str, list[str]],
        previous_findings: list[Finding],
    ) -> list[str]:
        """Suggest prioritized templates by risk and stack context."""
