from __future__ import annotations

from abc import ABC, abstractmethod


class ScannerPlugin(ABC):
    name: str

    @abstractmethod
    async def run(self, targets: list[str]) -> dict:
        """Run plugin scan and return normalized plugin findings."""
