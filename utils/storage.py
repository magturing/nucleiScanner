from __future__ import annotations

import json
from pathlib import Path

import aiosqlite

from core.models import Finding


class ScanMemoryStore:
    def __init__(self, sqlite_path: str) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)

    async def init(self) -> None:
        async with aiosqlite.connect(self.sqlite_path) as db:
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    template_id TEXT,
                    target TEXT,
                    severity TEXT,
                    cluster_key TEXT,
                    payload TEXT
                )
                """
            )
            await db.commit()

    async def save_findings(self, findings: list[Finding]) -> None:
        async with aiosqlite.connect(self.sqlite_path) as db:
            for f in findings:
                await db.execute(
                    """
                    INSERT OR REPLACE INTO findings
                    (finding_id, template_id, target, severity, cluster_key, payload)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.finding_id,
                        f.template_id,
                        f.target,
                        f.severity,
                        f.cluster_key,
                        json.dumps(f.__dict__),
                    ),
                )
            await db.commit()

    async def load_previous_findings(self, targets: list[str]) -> list[Finding]:
        if not targets:
            return []
        placeholders = ",".join("?" * len(targets))
        query = f"SELECT payload FROM findings WHERE target IN ({placeholders})"
        findings: list[Finding] = []
        async with aiosqlite.connect(self.sqlite_path) as db:
            async with db.execute(query, targets) as cursor:
                async for row in cursor:
                    payload = json.loads(row[0])
                    findings.append(Finding(**payload))
        return findings
