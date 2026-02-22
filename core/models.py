from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class RawNucleiResult:
    template_id: str
    matcher_name: str | None
    info_name: str
    severity: str
    host: str
    url: str
    description: str | None
    tags: list[str]
    extracted_results: list[str]
    raw: dict[str, Any]


@dataclass(slots=True)
class Finding:
    finding_id: str
    title: str
    target: str
    template_id: str
    severity: str
    cvss_score: float
    confidence: str
    description: str
    evidence: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    remediation: list[str] = field(default_factory=list)
    exploitation_insight: str = ""
    business_risk: str = ""
    cluster_key: str = ""


@dataclass(slots=True)
class ScanMetadata:
    mode: str
    targets: list[str]
    started_at: datetime
    completed_at: datetime | None = None
    templates_used: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScanReport:
    metadata: ScanMetadata
    findings: list[Finding]
    summary: dict[str, Any]
