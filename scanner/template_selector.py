from __future__ import annotations

from core.models import Finding


class TemplateSelector:
    MODE_TEMPLATE_MAP = {
        "quick": ["http/exposures", "http/misconfiguration"],
        "full": ["cves", "vulnerabilities", "misconfiguration", "exposed-panels"],
        "stealth": ["http/misconfiguration", "http/default-logins"],
    }

    def select_by_mode(self, mode: str, custom_templates: list[str] | None = None) -> list[str]:
        if custom_templates:
            return custom_templates
        return self.MODE_TEMPLATE_MAP.get(mode, self.MODE_TEMPLATE_MAP["quick"])

    def boost_from_history(self, base_templates: list[str], findings: list[Finding]) -> list[str]:
        boosted = list(base_templates)
        if any(f.severity.lower() in {"high", "critical"} for f in findings):
            boosted.extend(["http/vulnerabilities", "network/cves"])
        return sorted(set(boosted))
