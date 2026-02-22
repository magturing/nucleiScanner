from __future__ import annotations

import argparse
import asyncio
import logging
from collections import Counter
from datetime import datetime

from ai.engine import AIEngine
from ai.providers.local_provider import LocalHeuristicProvider
from core.config import load_config
from core.exceptions import ScannerError
from core.models import ScanMetadata, ScanReport
from reporting.normalizer import FindingNormalizer
from reporting.renderers import ReportRenderer
from scanner.fingerprinter import Fingerprinter
from scanner.nuclei_runner import NucleiRunner
from scanner.template_selector import TemplateSelector
from utils.logging_utils import configure_logging
from utils.security import sanitize_targets
from utils.storage import ScanMemoryStore

WARNING = (
    "Authorized use only. You must have explicit written permission to test targets. "
    "Unauthorized scanning is prohibited."
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="AI-powered Nuclei vulnerability scanner")
    parser.add_argument("--target", action="append", required=True, help="Target URL")
    parser.add_argument("--mode", choices=["quick", "full", "stealth", "custom"], default="quick")
    parser.add_argument("--templates", nargs="*", default=None, help="Custom templates for mode=custom")
    parser.add_argument("--ai", choices=["on", "off"], default="on")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--output-prefix", default="scan")
    return parser.parse_args()


async def run() -> int:
    args = parse_args()
    config = load_config(args.config)
    configure_logging(config.logging_level)
    logger = logging.getLogger("nucleiScanner")

    logger.warning(WARNING)
    targets = sanitize_targets(args.target)

    memory = ScanMemoryStore(config.storage.sqlite_path)
    await memory.init()
    previous_findings = await memory.load_previous_findings(targets)

    selector = TemplateSelector()
    base_templates = selector.select_by_mode(args.mode, args.templates)
    templates = selector.boost_from_history(base_templates, previous_findings)

    fingerprinter = Fingerprinter()
    detected_tech = await fingerprinter.detect_tech(targets)

    if args.ai == "on" and config.ai.enabled:
        if config.ai.provider == "openai":
            from ai.providers.openai_provider import OpenAIProvider

            provider = OpenAIProvider(config.ai.model, config.ai.temperature)
        else:
            provider = LocalHeuristicProvider()
        ai_engine = AIEngine(provider)
        ai_templates = await ai_engine.prioritize_templates(
            targets=targets,
            detected_tech=detected_tech,
            previous_findings=previous_findings,
        )
        templates = sorted(set(templates + ai_templates))
    else:
        ai_engine = AIEngine(LocalHeuristicProvider())

    metadata = ScanMetadata(mode=args.mode, targets=targets, started_at=datetime.utcnow())
    metadata.templates_used = templates

    runner = NucleiRunner(
        nuclei_binary=config.scanner.nuclei_binary,
        output_dir=config.scanner.output_dir,
        templates_path=config.scanner.templates_path,
        rate_limit=config.scanner.rate_limit,
        timeout=config.scanner.timeout,
        retries=config.scanner.retries,
    )
    raw_results = await runner.run(targets, templates, args.output_prefix)

    normalizer = FindingNormalizer()
    findings = normalizer.normalize(raw_results)
    findings = await ai_engine.enrich_findings(findings)

    deduped = {f.cluster_key or f.finding_id: f for f in findings}
    final_findings = list(deduped.values())
    await memory.save_findings(final_findings)

    metadata.completed_at = datetime.utcnow()
    severity_counts = Counter(f.severity.lower() for f in final_findings)
    report = ScanReport(
        metadata=metadata,
        findings=final_findings,
        summary={
            "detected_tech": detected_tech,
            "by_severity": dict(severity_counts),
            "total": len(final_findings),
        },
    )

    renderer = ReportRenderer(config.scanner.output_dir)
    json_path = renderer.to_json(report, args.output_prefix)
    md_path = renderer.to_markdown(report, args.output_prefix)
    html_path = renderer.to_html(report, args.output_prefix)

    logger.info("Scan complete. JSON=%s MD=%s HTML=%s", json_path, md_path, html_path)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(run()))
    except ScannerError as exc:
        print(f"[ERROR] {exc}")
        raise SystemExit(2) from exc
