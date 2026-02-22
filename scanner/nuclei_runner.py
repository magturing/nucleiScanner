from __future__ import annotations

import asyncio
import json
from pathlib import Path

from core.exceptions import NucleiExecutionError
from core.models import RawNucleiResult


class NucleiRunner:
    def __init__(
        self,
        nuclei_binary: str,
        output_dir: str,
        templates_path: str,
        rate_limit: int,
        timeout: int,
        retries: int,
    ) -> None:
        self.nuclei_binary = nuclei_binary
        self.output_dir = Path(output_dir)
        self.templates_path = templates_path
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.retries = retries
        self.output_dir.mkdir(parents=True, exist_ok=True)

    async def run(
        self,
        targets: list[str],
        templates: list[str],
        scan_name: str,
    ) -> list[RawNucleiResult]:
        targets_file = self.output_dir / f"{scan_name}.targets.txt"
        output_file = self.output_dir / f"{scan_name}.nuclei.jsonl"
        targets_file.write_text("\n".join(targets), encoding="utf-8")

        cmd = [
            self.nuclei_binary,
            "-l",
            str(targets_file),
            "-jsonl",
            "-o",
            str(output_file),
            "-rate-limit",
            str(self.rate_limit),
            "-timeout",
            str(self.timeout),
            "-retries",
            str(self.retries),
            "-silent",
        ]
        for template in templates:
            cmd.extend(["-t", template])
        if self.templates_path:
            cmd.extend(["-tp", self.templates_path])

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _stdout, stderr = await process.communicate()
        if process.returncode != 0:
            raise NucleiExecutionError(stderr.decode("utf-8", errors="ignore").strip())
        return self._parse_jsonl(output_file)

    @staticmethod
    def _parse_jsonl(path: Path) -> list[RawNucleiResult]:
        results: list[RawNucleiResult] = []
        if not path.exists():
            return results
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                row = json.loads(line)
                info = row.get("info", {})
                results.append(
                    RawNucleiResult(
                        template_id=row.get("template-id", "unknown"),
                        matcher_name=row.get("matcher-name"),
                        info_name=info.get("name", "Unnamed finding"),
                        severity=info.get("severity", "info"),
                        host=row.get("host", ""),
                        url=row.get("matched-at", row.get("host", "")),
                        description=info.get("description"),
                        tags=info.get("tags", []),
                        extracted_results=row.get("extracted-results", []),
                        raw=row,
                    )
                )
        return results
