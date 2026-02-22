from __future__ import annotations

from urllib.parse import urlparse

import httpx


class Fingerprinter:
    async def detect_tech(self, targets: list[str]) -> dict[str, list[str]]:
        output: dict[str, list[str]] = {}
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            for target in targets:
                technologies: set[str] = set()
                try:
                    response = await client.get(target)
                    server = response.headers.get("server", "")
                    powered = response.headers.get("x-powered-by", "")
                    blob = f"{server} {powered} {response.text[:6000]}".lower()
                    if "wordpress" in blob:
                        technologies.add("WordPress")
                    if "drupal" in blob:
                        technologies.add("Drupal")
                    if "cloudflare" in blob:
                        technologies.add("Cloudflare")
                    if "nginx" in blob:
                        technologies.add("Nginx")
                    if "apache" in blob:
                        technologies.add("Apache")
                except Exception:
                    pass
                if not technologies:
                    technologies.add(urlparse(target).netloc or "unknown")
                output[target] = sorted(technologies)
        return output
