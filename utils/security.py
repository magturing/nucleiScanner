from __future__ import annotations

import re
from urllib.parse import urlparse

from core.exceptions import InputValidationError

URL_REGEX = re.compile(r"^https?://[a-zA-Z0-9.-]+(:\d+)?(/.*)?$")


def sanitize_targets(raw_targets: list[str]) -> list[str]:
    targets: list[str] = []
    for target in raw_targets:
        candidate = target.strip()
        if not URL_REGEX.match(candidate):
            raise InputValidationError(f"Invalid target URL: {target}")
        parsed = urlparse(candidate)
        if parsed.scheme not in {"http", "https"}:
            raise InputValidationError(f"Unsupported scheme: {target}")
        if any(token in candidate for token in [";", "&&", "|", "`", "$("]):
            raise InputValidationError(f"Blocked command injection token in target: {target}")
        targets.append(candidate)
    if not targets:
        raise InputValidationError("At least one valid target is required")
    return sorted(set(targets))
