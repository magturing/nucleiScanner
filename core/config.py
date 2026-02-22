from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError

from core.exceptions import ConfigError


class AIConfig(BaseModel):
    enabled: bool = True
    provider: Literal["openai", "local"] = "openai"
    model: str = "gpt-4o-mini"
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)


class ScannerConfig(BaseModel):
    nuclei_binary: str = "nuclei"
    templates_path: str = ""
    output_dir: str = "outputs"
    rate_limit: int = 150
    timeout: int = 600
    retries: int = 1


class StorageConfig(BaseModel):
    sqlite_path: str = "data/scans.db"
    enable_memory: bool = True


class AppConfig(BaseModel):
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    logging_level: str = "INFO"


def load_config(path: str | Path) -> AppConfig:
    try:
        with Path(path).expanduser().open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        return AppConfig.model_validate(data)
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {path}") from exc
    except (yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc
