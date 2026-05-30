from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class RuleConfig:
    """Configurable thresholds and indicators for rule-based detection."""

    high_frequency_threshold: int = 80
    failure_threshold: int = 20
    scan_unique_paths_threshold: int = 30
    failed_status_codes: set[int] = field(default_factory=lambda: {400, 401, 403, 404, 429, 500, 502, 503})
    medium_risk_score: int = 40
    high_risk_score: int = 70
    sensitive_paths: list[str] = field(default_factory=lambda: [
        "/admin", "/administrator", "/login", "/wp-login.php", "/wp-admin",
        "/phpmyadmin", "/.env", "/.git", "/config.php", "/backup", "/db.sql",
        "/shell.php", "/etc/passwd", "/server-status", "/manager/html",
    ])
    suspicious_user_agents: list[str] = field(default_factory=lambda: [
        "sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus",
        "python-requests", "curl/", "wget/",
    ])

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> "RuleConfig":
        config = cls()
        for field_name in (
            "high_frequency_threshold",
            "failure_threshold",
            "scan_unique_paths_threshold",
            "medium_risk_score",
            "high_risk_score",
        ):
            if field_name in data:
                value = int(data[field_name])
                if value < 0:
                    raise ValueError(f"{field_name} must be non-negative")
                setattr(config, field_name, value)

        if "failed_status_codes" in data:
            config.failed_status_codes = {int(code) for code in data["failed_status_codes"]}
        if "sensitive_paths" in data:
            config.sensitive_paths = [str(path).lower() for path in data["sensitive_paths"]]
        if "suspicious_user_agents" in data:
            config.suspicious_user_agents = [str(ua).lower() for ua in data["suspicious_user_agents"]]
        return config


def load_rule_config(path: str | Path | None = None) -> RuleConfig:
    """Load rule config from JSON; fall back to defaults if no path is provided."""

    if path is None:
        return RuleConfig()
    config_path = Path(path)
    with config_path.open("r", encoding="utf-8") as fp:
        data = json.load(fp)
    if not isinstance(data, dict):
        raise ValueError("Rule config must be a JSON object")
    return RuleConfig.from_mapping(data)
