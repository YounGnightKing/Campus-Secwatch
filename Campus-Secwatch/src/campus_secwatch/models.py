from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional


@dataclass(slots=True)
class LogEntry:
    """A parsed web access log record."""

    ip: str
    timestamp: str
    method: str
    path: str
    status_code: int
    size: int
    raw: str
    user_agent: str = ""
    referer: str = ""
    parsed_at: Optional[datetime] = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["parsed_at"] = self.parsed_at.isoformat() if self.parsed_at else None
        return data


@dataclass(slots=True)
class Finding:
    """A rule finding for a source IP."""

    rule_id: str
    title: str
    severity: str
    description: str
    score: int
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IpAnalysis:
    """Aggregated analysis result for a source IP."""

    ip: str
    request_count: int
    failed_count: int
    unique_path_count: int
    status_counts: dict[int, int]
    methods: dict[str, int]
    first_seen: str | None
    last_seen: str | None
    sensitive_hits: list[str]
    suspicious_user_agents: list[str]
    findings: list[Finding]
    risk_score: int
    risk_level: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status_counts"] = {str(k): v for k, v in self.status_counts.items()}
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


@dataclass(slots=True)
class AnalysisReport:
    """Full analysis report."""

    source: str
    total_lines: int
    parsed_lines: int
    failed_lines: int
    suspicious_ip_count: int
    risk_summary: dict[str, int]
    results: list[IpAnalysis]
    generated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "total_lines": self.total_lines,
            "parsed_lines": self.parsed_lines,
            "failed_lines": self.failed_lines,
            "suspicious_ip_count": self.suspicious_ip_count,
            "risk_summary": self.risk_summary,
            "results": [item.to_dict() for item in self.results],
            "generated_at": self.generated_at,
        }
