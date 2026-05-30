from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .models import AnalysisReport, Finding, IpAnalysis, LogEntry
from .parser import parse_log_file
from .rules import RuleConfig, load_rule_config


def _risk_level(score: int, config: RuleConfig) -> str:
    if score >= config.high_risk_score:
        return "HIGH"
    if score >= config.medium_risk_score:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "INFO"


def _score_ratio(value: int, threshold: int, max_score: int) -> int:
    if threshold <= 0:
        return max_score if value > 0 else 0
    ratio = min(value / threshold, 2.0)
    return min(max_score, int(max_score * ratio))


def _match_sensitive_paths(paths: set[str], config: RuleConfig) -> list[str]:
    hits: set[str] = set()
    for path in paths:
        for indicator in config.sensitive_paths:
            normalized = indicator.lower()
            if path == normalized or path.startswith(normalized.rstrip("/") + "/"):
                hits.add(path)
                break
    return sorted(hits)


def _match_suspicious_agents(agents: list[str], config: RuleConfig) -> list[str]:
    hits: set[str] = set()
    for agent in agents:
        lower_agent = agent.lower()
        for indicator in config.suspicious_user_agents:
            if indicator.lower() in lower_agent:
                hits.add(agent)
                break
    return sorted(hits)


def analyze_entries(
    entries: list[LogEntry],
    *,
    source: str = "memory",
    total_lines: int | None = None,
    failed_lines: int = 0,
    config: RuleConfig | None = None,
    include_clean: bool = False,
) -> AnalysisReport:
    """Analyze parsed log entries and create a report."""

    config = config or RuleConfig()
    grouped: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in entries:
        grouped[entry.ip].append(entry)

    results: list[IpAnalysis] = []

    for ip, ip_entries in grouped.items():
        request_count = len(ip_entries)
        status_counts = Counter(entry.status_code for entry in ip_entries)
        method_counts = Counter(entry.method for entry in ip_entries)
        failed_count = sum(status_counts.get(code, 0) for code in config.failed_status_codes)
        paths = {entry.path for entry in ip_entries}
        unique_path_count = len(paths)
        sensitive_hits = _match_sensitive_paths(paths, config)
        suspicious_agents = _match_suspicious_agents([entry.user_agent for entry in ip_entries if entry.user_agent], config)
        parsed_times = sorted(entry.parsed_at for entry in ip_entries if entry.parsed_at is not None)
        first_seen = parsed_times[0].isoformat() if parsed_times else None
        last_seen = parsed_times[-1].isoformat() if parsed_times else None

        findings: list[Finding] = []
        score = 0

        if request_count >= config.high_frequency_threshold:
            rule_score = _score_ratio(request_count, config.high_frequency_threshold, 25)
            score += rule_score
            findings.append(Finding(
                rule_id="HIGH_FREQUENCY",
                title="高频请求",
                severity="MEDIUM",
                description=f"{ip} 请求次数为 {request_count}，达到或超过阈值 {config.high_frequency_threshold}。",
                score=rule_score,
                evidence={"request_count": request_count, "threshold": config.high_frequency_threshold},
            ))

        if failed_count >= config.failure_threshold:
            rule_score = _score_ratio(failed_count, config.failure_threshold, 25)
            score += rule_score
            findings.append(Finding(
                rule_id="FAILED_REQUESTS",
                title="异常失败请求",
                severity="MEDIUM",
                description=f"{ip} 命中失败状态码 {failed_count} 次，可能存在暴力尝试或资源探测。",
                score=rule_score,
                evidence={"failed_count": failed_count, "failed_status_codes": sorted(config.failed_status_codes)},
            ))

        if sensitive_hits:
            rule_score = min(30, 15 + len(sensitive_hits) * 5)
            score += rule_score
            findings.append(Finding(
                rule_id="SENSITIVE_PATH",
                title="敏感路径探测",
                severity="HIGH" if len(sensitive_hits) >= 3 else "MEDIUM",
                description=f"{ip} 访问了 {len(sensitive_hits)} 个敏感路径。",
                score=rule_score,
                evidence={"paths": sensitive_hits[:20]},
            ))

        if unique_path_count >= config.scan_unique_paths_threshold:
            rule_score = _score_ratio(unique_path_count, config.scan_unique_paths_threshold, 25)
            score += rule_score
            findings.append(Finding(
                rule_id="PATH_SCAN",
                title="目录扫描 / 批量探测",
                severity="HIGH",
                description=f"{ip} 访问了 {unique_path_count} 个不同路径，达到或超过阈值 {config.scan_unique_paths_threshold}。",
                score=rule_score,
                evidence={"unique_path_count": unique_path_count, "threshold": config.scan_unique_paths_threshold},
            ))

        if suspicious_agents:
            rule_score = min(20, 8 + len(suspicious_agents) * 4)
            score += rule_score
            findings.append(Finding(
                rule_id="SUSPICIOUS_USER_AGENT",
                title="可疑 User-Agent",
                severity="LOW",
                description=f"{ip} 使用了疑似扫描器或脚本工具的 User-Agent。",
                score=rule_score,
                evidence={"user_agents": suspicious_agents[:10]},
            ))

        score = min(score, 100)
        risk_level = _risk_level(score, config)
        analysis = IpAnalysis(
            ip=ip,
            request_count=request_count,
            failed_count=failed_count,
            unique_path_count=unique_path_count,
            status_counts=dict(sorted(status_counts.items())),
            methods=dict(sorted(method_counts.items())),
            first_seen=first_seen,
            last_seen=last_seen,
            sensitive_hits=sensitive_hits,
            suspicious_user_agents=suspicious_agents,
            findings=findings,
            risk_score=score,
            risk_level=risk_level,
        )
        if include_clean or findings:
            results.append(analysis)

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    results.sort(key=lambda item: (order.get(item.risk_level, 9), -item.risk_score, -item.request_count, item.ip))
    risk_summary = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for item in results:
        risk_summary[item.risk_level] = risk_summary.get(item.risk_level, 0) + 1

    return AnalysisReport(
        source=source,
        total_lines=total_lines if total_lines is not None else len(entries),
        parsed_lines=len(entries),
        failed_lines=failed_lines,
        suspicious_ip_count=sum(1 for item in results if item.findings),
        risk_summary=risk_summary,
        results=results,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )


def analyze_file(
    log_path: str | Path,
    *,
    config_path: str | Path | None = None,
    include_clean: bool = False,
) -> AnalysisReport:
    """Parse and analyze a log file."""

    config = load_rule_config(config_path)
    entries, total_lines, failed_lines = parse_log_file(log_path)
    return analyze_entries(
        entries,
        source=str(log_path),
        total_lines=total_lines,
        failed_lines=failed_lines,
        config=config,
        include_clean=include_clean,
    )
