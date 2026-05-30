from __future__ import annotations

import json
from pathlib import Path

from .models import AnalysisReport


def report_to_json(report: AnalysisReport, *, indent: int = 2) -> str:
    """Serialize a report to JSON text."""

    return json.dumps(report.to_dict(), ensure_ascii=False, indent=indent)


def report_to_text(report: AnalysisReport, *, top: int | None = None) -> str:
    """Render a human-readable report."""

    lines: list[str] = []
    lines.append("Campus SecWatch 检测报告")
    lines.append("=" * 60)
    lines.append(f"日志来源: {report.source}")
    lines.append(f"生成时间: {report.generated_at}")
    lines.append(f"日志总行数: {report.total_lines}")
    lines.append(f"成功解析: {report.parsed_lines}")
    lines.append(f"解析失败: {report.failed_lines}")
    lines.append(f"发现可疑 IP: {report.suspicious_ip_count}")
    lines.append(
        "风险统计: "
        f"高风险 {report.risk_summary.get('HIGH', 0)} | "
        f"中风险 {report.risk_summary.get('MEDIUM', 0)} | "
        f"低风险 {report.risk_summary.get('LOW', 0)} | "
        f"信息 {report.risk_summary.get('INFO', 0)}"
    )
    lines.append("")

    if not report.results:
        lines.append("未发现命中规则的可疑 IP。")
        return "\n".join(lines) + "\n"

    display_results = report.results[:top] if top else report.results
    for item in display_results:
        lines.append(
            f"[{item.risk_level}] {item.ip} | 分数: {item.risk_score} | "
            f"请求: {item.request_count} | 失败: {item.failed_count} | 唯一路径: {item.unique_path_count}"
        )
        if item.first_seen or item.last_seen:
            lines.append(f"  时间范围: {item.first_seen or '-'} -> {item.last_seen or '-'}")
        if item.sensitive_hits:
            preview = ", ".join(item.sensitive_hits[:8])
            suffix = " ..." if len(item.sensitive_hits) > 8 else ""
            lines.append(f"  敏感路径: {preview}{suffix}")
        if item.suspicious_user_agents:
            preview = "; ".join(item.suspicious_user_agents[:3])
            suffix = " ..." if len(item.suspicious_user_agents) > 3 else ""
            lines.append(f"  可疑 UA: {preview}{suffix}")
        for finding in item.findings:
            lines.append(f"  - {finding.title}: {finding.description} (+{finding.score})")
        lines.append("")

    if top and len(report.results) > top:
        lines.append(f"仅展示前 {top} 条结果，共 {len(report.results)} 条。")

    return "\n".join(lines).rstrip() + "\n"


def save_json_report(report: AnalysisReport, path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report_to_json(report), encoding="utf-8")
    return output


def save_text_report(report: AnalysisReport, path: str | Path, *, top: int | None = None) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report_to_text(report, top=top), encoding="utf-8")
    return output
