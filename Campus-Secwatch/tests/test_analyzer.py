from campus_secwatch.analyzer import analyze_entries
from campus_secwatch.models import LogEntry
from campus_secwatch.rules import RuleConfig


def make_entry(ip: str, path: str, status: int = 200, agent: str = "Mozilla/5.0") -> LogEntry:
    return LogEntry(
        ip=ip,
        timestamp="25/Mar/2026:10:00:00 +0800",
        method="GET",
        path=path,
        status_code=status,
        size=128,
        raw="raw",
        user_agent=agent,
    )


def test_sensitive_path_detection():
    report = analyze_entries([
        make_entry("10.0.0.1", "/admin", 403),
        make_entry("10.0.0.1", "/.env", 404),
    ], config=RuleConfig(failure_threshold=5, high_frequency_threshold=99, scan_unique_paths_threshold=99))
    assert report.suspicious_ip_count == 1
    item = report.results[0]
    assert item.ip == "10.0.0.1"
    assert any(f.rule_id == "SENSITIVE_PATH" for f in item.findings)
    assert item.risk_level in {"LOW", "MEDIUM", "HIGH"}


def test_path_scan_detection():
    entries = [make_entry("10.0.0.2", f"/x/{i}", 404, "Nikto/2.5") for i in range(8)]
    report = analyze_entries(entries, config=RuleConfig(failure_threshold=20, high_frequency_threshold=99, scan_unique_paths_threshold=5))
    item = report.results[0]
    rules = {f.rule_id for f in item.findings}
    assert "PATH_SCAN" in rules
    assert "SUSPICIOUS_USER_AGENT" in rules
