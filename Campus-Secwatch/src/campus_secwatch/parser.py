from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

from .models import LogEntry

# Supports common Apache/Nginx access logs:
# 127.0.0.1 - - [10/Oct/2000:13:55:36 +0800] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
COMBINED_LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?.*$'
)

REQUEST_PATTERN = re.compile(r'^(?P<method>[A-Z]+)\s+(?P<target>\S+)(?:\s+HTTP/\d(?:\.\d)?)?$')
TIME_FORMATS = ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S")


def _parse_time(value: str) -> datetime | None:
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def _normalize_path(target: str) -> str:
    if target == "*":
        return target
    parsed = urlsplit(target)
    path = parsed.path or "/"
    return path.lower()


def parse_log_line(line: str) -> LogEntry | None:
    """Parse one log line. Returns None when the line is unsupported."""

    line = line.rstrip("\n")
    if not line.strip():
        return None

    match = COMBINED_LOG_PATTERN.match(line)
    if not match:
        return None

    request = match.group("request") or ""
    request_match = REQUEST_PATTERN.match(request)
    if request_match:
        method = request_match.group("method")
        path = _normalize_path(request_match.group("target"))
    else:
        method = "UNKNOWN"
        path = "/"

    size_text = match.group("size")
    try:
        size = 0 if size_text == "-" else int(size_text)
    except ValueError:
        size = 0

    return LogEntry(
        ip=match.group("ip"),
        timestamp=match.group("time"),
        method=method,
        path=path,
        status_code=int(match.group("status")),
        size=size,
        referer=match.group("referer") or "",
        user_agent=match.group("agent") or "",
        raw=line,
        parsed_at=_parse_time(match.group("time")),
    )


def parse_log_lines(lines: Iterable[str]) -> tuple[list[LogEntry], int, int]:
    """Parse log lines and return (entries, total_lines, failed_lines)."""

    entries: list[LogEntry] = []
    total = 0
    failed = 0
    for line in lines:
        total += 1
        entry = parse_log_line(line)
        if entry is None:
            failed += 1
            continue
        entries.append(entry)
    return entries, total, failed


def parse_log_file(path: str | Path) -> tuple[list[LogEntry], int, int]:
    """Parse an access log file."""

    log_path = Path(path)
    with log_path.open("r", encoding="utf-8", errors="replace") as fp:
        return parse_log_lines(fp)
