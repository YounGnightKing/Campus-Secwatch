from campus_secwatch.parser import parse_log_line, parse_log_lines


def test_parse_combined_log_line():
    line = '10.0.0.1 - - [25/Mar/2026:10:12:01 +0800] "GET /Admin?x=1 HTTP/1.1" 403 512 "-" "Mozilla/5.0"'
    entry = parse_log_line(line)
    assert entry is not None
    assert entry.ip == "10.0.0.1"
    assert entry.method == "GET"
    assert entry.path == "/admin"
    assert entry.status_code == 403
    assert entry.size == 512
    assert entry.user_agent == "Mozilla/5.0"


def test_parse_invalid_line_is_tolerated():
    entries, total, failed = parse_log_lines(["bad line", "\n"])
    assert entries == []
    assert total == 2
    assert failed == 2
