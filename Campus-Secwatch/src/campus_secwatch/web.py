from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template_string

from .analyzer import analyze_file


HTML_TEMPLATE = r"""
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Campus SecWatch Dashboard</title>
  <style>
    :root { color-scheme: light; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f6f8fb; color: #1f2937; }
    header { background: #111827; color: white; padding: 28px 40px; }
    header h1 { margin: 0 0 8px; font-size: 30px; }
    header p { margin: 0; color: #d1d5db; }
    main { padding: 28px 40px 60px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: white; border-radius: 16px; padding: 18px; box-shadow: 0 8px 24px rgba(15, 23, 42, .08); }
    .card .label { color: #6b7280; font-size: 13px; }
    .card .value { font-size: 30px; font-weight: 700; margin-top: 8px; }
    .high { color: #b91c1c; }
    .medium { color: #b45309; }
    .low { color: #2563eb; }
    table { width: 100%; border-collapse: collapse; background: white; border-radius: 16px; overflow: hidden; box-shadow: 0 8px 24px rgba(15, 23, 42, .08); }
    th, td { padding: 12px 14px; border-bottom: 1px solid #e5e7eb; text-align: left; vertical-align: top; }
    th { background: #f3f4f6; color: #374151; font-size: 13px; text-transform: uppercase; letter-spacing: .02em; }
    tr:last-child td { border-bottom: none; }
    .badge { display: inline-block; border-radius: 999px; padding: 4px 9px; font-size: 12px; font-weight: 700; }
    .badge.HIGH { background: #fee2e2; color: #991b1b; }
    .badge.MEDIUM { background: #fef3c7; color: #92400e; }
    .badge.LOW { background: #dbeafe; color: #1e40af; }
    .badge.INFO { background: #e5e7eb; color: #374151; }
    .finding { margin: 0 0 6px; }
    .muted { color: #6b7280; font-size: 13px; }
    code { background: #f3f4f6; padding: 2px 6px; border-radius: 6px; }
  </style>
</head>
<body>
  <header>
    <h1>Campus SecWatch</h1>
    <p>校园网络日志威胁检测面板 · 来源：<code>{{ source }}</code></p>
  </header>
  <main>
    <section class="grid">
      <div class="card"><div class="label">日志总行数</div><div class="value">{{ total_lines }}</div></div>
      <div class="card"><div class="label">成功解析</div><div class="value">{{ parsed_lines }}</div></div>
      <div class="card"><div class="label">解析失败</div><div class="value">{{ failed_lines }}</div></div>
      <div class="card"><div class="label">可疑 IP</div><div class="value">{{ suspicious_ip_count }}</div></div>
      <div class="card"><div class="label">高风险</div><div class="value high">{{ risk_summary.HIGH }}</div></div>
      <div class="card"><div class="label">中风险</div><div class="value medium">{{ risk_summary.MEDIUM }}</div></div>
      <div class="card"><div class="label">低风险</div><div class="value low">{{ risk_summary.LOW }}</div></div>
    </section>

    <section class="card" style="margin-bottom: 18px;">
      <div class="label">API</div>
      <p>结构化检测结果可通过 <code>/api/report</code> 获取，便于后续对接可视化看板或其他安全系统。</p>
    </section>

    <table>
      <thead>
        <tr>
          <th>风险</th>
          <th>IP</th>
          <th>分数</th>
          <th>请求 / 失败 / 路径</th>
          <th>命中规则</th>
          <th>敏感路径</th>
        </tr>
      </thead>
      <tbody>
      {% for item in results %}
        <tr>
          <td><span class="badge {{ item.risk_level }}">{{ item.risk_level }}</span></td>
          <td><strong>{{ item.ip }}</strong><br><span class="muted">{{ item.first_seen or '-' }}<br>{{ item.last_seen or '-' }}</span></td>
          <td>{{ item.risk_score }}</td>
          <td>{{ item.request_count }} / {{ item.failed_count }} / {{ item.unique_path_count }}</td>
          <td>
            {% for finding in item.findings %}
              <p class="finding"><strong>{{ finding.title }}</strong>：{{ finding.description }}</p>
            {% endfor %}
          </td>
          <td>
            {% if item.sensitive_hits %}
              {{ item.sensitive_hits[:8] | join(', ') }}{% if item.sensitive_hits|length > 8 %} ...{% endif %}
            {% else %}
              <span class="muted">-</span>
            {% endif %}
          </td>
        </tr>
      {% else %}
        <tr><td colspan="6">未发现可疑 IP。</td></tr>
      {% endfor %}
      </tbody>
    </table>
  </main>
</body>
</html>
"""


def create_app(logfile: str | Path, config_path: str | Path | None = None) -> Flask:
    app = Flask(__name__)
    log_path = Path(logfile)

    def current_report() -> dict[str, Any]:
        report = analyze_file(log_path, config_path=config_path)
        return report.to_dict()

    @app.get("/")
    def index():
        data = current_report()
        data["source"] = escape(data["source"])
        return render_template_string(HTML_TEMPLATE, **data)

    @app.get("/api/report")
    def api_report():
        return jsonify(current_report())

    return app


def run_dashboard(
    logfile: str | Path,
    config_path: str | Path | None = None,
    host: str = "127.0.0.1",
    port: int = 5000,
    debug: bool = False,
) -> None:
    app = create_app(logfile, config_path=config_path)
    app.run(host=host, port=port, debug=debug)
