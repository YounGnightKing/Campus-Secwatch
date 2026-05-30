# 中期报告需求与代码实现对应关系

| 报告需求 | 对应实现 |
| --- | --- |
| Web 访问日志自动解析，提取 IP、方法、路径、时间戳、状态码、响应大小 | `src/campus_secwatch/parser.py` |
| 高频请求检测 | `src/campus_secwatch/analyzer.py` 中 `HIGH_FREQUENCY` 规则 |
| 异常失败响应检测 | `FAILED_REQUESTS` 规则，默认统计 400/401/403/404/429/5xx |
| 敏感目录访问检测 | `SENSITIVE_PATH` 规则，配置在 `config/rules.json` |
| 目录扫描检测 | `PATH_SCAN` 规则，统计同一 IP 访问的唯一路径数 |
| 风险评分与低 / 中 / 高风险分级 | `RuleConfig` 与 `_risk_level()` |
| 文本报告与 JSON 结构化输出 | `src/campus_secwatch/report.py` |
| 命令行运行 | `src/campus_secwatch/cli.py` |
| Web 可视化展示 | `src/campus_secwatch/web.py` |
| 开源项目工程化 | `README.md`、`LICENSE`、`CONTRIBUTING.md`、`tests/`、`docs/` |

当前版本在报告原型基础上补充了 Web 面板、可疑 User-Agent 检测、配置化规则、测试用例和 GitHub 上传说明。
