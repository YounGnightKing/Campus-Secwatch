# Campus SecWatch 使用说明

## 1. 输入日志格式

当前版本重点支持常见 Nginx / Apache 访问日志，例如：

```text
10.0.0.25 - - [25/Mar/2026:10:12:01 +0800] "GET /admin HTTP/1.1" 403 512 "-" "Mozilla/5.0"
```

可解析字段包括：

- IP 地址
- 访问时间
- HTTP 方法
- URL 路径
- HTTP 状态码
- 响应大小
- Referer
- User-Agent

解析失败的行不会导致程序退出，系统会统计失败数量并继续处理后续日志。

## 2. 命令行参数

```bash
campus-secwatch analyze <logfile> [options]
```

常用参数：

| 参数 | 说明 |
| --- | --- |
| `--config` | 指定规则配置文件，默认读取 `config/rules.json` |
| `--format` | 输出格式：`text`、`json`、`both` |
| `--json-output` | JSON 报告保存路径 |
| `--text-output` | 文本报告保存路径 |
| `--include-clean` | 输出未命中规则的正常 IP |
| `--top` | 文本报告中最多展示的 IP 数量 |

示例：

```bash
campus-secwatch analyze data/sample_access.log --format both --json-output reports/result.json --text-output reports/result.txt
```

## 3. Web 面板

```bash
campus-secwatch web data/sample_access.log --host 127.0.0.1 --port 5000
```

访问：

- Web 页面：`http://127.0.0.1:5000`
- JSON API：`http://127.0.0.1:5000/api/report`

## 4. 风险等级

默认规则：

| 风险等级 | 分数范围 |
| --- | --- |
| 高风险 | `>= 70` |
| 中风险 | `>= 40` 且 `< 70` |
| 低风险 | `>= 20` 且 `< 40` |
| 信息 | `< 20` |

风险分数综合考虑：请求频次、失败状态码次数、敏感路径命中、访问路径离散程度、可疑 User-Agent。
