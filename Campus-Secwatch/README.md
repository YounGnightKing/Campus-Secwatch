# Campus SecWatch

Campus SecWatch 是一个面向校园网站、实验室服务器和中小型服务节点的轻量级日志威胁检测平台。项目基于 Python 实现，支持从常见 Nginx/Apache Web 访问日志中解析访问 IP、请求方法、访问路径、时间戳、状态码、响应大小、User-Agent 等字段，并通过规则检测高频访问、异常失败请求、敏感路径探测、目录扫描和可疑工具 User-Agent。

## 功能特性

- 自动解析常见 Web 访问日志：Common Log Format / Combined Log Format / 常见 Nginx 与 Apache 访问日志。
- 基于规则的威胁检测：高频请求、401/403/404 等失败响应、敏感路径探测、路径扫描、可疑 User-Agent。
- 风险评分与等级划分：按 IP 聚合分析，输出低 / 中 / 高风险等级。
- 多格式结果输出：支持控制台文本报告、JSON 文件和文本文件。
- Web 可视化面板：提供轻量 Flask 页面展示风险统计、可疑 IP 列表和命中规则。
- 工程化结构：包含配置文件、示例日志、单元测试、许可证和贡献说明，便于开源发布。

## 项目结构

```text
Campus-Secwatch/
├── config/
│   └── rules.json              # 检测规则和阈值配置
├── data/
│   └── sample_access.log       # 示例访问日志
├── docs/
│   └── USAGE.md                # 使用说明
├── reports/                    # 运行后保存报告，默认被 git 忽略
├── src/
│   └── campus_secwatch/
│       ├── analyzer.py         # 统计分析与风险评估
│       ├── cli.py              # 命令行入口
│       ├── models.py           # 数据模型
│       ├── parser.py           # 日志解析
│       ├── report.py           # 文本与 JSON 报告输出
│       ├── rules.py            # 规则配置加载
│       └── web.py              # Web 可视化面板
└── tests/                      # 单元测试
```

## 快速开始

### 1. 创建虚拟环境

```bash
python -m venv .venv
```

Windows PowerShell：

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS / Linux：

```bash
source .venv/bin/activate
```

### 2. 安装依赖

```bash
pip install -r requirements.txt
pip install -e .
```

### 3. 运行命令行检测

```bash
campus-secwatch analyze data/sample_access.log --format text
```

同时导出 JSON 与文本报告：

```bash
campus-secwatch analyze data/sample_access.log \
  --format both \
  --json-output reports/sample_report.json \
  --text-output reports/sample_report.txt
```

也可以直接使用 Python 模块运行：

```bash
python -m campus_secwatch analyze data/sample_access.log --format json --json-output reports/result.json
```

### 4. 启动 Web 可视化面板

```bash
campus-secwatch web data/sample_access.log --host 127.0.0.1 --port 5000
```

浏览器打开：

```text
http://127.0.0.1:5000
```

API 输出：

```text
http://127.0.0.1:5000/api/report
```

### 5. 运行测试

```bash
pytest
```

## 配置规则

检测阈值在 `config/rules.json` 中维护，可按实验环境调整：

```json
{
  "high_frequency_threshold": 80,
  "failure_threshold": 20,
  "scan_unique_paths_threshold": 30,
  "medium_risk_score": 40,
  "high_risk_score": 70
}
```

使用自定义配置：

```bash
campus-secwatch analyze data/sample_access.log --config config/rules.json --format both
```

## 输出示例

```text
Campus SecWatch 检测报告
============================================================
日志总行数: 149
成功解析: 147
解析失败: 2
发现可疑 IP: 3
高风险: 1 | 中风险: 1 | 低风险: 1

[HIGH] 10.0.0.25 | 分数: 85 | 请求: 95 | 失败: 24 | 唯一路径: 41
- 高频请求: 95 次请求超过阈值 80
- 异常失败请求: 24 次失败状态码命中
- 扫描行为: 访问 41 个不同路径
```

## GitHub 上传简要命令

若你的远程仓库是空仓库，可以在项目根目录执行：

```bash
git init
git add .
git commit -m "Initial commit: Campus SecWatch"
git branch -M main
git remote add origin https://github.com/YounGnightKing/Campus-Secwatch.git
git push -u origin main
```

如果远程仓库已有内容，先克隆仓库，再复制本项目文件进去：

```bash
git clone https://github.com/YounGnightKing/Campus-Secwatch.git
```

## 许可证

本项目采用 MIT License。详见 `LICENSE`。
