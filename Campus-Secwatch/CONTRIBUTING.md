# 贡献指南

欢迎参与 Campus SecWatch 的规则库、日志解析器、可视化界面和文档建设。

## 开发流程

1. Fork 或克隆仓库。
2. 创建新分支：`git checkout -b feature/your-feature`。
3. 修改代码并添加测试。
4. 运行：`pytest`。
5. 提交 Pull Request。

## 代码建议

- 检测规则应尽量保持可解释，避免只输出笼统结论。
- 新增日志格式时，请补充对应的解析测试。
- 新增风险规则时，请说明命中条件、分数权重和误报风险。

## 规则调优建议

不同学校、实验室或服务节点访问量差异较大，建议根据真实流量调整：

- `high_frequency_threshold`
- `failure_threshold`
- `scan_unique_paths_threshold`
- 敏感路径关键词列表
- 风险等级分数线
