# 设计文档

> 设计文档以中文撰写。仓库当前实现了什么，见英文的
> [Architecture](../architecture.md) 与中文的 [架构说明](../architecture.zh-CN.md)。

本目录按演进顺序保存 DRA 的设计记录。文档描述各自成文时刻的设计意图；当前实现状态以根目录 [README](../../README.zh-CN.md) 的「当前状态」章节和代码为准。

| 文档 | 内容 |
|---|---|
| [v1-technical-proposal.zh-CN.md](v1-technical-proposal.zh-CN.md) | 初版技术方案：项目定位、10 个 Agent、LangGraph 流程、Evidence 系统、Windows Lab、API 与分阶段计划 |
| [v1-review-and-recommendations.zh-CN.md](v1-review-and-recommendations.zh-CN.md) | 对初版方案的评审意见：保留的设计、主要疑点、必须修改项与建议调整项 |
| [v2-integrated-design.zh-CN.md](v2-integrated-design.zh-CN.md) | 整合方案 v2，设计层面的主文档：11 个 Agent、Evidence Registrar 与 QA Auditor 分离、合规与攻击者模型、Tool Gateway、实验健康检查、实体状态机、失败分类与资源调度 |
| [frontend-design.zh-CN.md](frontend-design.zh-CN.md) | 前端详细设计方案：页面布局、信息架构、组件规划与数据模型 |

说明：

- v2 融合了 v1 技术方案与评审建议，章节里保留的「建议 #N」「来源」标注指向评审条目。
- `frontend-design.zh-CN.md` 在迁入本目录时修复了原文的 Markdown 转义损坏（`\#`、`\*`、`&#x20;` 等）与多余空行，文字内容未改动。
