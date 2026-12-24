# 路线图

DRA 按纵向切片推进：每项能力都带测试，并接入研究图中的真实路径。本页记录平台当前的位置和下一步计划，设计依据见 [`docs/design/`](design/README.md)。

## 已完成

- [x] 静态分析工具链：PE 解析、字符串提取、IOCTL 与分发处理函数提取（capstone）、攻击面提取、按 METHOD 生成 PoC 源码。
- [x] 19 节点 LangGraph 流水线，状态只保存引用。
- [x] 可落地的假设生成：必须引用 observation id 并给出可证伪判据，被拒草稿有记录。
- [x] 反汇编支撑的逆向 Agent。
- [x] 证据系统：证据 kind、带确定性降级规则的 E0–E7 强度、血缘。
- [x] QA 审核器：结构规则 → 确定性证据闸门 → LLM 复核。
- [x] Tool Gateway：策略、审批、审计日志、幂等键、工件哈希。
- [x] WinDbg 崩溃分析：`!analyze -v` 解析、缺陷分类、root cause、影响、可利用性。
- [x] VirtualBox 实验后端、实验前健康检查、虚拟机指纹。
- [x] Anthropic 提供方与分档路由，以及确定性 mock 回退。
- [x] FastAPI 服务端、React 控制台、本地 JSON 与工件存储。
- [x] `DraTestDriver` 靶子驱动、编译脚本、安装脚本与端到端验证指南。

## 下一步

- [ ] 在 `lab_execute` 后面接入机内执行框架：部署 PoC、在一次性 VM 中运行、收集 dump。
- [ ] 用 `DraTestDriver` 在真实 VirtualBox 客户机中跑通动态链路：编译 → 运行 → 崩溃 → `kd.exe` → 分析 → 通过 QA 闸门的 finding。
- [ ] 遥测采集，以及 visibility、detection、robustness 评估节点。
- [ ] 由 LLM 驱动的 planner 与 input_generation 节点。
- [ ] Web 控制台的浏览器端到端测试。

## 后续

- [ ] 在现有存储接口后接入 Postgres / 对象存储适配器。
- [ ] 在 `LabProvider` 接口后扩展更多实验后端。
- [ ] 基于已存工件的重放包与实验重放。
- [ ] 多用户授权（OIDC）与审批流。
- [ ] 检测产品评估矩阵（visibility × detection × robustness），含阳性与阴性对照。

## 不变的约束

- 结论需要缺陷级、锚定到真实位置的证据。
- 未知保持未知；零条假设与零条 finding 都是合法结果。
- 模型不进入执行路径；每次工具调用都有审计。
- 实验只在你控制的隔离 VM 中进行，目标必须已授权。
