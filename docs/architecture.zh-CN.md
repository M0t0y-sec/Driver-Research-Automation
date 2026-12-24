# 架构说明

本文描述仓库当前实现。前瞻性的设计记录在 [`docs/design/`](design/README.md)。

![DRA 系统架构](assets/architecture.svg)

## 1. 系统组成

DRA 由三部分组成：

| 部分 | 路径 | 技术栈 |
|---|---|---|
| 后端 API 与研究流水线 | `server/` | Python 3.12+、FastAPI、LangGraph、Pydantic v2 |
| Web 控制台 | `web/` | Vite、React 18、TypeScript、TanStack Query |
| 实验室靶子驱动 | `lab/dra-test-driver/` | WDM 内核驱动、Visual Studio 2022 + WDK |

```mermaid
flowchart LR
    subgraph Client["Web console (web/)"]
        UI["React 18 + Vite + TypeScript<br/>runs, findings, evidence, QA, lab pages"]
    end

    subgraph Server["DRA server (server/)"]
        API["FastAPI routers<br/>/projects /targets /research /lab ..."]
        GRAPH["LangGraph research pipeline<br/>19 nodes"]
        GATEWAY["Tool Gateway<br/>policy · approval · audit · idempotency"]
        EVIDENCE["Evidence store + QA gate<br/>kinds · E0–E7 · lineage"]
        STORE[("Local JSON + artifacts")]
    end

    LLM["LLM provider<br/>Anthropic or deterministic mock"]
    VBOX["VirtualBox provider<br/>VBoxManage · health check · kd.exe"]
    TARGET["Target .sys driver"]

    UI -->|"/api (Vite dev proxy)"| API
    API --> GRAPH
    API --> STORE
    GRAPH --> GATEWAY
    GRAPH --> LLM
    GRAPH --> EVIDENCE
    EVIDENCE --> STORE
    GATEWAY --> TARGET
    GATEWAY --> VBOX
```

图状态 `ResearchState`（`server/dra/graph/state.py`）只保存 ID、摘要、状态和路由字段。大型记录存放在存储层，Agent 通过 `AgentOps`（`server/dra/agents/_ops.py`）读写。流水线定义在 `server/dra/graph/subgraphs/research.py`。

## 2. 研究流水线

![DRA 研究流水线](assets/pipeline.svg)

图按以下顺序执行 19 个节点：

```text
planner → recon → reverse → hypothesis → hypothesis_ranking
        → input_generation → experiment_planner → validation
        → triage → root_cause → impact → exploitability
        → evidence_registrar → telemetry → visibility → detection
        → robustness → qa_auditor → reporter
```

| 节点 | 模块 | 当前实现 |
|---|---|---|
| `planner` | `agents/planner.py` | 拒绝未设置 `authorized_use=true` 的项目；记录研究计划。 |
| `recon` | `agents/recon.py` | 通过 Tool Gateway 运行 `analyze_pe`、`static_strings`、`attack_surface_extract`；写入结构化 Observation 与 AttackSurface。 |
| `reverse` | `agents/reverse.py` | 用 capstone 反汇编 IOCTL 分发处理函数及其可达辅助函数，向模型请求结构化 functions/dataflow 结论，再丢弃清单中不存在的符号或指令 RVA。 |
| `hypothesis` | `agents/hypothesis.py` | 模型生成的假设必须引用本轮真实存在的 observation id，并附带 `falsification` 判据；其余进入 `hypothesis_rejected`。返回零条假设是合法结果。 |
| `hypothesis_ranking` | `agents/hypothesis.py` | 按评分分项对已落地的假设排序，选出候选。 |
| `input_generation` | `agents/input_generation.py` | 占位节点。 |
| `experiment_planner` | `agents/experiment.py` | 为排名最高的假设写入 `ExperimentPlan`。 |
| `validation` | `agents/validation.py` | 收集本轮研究已记录的崩溃记录，不伪造崩溃。 |
| `triage` | `agents/triage.py` | 解析 WinDbg `!analyze -v` 文本，分类缺陷、归因模块，并登记缺陷级 `crash` 证据。 |
| `root_cause` | `agents/triage.py` | 写入 `RootCause`：类别、函数、指令区域、触发条件、可复现性。全程确定性。 |
| `impact` | `agents/triage.py` | 结合威胁行为者与可利用性输入，写入 `SecurityImpact`。全程确定性。 |
| `exploitability` | `agents/triage.py` | 写入 `ExploitabilityAssessment`（theoretical / plausible / demonstrated）。全程确定性。 |
| `evidence_registrar` | `agents/evidence_registrar.py` | 登记带证据类型、强度与血缘的 `Evidence` 记录。 |
| `telemetry` | `agents/telemetry.py` | 占位节点。 |
| `visibility` | `agents/detection.py` | 写入明确的「未执行动态实验」VisibilityResult。 |
| `detection` | `agents/detection.py` | 占位节点。 |
| `robustness` | `agents/detection.py` | 占位节点。 |
| `qa_auditor` | `agents/qa_auditor.py` | 把排名最高的假设构建为候选 finding，运行三阶段 QA 审核，并按裁决设置 finding 状态。 |
| `reporter` | `agents/reporter.py` | 为该轮 finding 生成报告内容。 |

triage、root_cause、impact、exploitability 四个节点完全在本地确定性执行：不调用 LLM，不调用实验环境，不访问网络。缺少可读分析的崩溃会产出显式的 `unknown` 记录。

## 3. 证据系统与 QA 闸门

证据沿两个独立维度分类。

**证明什么**（`server/dra/evidence/kinds.py`）：

| kind | 含义 |
|---|---|
| `surface` | 接口存在：设备名、IOCTL 常量、MajorFunction 赋值、导入原语 |
| `sink` | 攻击者输入可达的具体危险操作（拷贝 sink、未校验索引） |
| `control_flow` | 具体路径或缺失的检查（缺少 probe、越界检查、溢出表达式） |
| `crash` | 与攻击者输入关联的真实崩溃栈 / bugcheck |
| `root_cause` | 缺陷成因已定位 |
| `impact` | 安全影响已确认 |

`DEFECT_KINDS = {sink, control_flow, crash}`。攻击面事实可以有力地证明接口存在，无法证明某条路径对攻击者输入处理不当。

**证据有多强**（`server/dra/evidence/strength.py`）：

| 等级 | 含义 |
|---|---|
| E0 | LLM 观点 |
| E1 | 静态观察 |
| E2 | 动态观察 |
| E3 | 可复现信号 |
| E4 | 崩溃 / dump |
| E5 | 关联 root cause |
| E6 | 安全影响已确认 |
| E7 | QA 通过 |

审核时会从结构化字段重新推导等级，并执行降级规则：缺少 `source_artifact_hash` 或位置不可用降一级；仅基于导入表的材料最高 E1；攻击面材料最高 E2。

QA 审核器（`server/dra/qa/auditor.py`）分三个阶段：

1. **结构规则** —— 任一规则失败直接返回 `retry`，不调用 LLM。
2. **确定性证据闸门**（`server/dra/qa/rules.py` 中的 `evaluate_finding_gate`）—— 否决时直接判 `inconclusive`，不咨询 LLM。finding 需要可用位置、至少一条锚定到真实位置的缺陷级证据、足够的有效强度（E2 以上，或带真实位置的 E1），并且支撑材料不能仅来自导入表。
3. **LLM 复核** —— 只有通过闸门才进入。模型可以确认 `pass`，也可以给出更严格的结果；缺失或格式错误的裁决默认 `inconclusive`。

裁决与状态的映射：`pass → qa_pass`、`retry → evidence_review`、`reject → false_positive`、`inconclusive → needs_human`。

## 4. Tool Gateway

`server/dra/tools/gateway.py` 是 Agent 调用工具的唯一路径。每次调用是一个 `ToolRequest`，携带项目、目标、调用方、参数和幂等键。网关执行策略检查、处理需要审批的工具、记录带结果和工件哈希的 `ToolRun`，并写入审计日志。

内置工具（`server/dra/tools/tools/`）：

| 工具 | 风险 | 功能 |
|---|---|---|
| `analyze_pe` | low | 通过 pefile 解析 PE 头、节表、导入表、导出表 |
| `ingest_target` | low | 计算样本哈希并登记到工件存储 |
| `static_strings` | low | 提取可打印 ASCII / UTF-16LE 字符串 |
| `ioctl_extract` | low | 通过 capstone 定位 `DriverEntry` 与 `IRP_MJ_DEVICE_CONTROL` 处理函数，枚举 IOCTL code、设备名与安全相关导入 |
| `attack_surface_extract` | low | 从 PE 与 IOCTL 事实推导攻击面条目；证据不足时可达性保持 `unknown` |
| `poc_generate` | high | 为 IOCTL 生成可编译的 C 源码，按 METHOD 处理缓冲区，附编译命令与运行前提。只生成源码，不执行。 |
| `lab_health_check` | medium | 针对已配置的实验后端运行实验前健康检查 |
| `lab_create_snapshot` | medium | 在已配置的实验虚拟机上创建快照 |
| `lab_execute` | high | 在机内执行框架就绪前返回 `not_available` |

## 5. LLM 层

`server/dra/llm/` 定义了模型提供方接口与任务路由。每个 LLM 任务从 `router.py` 的 `ROUTING_TABLE` 获取档位（`small`、`mid`、`large`）和温度。

- `DRA_LLM_PROVIDER=mock`（默认）—— 确定性输出，不访问网络。
- `DRA_LLM_PROVIDER=anthropic` —— 真实 Claude 调用，需要 `DRA_ANTHROPIC_API_KEY`（或 `ANTHROPIC_API_KEY`）。缺少密钥或提供方未知时记录告警，并回退到 mock 客户端。

不可信材料进入提示词前先经 `server/dra/untrusted/wrapper.py` 处理：超过 16 KB 截断，标记疑似指令的片段，并把载荷包进 `<UNTRUSTED_DATA>` 信封。

## 6. 实验环境与崩溃分析

`server/dra/lab/` 定义实验后端抽象，包含 VirtualBox 实现（`virtualbox.py`，通过 `VBoxManage` 操作）和未配置真实后端时使用的显式不可用实现。VirtualBox 实现覆盖虚拟机查询、快照创建/恢复、启停、内核调试串口配置和虚拟机指纹。

实验前健康检查（`lab/health.py`）验证以下项目：

- `VBoxManage` 存在且能输出版本
- 已配置的虚拟机存在且处于可用状态（`poweroff` / `saved`）
- 已配置的金标准快照存在
- COM1 已接到宿主机管道，用于内核调试
- 已安装 `kd.exe`（PATH、`DRA_KD_PATH` 或 Windows Kits 目录）

`server/dra/triage/` 把 WinDbg `!analyze -v` 文本转成结构化结果，不依赖 LLM：`parse_windbg_analysis` → `classify_defect` → `assess_impact` → `assess_exploitability`。

## 7. 存储与 API

存储由本地 JSON 和按内容寻址的文件系统工件存储组成（`server/dra/storage/`）。数据目录（默认 `artifacts/data`）下每种记录各有目录：projects、targets、research、observations、hypotheses、experiments、crashes、evidence、findings、qa_reviews、approvals、tool_runs、visibility、detection、robustness 等，另有 `audit.log.jsonl`。上传的目标与工件存放在 `artifacts/artefacts`。

FastAPI 路由（`server/dra/api/`）提供：

| 领域 | 接口 |
|---|---|
| 健康与概览 | `GET /health`、`GET /dashboard` |
| 项目 | `POST /projects`、`GET /projects`、`GET /projects/{id}`、`GET /projects/{id}/lineage` |
| 目标 | `POST /targets`（multipart 上传）、`GET /targets`、`GET /targets/{id}` |
| 研究 | `POST /research/start`、`GET /research`、`GET /research/{id}`、`POST /research/{id}/cancel` |
| 读取 | `GET /hypotheses…`、`/experiments`、`/findings…`（含 `/evidence-chain`、`/replay-bundle`）、`/evidence…`、`/qa-reviews`、`/approvals…`、`/tool-runs…`、`/visibility`、`/detection-results`、`/robustness-results` |
| 实验环境 | `GET /lab/health`、`GET /lab/snapshots`、`GET /lab/vms` |

项目创建时必须设置 `authorized_use: true`，之后才能上传目标或启动研究。

## 8. Web 控制台

`web/src/router.tsx` 定义路由：dashboard、projects、targets、hypotheses、experiments、research runs、findings（含 evidence-chain 与 replay 视图）、evidence、detection、lab、approvals、QA reviews、agents、tools、settings。客户端（`src/api/client.ts`）请求 `/api/...`，Vite 开发服务器把请求前缀 `/api` 去掉后代理到 `http://127.0.0.1:8000`。

## 9. 测试

`server/tests/` 是 pytest 测试集，覆盖静态工具、研究图、证据与 QA 闸门、崩溃分析、PoC 生成、实验环境健康检查、Tool Gateway、API 和 LLM 提供方层。Web 控制台由 `pnpm build`（`tsc -b && vite build`）完成类型检查与打包。
