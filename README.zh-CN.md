<div align="center">

# DRA — Driver Research Automation

**证据驱动、AI 辅助的 Windows 内核驱动安全研究平台。**

静态事实 → 可证伪假设 → 生成 PoC 源码 → 隔离 VM 验证 → WinDbg 崩溃分析 → 证据支撑的 finding。

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg?logo=python&logoColor=white)](server/pyproject.toml)
[![React 18 + TypeScript](https://img.shields.io/badge/React_18-TypeScript-3178C6.svg?logo=react&logoColor=white)](web/package.json)

</div>

---

## 项目简介

DRA（Driver Research Automation）是面向 Windows 内核驱动的研究平台。输入一个 `.sys` 目标和一套 VirtualBox 实验环境，平台产出一份可审计的研究记录：静态观察、可证伪假设、生成的 PoC 源码、崩溃分析、证据，以及通过 QA 闸门的 finding。

平台遵循一条规则：**结论必须有能证明缺陷的结构化证据**。攻击面事实（IOCTL 常量、设备名、导入的 `RtlCopyMemory`）按事实记录，QA 闸门阻止它们单独变成 finding。

> **仅用于已授权的研究。** 见[合规使用](#合规使用)。

## 设计原则

- **先证据，后结论。** finding 沿 Observation → Hypothesis → Experiment → Evidence → Finding 生成。QA 闸门在咨询 LLM 之前，从结构化字段重新推导证据强度，并否决支撑不足的 finding。
- **事实与模型推测分离。** Agent 只依据工具输出写 observation、evidence 和崩溃分析记录。模型观点从 E0 起步，永远不能作为缺陷证据。
- **模型不直接接触执行环境。** 所有工具调用都经过 Tool Gateway：策略、审批、审计日志、幂等键和工件哈希。
- **零结果是合法结果。** 假设 Agent 可以返回零条假设；只有攻击面事实的驱动产出零条 finding。缺失的事实记为 `unknown`。
- **崩溃不等于漏洞。** 崩溃分析全程确定性执行：解析 `!analyze -v`，分类缺陷，归因模块，评估影响与可利用性。
- **不可信输入保持不可信。** 样本字符串与工具输出在进入提示词之前先截断、标记，并包进 `<UNTRUSTED_DATA>` 信封。

## 能力一览

| 能力 | 状态 | 位置 |
|---|---|---|
| PE 解析、导入/导出表、静态字符串 | 可用 | `server/dra/tools/tools/analyze_pe.py`、`static_strings.py` |
| IOCTL 与分发处理函数提取（capstone） | 可用 | `server/dra/tools/tools/ioctl_extract.py` |
| 攻击面提取 | 可用 | `server/dra/tools/tools/attack_surface_extract.py` |
| PoC C 源码生成（按 METHOD 处理缓冲区） | 可用 | `server/dra/tools/tools/poc_generate.py` |
| 19 节点 LangGraph 研究流水线 | 可用 | `server/dra/graph/` |
| 假设落地校验与拒绝记录 | 可用 | `server/dra/agents/hypothesis.py` |
| 反汇编支撑的逆向 Agent | 可用 | `server/dra/agents/reverse.py` |
| 证据系统：kind、E0–E7 强度、血缘 | 可用 | `server/dra/evidence/` |
| QA 闸门：规则 + 确定性证据闸门 + LLM 复核 | 可用 | `server/dra/qa/` |
| Tool Gateway：策略、审批、审计、幂等 | 可用 | `server/dra/tools/` |
| WinDbg 崩溃分析：解析、分类、root cause、影响、可利用性 | 可用 | `server/dra/triage/`、`server/dra/agents/triage.py` |
| VirtualBox 实验后端、健康检查、VM 指纹 | 可用 | `server/dra/lab/` |
| Anthropic LLM 提供方与分档路由 | 可用 | `server/dra/llm/` |
| Web 控制台（React SPA） | 可用 | `web/` |
| 机内执行（`lab_execute`） | 未接入 | 返回 `not_available`，见[实验环境验证](docs/lab-setup.zh-CN.md) |
| 输入生成、遥测、visibility / detection / robustness 评估 | 占位节点 | `server/dra/agents/` |

## 架构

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

研究图依次执行：`planner → recon → reverse → hypothesis → hypothesis_ranking → input_generation → experiment_planner → validation → triage → root_cause → impact → exploitability → evidence_registrar → telemetry → visibility → detection → robustness → qa_auditor → reporter`。`ResearchState` 保存 ID、摘要和状态；大型记录存放在本地 JSON 存储和工件目录中。

逐节点的行为、证据模型、QA 闸门、工具清单与 API 说明见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md)（[English](docs/architecture.md)）。

## 仓库结构

```text
.
├── README.md · README.zh-CN.md     项目总览（English / 简体中文）
├── docs/
│   ├── architecture.md · .zh-CN.md 实现架构
│   ├── lab-setup.md · .zh-CN.md    VM + WinDbg 实验环境搭建与端到端验证
│   └── design/                     设计文档（中文）
├── server/                         FastAPI + LangGraph 后端（包名 `dra`）
│   ├── dra/                        agents、graph、tools、evidence、qa、lab、llm、triage 等
│   ├── scripts/                    真实 LLM 冒烟测试
│   └── tests/                      pytest 测试集
├── web/                            Vite + React 18 + TypeScript 控制台
├── lab/dra-test-driver/            故意留有漏洞的 WDM 驱动，用于验证流水线
├── AGENTS.md                       AI 贡献者规则
├── CONTRIBUTING.md · SECURITY.md · CODE_OF_CONDUCT.md
└── .github/                        CI、issue 模板、PR 模板、Dependabot
```

## 快速开始

**前置条件**

- Windows 10/11（实验环境与内核驱动流程需要）
- Python 3.12+（已验证运行时为 3.13）
- Node.js 20+ 与 pnpm（CI 使用 pnpm 12.3.4）
- 实验室验证可选：VirtualBox 7.x、Windows 11 客户机 VM、WinDbg（`kd.exe`）、Visual Studio 2022 + Windows 11 WDK

**后端**

```bash
cd server
python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux / macOS:  source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m uvicorn dra.main:app --host 127.0.0.1 --port 8000
```

**前端**

```bash
cd web
pnpm install
pnpm dev            # http://127.0.0.1:5173，/api 代理到 8000
```

**检查**

```bash
cd server && python -m pytest -q    # 后端测试
cd web && pnpm build                # tsc -b && vite build
```

**首次运行**

1. 打开 <http://127.0.0.1:5173>（API 文档：<http://127.0.0.1:8000/docs>）。
2. 创建项目并开启**授权使用**（`authorized_use: true`）。未开启授权时，上传目标与启动研究都会被拒绝。
3. 上传 `.sys` 目标，启动研究，然后查看 observations、hypotheses、evidence、QA reviews 和 findings。
4. 默认配置：LLM 提供方为确定性的 `mock`；实验后端显式不可用。用下表的变量配置真实提供方。

## 配置

服务端读取进程环境变量，不自动加载 `.env` 文件。[`server/.env.example`](server/.env.example) 列出全部变量。

| 变量 | 默认值 | 用途 |
|---|---|---|
| `DRA_DATA_DIR` | `<repo>/artifacts/data` | JSON 记录与审计日志 |
| `DRA_ARTIFACTS_DIR` | `<repo>/artifacts/artefacts` | 按内容寻址的工件存储 |
| `DRA_LOG_LEVEL` | `INFO` | 日志级别 |
| `DRA_LLM_PROVIDER` | `mock` | `mock` 或 `anthropic` |
| `DRA_ANTHROPIC_API_KEY` | — | Anthropic 密钥（回退到 `ANTHROPIC_API_KEY`）；不要提交到仓库 |
| `DRA_ANTHROPIC_MODEL_SMALL` / `_MID` / `_LARGE` | `claude-haiku-5-5` / `claude-sonnet-5-5` / `claude-opus-5-5` | 各档位模型 ID |
| `DRA_LAB_PROVIDER` | `mock` | `mock`（显式不可用）或 `virtualbox` |
| `DRA_LAB_VM` | — | VirtualBox VM 名称或 UUID |
| `DRA_LAB_SNAPSHOT` | — | 每次实验前恢复的金标准快照 |
| `DRA_VBOXMANAGE` | 从 PATH 查找 | `VBoxManage.exe` 的完整路径 |
| `DRA_KD_PATH` | PATH / Windows Kits 查找 | `kd.exe` 的完整路径 |

## 实验环境验证

DRA 随仓库提供一个故意留有漏洞的 WDM 驱动作为流水线靶子：[`lab/dra-test-driver/`](lab/dra-test-driver/README.md)。它暴露两个有缺陷的 IOCTL（`0x222000` 栈溢出、`0x222007` 不可信指针）和一个安全的阴性对照（`0x222008`）。宿主机与客户机的配置、健康检查和预期结果见 [docs/lab-setup.zh-CN.md](docs/lab-setup.zh-CN.md)。

## 当前状态

- 静态工具链、研究图、证据与 QA 闸门、崩溃分析、PoC 源码生成、Tool Gateway、VirtualBox 后端和实验环境健康检查均已实现，并由 pytest 测试集覆盖。
- `lab_execute` 返回 `not_available`，机内执行框架尚未接入。input_generation、telemetry 以及 visibility/detection/robustness 节点为占位节点。
- 完整动态链路（编译 PoC → 部署 → 在真实 VM 中执行 → 抓取 dump → 分析）尚未在真实 VM 上跑通。测试驱动和[实验环境搭建指南](docs/lab-setup.zh-CN.md)用于完成这一步验证。
- 真实 Anthropic 调用由传输层桩测试覆盖；实际模型效果取决于你的密钥。可用 `server/scripts/smoke_live_llm.py` 做真实调用验证。
- Web 控制台通过类型检查并可以构建；浏览器端到端联调覆盖有限。

## 合规使用

DRA 仅用于已授权的安全研究：

- 研究你自有、受委托测试或正在协调披露的驱动；
- 只在你控制的隔离 VM 中做实验；
- 不要将 DRA 指向未授权的第三方系统或生产机器；
- finding 是等待人工复核的候选结论，按协同漏洞披露流程处理，不导出武器化利用代码。

设计记录（[整合方案 v2](docs/design/v2-integrated-design.zh-CN.md)）定义了适用范围、攻击者画像与禁止事项。

## 文档

| 文档 | 说明 |
|---|---|
| [架构说明](docs/architecture.zh-CN.md) · [English](docs/architecture.md) | 已实现的架构与数据流 |
| [实验环境搭建](docs/lab-setup.zh-CN.md) · [English](docs/lab-setup.md) | VirtualBox + WinDbg 配置与端到端验证 |
| [设计文档](docs/design/README.md) | 设计记录（中文） |
| [Server README](server/README.md) | 后端安装、目录结构、测试 |
| [Web README](web/README.md) | 前端开发与构建 |
| [测试驱动 README](lab/dra-test-driver/README.md) | `DraTestDriver` 的 IOCTL、编译与安装 |
| [AGENTS.md](AGENTS.md) | AI 贡献者的写作与代码规则 |

## 参与贡献与安全

- [CONTRIBUTING.md](CONTRIBUTING.md)：开发环境、测试、提交规范与 PR 检查清单。
- [SECURITY.md](SECURITY.md)：通过 GitHub Security Advisories 私下报告 DRA 自身的漏洞。公开 issue 中不要附带真实第三方驱动二进制或利用代码。
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)：Contributor Covenant 2.1。

## 许可证

[MIT](LICENSE) © M0t0y-sec
