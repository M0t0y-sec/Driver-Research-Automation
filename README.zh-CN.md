<div align="center">

<img src="docs/assets/banner.svg" alt="DRA — Driver Research Automation：证据驱动、AI 辅助的 Windows 内核驱动安全研究" width="100%" />

# DRA — Driver Research Automation

**证据驱动、AI 辅助的 Windows 内核驱动安全研究平台。**

静态事实 → 可证伪假设 → 生成 PoC 源码 → 隔离 VM 验证 → WinDbg 崩溃分析 → 通过证据闸门的 finding。

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/M0t0y-sec/Driver-Research-Automation?label=release&color=22d3ee)](https://github.com/M0t0y-sec/Driver-Research-Automation/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg?logo=python&logoColor=white)](server/pyproject.toml)
[![React 18 + TypeScript](https://img.shields.io/badge/React_18-TypeScript-3178C6.svg?logo=react&logoColor=white)](web/package.json)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[快速开始](#快速开始) · [工作原理](#工作原理) · [架构](#架构) · [能力一览](#能力一览) · [路线图](#路线图) · [文档](#文档)

</div>

<details>
<summary><b>目录</b></summary>

- [项目简介](#项目简介)
- [为什么选择 DRA](#为什么选择-dra)
- [工作原理](#工作原理)
- [实际运行](#实际运行)
- [能力一览](#能力一览)
- [架构](#架构)
- [仓库结构](#仓库结构)
- [快速开始](#快速开始)
- [配置](#配置)
- [实验环境验证](#实验环境验证)
- [路线图](#路线图)
- [常见问题](#常见问题)
- [合规使用](#合规使用)
- [文档](#文档)
- [参与贡献与安全](#参与贡献与安全)
- [引用](#引用)
- [许可证](#许可证)

</details>

---

## 项目简介

DRA（Driver Research Automation）是面向 Windows 内核驱动的研究平台。输入一个 `.sys` 目标和一套 VirtualBox 实验环境，平台产出一份可审计的研究记录：静态观察、可证伪假设、生成的 PoC 源码、崩溃分析、证据，以及通过 QA 闸门的 finding。

平台遵循一条规则：**结论必须有能证明缺陷的结构化证据**。攻击面事实（IOCTL 常量、设备名、导入的 `RtlCopyMemory`）按事实记录，QA 闸门阻止它们单独变成 finding。

> **仅用于已授权的研究。** 见[合规使用](#合规使用)。

## 为什么选择 DRA

LLM 参与安全研究有一种常见的失败模式：文字自信，背后没有可复现的事实。DRA 的每条设计都围绕相反的纪律展开。

| | 原则 | 在代码里的体现 |
|---|---|---|
| 🧱 | **证据先于结论** | finding 必须引用缺陷级证据（`sink` / `control_flow` / `crash`）并锚定到真实位置。攻击面材料最高只能到 E2。 |
| 🔒 | **模型不接触执行环境** | Agent 只通过 Tool Gateway 调用工具：策略检查、审批、审计日志、幂等键和工件哈希。 |
| 🧪 | **实验可复现** | 金标准快照 → 实验前健康检查 → 虚拟机指纹 → 基于 `!analyze -v` 的确定性分析。 |
| 🚫 | **零是合法答案** | 假设必须给出可证伪判据并引用真实 observation id。只有攻击面的驱动产出零条 finding，这是设计目标。 |

## 工作原理

<img src="docs/assets/pipeline.svg" alt="DRA 研究流水线：19 个 LangGraph 节点，分四个阶段" width="100%" />

1. **Ground** — `planner → recon → reverse`：PE 事实、IOCTL code、分发处理函数 RVA、反汇编支撑的数据流结论。
2. **Hypothesize** — `hypothesis → hypothesis_ranking → input_generation → experiment_planner → validation`：以 observation id 为锚的可证伪假设、实验计划，以及本轮已记录崩溃的导入。
3. **Triage** — `triage → root_cause → impact → exploitability`：确定性解析 `!analyze -v`，得到缺陷分类、模块归因、root cause、影响与可利用性。
4. **Gate** — `evidence_registrar → telemetry → visibility → detection → robustness → qa_auditor → reporter`：证据 kind、E0–E7 强度与血缘；结构规则、确定性否决闸门，然后才是 LLM 复核。

图状态 `ResearchState` 保存 ID、摘要和状态；大型记录存放在本地 JSON 存储中，由 `AgentOps` 加载。

## 实际运行

```console
$ cd server
$ python examples/run_static_research.py C:\Windows\System32\drivers\beep.sys
{
  "driver": "C:\\Windows\\System32\\drivers\\beep.sys",
  "status": "completed",
  "observations": 4,
  "hypotheses": 0,
  "hypotheses_rejected": 0,
  "evidence": 4,
  "qa_reviews": 0,
  "findings": 0
}
```

以上是 Windows 自带驱动的真实输出。`beep.sys` 在 RVA `0x1010` 的分发处理函数中处理 IOCTL `0x00010000`，设备名为 `\Device\Beep`。这些事实变成 4 条 observation 和 4 条 evidence。它们都没有证明缺陷，因此假设生成返回零条假设，QA 闸门产出零条 finding。当存在缺陷级证据（sink、缺失的检查，或锚定到真实位置的崩溃）时，同一条流水线可以产出通过 QA 闸门的 finding。

演示不需要 API key 和 VM，运行后不留下文件。对任意驱动运行：`python examples/run_static_research.py <path-to-driver.sys>`。

## 能力一览

| 能力 | 状态 | 位置 |
|---|---|---|
| PE 解析、导入/导出表、静态字符串 | ✅ 可用 | `server/dra/tools/tools/analyze_pe.py`、`static_strings.py` |
| IOCTL 与分发处理函数提取（capstone） | ✅ 可用 | `server/dra/tools/tools/ioctl_extract.py` |
| 攻击面提取 | ✅ 可用 | `server/dra/tools/tools/attack_surface_extract.py` |
| PoC C 源码生成（按 METHOD 处理缓冲区） | ✅ 可用 | `server/dra/tools/tools/poc_generate.py` |
| 19 节点 LangGraph 研究流水线 | ✅ 可用 | `server/dra/graph/` |
| 假设落地校验与拒绝记录 | ✅ 可用 | `server/dra/agents/hypothesis.py` |
| 反汇编支撑的逆向 Agent | ✅ 可用 | `server/dra/agents/reverse.py` |
| 证据系统：kind、E0–E7 强度、血缘 | ✅ 可用 | `server/dra/evidence/` |
| QA 闸门：规则 + 确定性证据闸门 + LLM 复核 | ✅ 可用 | `server/dra/qa/` |
| Tool Gateway：策略、审批、审计、幂等 | ✅ 可用 | `server/dra/tools/` |
| WinDbg 崩溃分析：解析、分类、root cause、影响、可利用性 | ✅ 可用 | `server/dra/triage/`、`server/dra/agents/triage.py` |
| VirtualBox 实验后端、健康检查、VM 指纹 | ✅ 可用 | `server/dra/lab/` |
| Anthropic LLM 提供方与分档路由 | ✅ 可用 | `server/dra/llm/` |
| Web 控制台（React SPA） | ✅ 可用 | `web/` |
| 机内执行（`lab_execute`） | 🚧 未接入 | 返回 `not_available`，见[实验环境验证](docs/lab-setup.zh-CN.md) |
| 输入生成、遥测、visibility / detection / robustness 评估 | 🧩 占位节点 | `server/dra/agents/` |

## 架构

<img src="docs/assets/architecture.svg" alt="DRA 系统架构：Web 控制台、FastAPI 服务端、LangGraph 流水线、Tool Gateway、证据与 QA 闸门、LLM 提供方、VirtualBox 实验环境与目标驱动" width="100%" />

- **Web 控制台** —— React 18 + Vite + TypeScript，通过 `/api` 代理访问服务端。
- **DRA 服务端** —— FastAPI 路由位于 LangGraph 流水线、Tool Gateway、证据存储与 QA 闸门之前。
- **LLM 提供方** —— Anthropic Claude，按 small/mid/large 分档路由；默认使用确定性 mock。
- **实验环境** —— 通过 `VBoxManage` 驱动 VirtualBox、金标准快照、健康检查与 `kd.exe` 崩溃抓取。
- **存储** —— 本地 JSON 记录加按内容寻址的工件目录，附追加式审计日志。

逐节点行为、证据模型、QA 闸门、工具清单与 API 说明见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md)（[English](docs/architecture.md)）。

## 仓库结构

```text
.
├── README.md · README.zh-CN.md     项目总览（English / 简体中文）
├── CHANGELOG.md · CITATION.cff
├── docs/
│   ├── assets/                     横幅、标志、流水线与架构图
│   ├── architecture.md · .zh-CN.md 实现架构
│   ├── lab-setup.md · .zh-CN.md    VM + WinDbg 实验环境搭建与端到端验证
│   ├── roadmap.md · .zh-CN.md      已完成 / 下一步 / 后续
│   └── design/                     设计文档（中文）
├── server/                         FastAPI + LangGraph 后端（包名 `dra`）
│   ├── dra/                        agents、graph、tools、evidence、qa、lab、llm、triage 等
│   ├── examples/                   免密钥静态研究演示
│   ├── scripts/                    真实 LLM 冒烟测试
│   └── tests/                      pytest 测试集
├── web/                            Vite + React 18 + TypeScript 控制台
├── lab/dra-test-driver/            故意留有漏洞的 WDM 驱动，用于验证流水线
├── AGENTS.md                       AI 贡献者规则
├── CONTRIBUTING.md · SECURITY.md · CODE_OF_CONDUCT.md
└── .github/                        CI、issue 表单、PR 模板、Dependabot、CODEOWNERS
```

## 快速开始

**前置条件**

- Windows 10/11（实验环境与内核驱动流程需要）
- Python 3.12+（已验证运行时为 3.13）
- Node.js 20+ 与 pnpm（CI 使用 pnpm 12.3.4）
- 实验室验证可选：VirtualBox 7.x、Windows 11 客户机 VM、WinDbg（`kd.exe`）、Visual Studio 2022 + Windows 11 WDK

**1 · 后端**

```bash
cd server
python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux / macOS:  source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m uvicorn dra.main:app --host 127.0.0.1 --port 8000
```

**2 · 前端**

```bash
cd web
pnpm install
pnpm dev            # http://127.0.0.1:5173，/api 代理到 8000
```

**3 · 检查**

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

## 路线图

- [x] 静态分析工具链、可落地假设、证据与 QA 闸门、WinDbg 崩溃分析、VirtualBox 后端与健康检查
- [x] 测试签名靶子驱动（`DraTestDriver`）及编译、安装脚本
- [ ] `lab_execute` 后面的机内执行框架
- [ ] 在真实 VM 中跑通端到端动态验证
- [ ] 遥测、visibility、detection、robustness 评估节点
- [ ] 由 LLM 驱动的 planner 与输入生成

完整计划与不变的约束见 [docs/roadmap.zh-CN.md](docs/roadmap.zh-CN.md)（[English](docs/roadmap.md)）。

## 常见问题

**DRA 是自动漏洞利用生成器吗？**
DRA 的定位是证据驱动的研究助手。`poc_generate` 生成可在你控制的隔离实验环境中使用的 C 源码；平台不会自动执行任何内容，`lab_execute` 在机内执行框架就绪前返回 `not_available`。

**需要 Anthropic API key 吗？**
默认提供方是确定性 mock，全部测试离线运行。要验证真实模型效果，设置 `DRA_LLM_PROVIDER=anthropic` 并配置自己的密钥。

**需要虚拟机吗？**
只有动态验证需要。静态流水线、证据与 QA 闸门以及完整测试集都不依赖 VM。

**为什么 `beep.sys` 产出零条 finding？**
攻击面事实不构成缺陷。QA 闸门要求锚定到真实位置的缺陷级证据，零结果是平台按设计工作的表现。

**支持哪些 Python 与 Node 版本？**
Python 3.12+（测试运行时为 3.13）；Node.js 20+ 与 pnpm 12。

**运行数据存在哪里？**
默认在 `<repo>/artifacts/`：JSON 记录、`audit.log.jsonl` 与按内容寻址的工件。可用 `DRA_DATA_DIR`、`DRA_ARTIFACTS_DIR` 覆盖。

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
| [架构说明](docs/architecture.zh-CN.md) · [English](docs/architecture.md) | 已实现的架构与逐节点行为 |
| [实验环境搭建](docs/lab-setup.zh-CN.md) · [English](docs/lab-setup.md) | VirtualBox + WinDbg 配置与端到端验证 |
| [路线图](docs/roadmap.zh-CN.md) · [English](docs/roadmap.md) | 已完成、下一步、后续，以及不变的约束 |
| [设计文档](docs/design/README.md) | 设计记录（中文） |
| [变更日志](CHANGELOG.md) | 发布历史 |
| [Server README](server/README.md) | 后端安装、目录结构、测试 |
| [Web README](web/README.md) | 前端开发与构建 |
| [测试驱动 README](lab/dra-test-driver/README.md) | `DraTestDriver` 的 IOCTL、编译与安装 |
| [AGENTS.md](AGENTS.md) | AI 贡献者的写作与代码规则 |

## 参与贡献与安全

- [CONTRIBUTING.md](CONTRIBUTING.md)：开发环境、测试、提交规范与 PR 检查清单。
- [SECURITY.md](SECURITY.md)：通过 GitHub Security Advisories 私下报告 DRA 自身的漏洞。公开 issue 中不要附带真实第三方驱动二进制或利用代码。
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)：Contributor Covenant 2.1。
- [Code owners](.github/CODEOWNERS) · [Issue 表单](.github/ISSUE_TEMPLATE) · [PR 模板](.github/PULL_REQUEST_TEMPLATE.md)

## 引用

如果在研究中使用了 DRA，请通过 [CITATION.cff](CITATION.cff)（GitHub 的 **Cite this repository** 菜单）引用，或使用：

```bibtex
@software{dra_2026,
  title  = {DRA — Driver Research Automation},
  author = {M0t0y-sec},
  year   = {2026},
  url    = {https://github.com/M0t0y-sec/Driver-Research-Automation},
  license = {MIT}
}
```

## 许可证

[MIT](LICENSE) © M0t0y-sec

---

<div align="center">

<sub>如果 DRA 对你的研究有帮助，给个 ⭐ 让更多人看到。</sub>

<a href="https://star-history.com/#M0t0y-sec/Driver-Research-Automation&amp;Date">
  <img src="https://api.star-history.com/svg?repos=M0t0y-sec/Driver-Research-Automation&amp;type=Date" alt="Star history" width="560" />
</a>

</div>
