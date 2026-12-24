---

# DRA 前端详细设计方案

## 1. 项目定位

DRA 前端是一个面向安全攻防工程师的：

> **AI 驱动 Windows Driver Security Research Platform**

前端不是普通的后台管理系统，而应该体现：

* 安全研究平台
* AI Agent Orchestration
* 实验室控制台
* 漏洞研究工作流
* 实时 Agent 执行状态
* Windows Lab / VM 状态
* Evidence / Finding 溯源
* Detection Evaluation
* Research Timeline

整体风格：

> **专业安全研究平台 + AI Agent Control Plane + 深色工业风**

不要做成：

* 普通 SaaS
* 普通 Admin Dashboard
* 花里胡哨的黑客网站
* 赛博朋克游戏 UI

应该更接近：

```text
Security Research Platform
        +
AI Agent Platform
        +
SOC / EDR Console
        +
Developer IDE
```

---

# 2. 技术栈

前端推荐：

```text
React 19+
TypeScript
Vite
TailwindCSS
shadcn/ui
Lucide React
React Router
TanStack Query
Zustand
React Hook Form
Zod
Recharts
Monaco Editor
```

如果需要复杂节点图：

```text
React Flow
```

如果需要终端：

```text
xterm.js
```

如果需要代码高亮：

```text
Monaco Editor
```

---

# 3. 前端总体布局

采用经典三栏式安全研究控制台。

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ DRA │ Project │ Research Run │ Search │ Notifications │ Agent │ User        │
├────────────┬─────────────────────────────────────────────────────────────────┤
│            │                                                                 │
│  Sidebar   │                       Main Content                              │
│            │                                                                 │
│ Dashboard  │                                                                 │
│ Projects   │                                                                 │
│ Targets    │                                                                 │
│ Research   │                                                                 │
│ Hypotheses │                                                                 │
│ Experiments│                                                                 │
│ Findings   │                                                                 │
│ Evidence   │                                                                 │
│ Detection  │                                                                 │
│ Lab        │                                                                 │
│ Agents     │                                                                 │
│ Tools      │                                                                 │
│            │                                                                 │
│ Settings   │                                                                 │
│            │                                                                 │
└────────────┴─────────────────────────────────────────────────────────────────┘
```

---

# 4. 顶部 Header

Header 高度：

```text
64px
```

内容：

```text
┌──────────────────────────────────────────────────────────────┐
│ DRA  │ Project: Driver Research │ ● RUNNING │ 🔍 │ 🔔 │ 👤 │
└──────────────────────────────────────────────────────────────┘
```

左侧：

```text
DRA
Driver Research Automation
```

当前项目：

```text
Project: Windows Driver Research
```

运行状态：

```text
● IDLE
● RUNNING
● PAUSED
● WAITING_APPROVAL
● FAILED
● COMPLETED
```

右侧：

* 全局搜索
* Notifications
* Agent Status
* User
* Settings

---

# 5. Sidebar

Sidebar 默认：

```text
240px
```

支持折叠：

```text
240px → 72px
```

菜单：

```text
OVERVIEW

Dashboard

RESEARCH

Projects
Targets
Research Runs
Hypotheses
Experiments
Findings

ANALYSIS

Reverse Engineering
Evidence
Detection Evaluation

LAB

Windows Lab
VM Pool
Snapshots

AI SYSTEM

Agents
Agent Runs
Tools
Tool Runs

SYSTEM

Audit Logs
Settings
```

每一个菜单都应该有 Lucide icon。

---

# 6. Dashboard

路由：

```text
/dashboard
```

Dashboard 是用户进入系统之后第一眼看到的页面。

---

## 6.1 顶部标题

```text
Security Research Overview

Monitor your research pipelines, experiments and findings.
```

右侧：

```text
[ + New Research ]
```

---

# 7. Dashboard 第一排 KPI

4～6 个 Card：

```text
┌──────────────┐
│ Active Runs  │
│      03      │
│ ↑ 12%        │
└──────────────┘

┌──────────────┐
│ Hypotheses   │
│      128     │
│ +18 today    │
└──────────────┘

┌──────────────┐
│ Experiments  │
│      47      │
│ 82% success  │
└──────────────┘

┌──────────────┐
│ Findings     │
│      12      │
│ 3 confirmed  │
└──────────────┘

┌──────────────┐
│ Lab VMs      │
│  7 / 12       │
│ 58% active    │
└──────────────┘
```

---

# 8. Dashboard Research Activity

中间放一个大图：

```text
Research Activity
```

X：

```text
时间
```

Y：

```text
Experiments / Findings
```

可以使用：

```text
Recharts
```

支持：

```text
24H
7D
30D
```

---

# 9. Dashboard Research Pipeline

做一个非常直观的 Pipeline：

```text
Targets
  ↓
Analysis
  ↓
Hypotheses
  ↓
Experiments
  ↓
Validation
  ↓
Findings
```

例如：

```text
Targets          24
    ↓
Analyzed         21
    ↓
Hypotheses       128
    ↓
Experiments      47
    ↓
Validated        31
    ↓
Findings         12
```

每个阶段显示：

* 数量
* 成功率
* 最近更新时间

---

# 10. Dashboard Active Research Runs

列表：

| Run     | Target     | Phase      | Agent            | Progress | Status    |
| ------- | ---------- | ---------- | ---------------- | -------: | --------- |
| RUN-042 | driver.sys | Validation | Validation Agent |      78% | Running   |
| RUN-041 | xxx.sys    | Hypothesis | Hypothesis Agent |     100% | Completed |
| RUN-040 | xxx.sys    | QA         | QA Agent         |      45% | Running   |

点击进入：

```text
/research/runs/:id
```

---

# 11. Projects 页面

路由：

```text
/projects
```

Card / Table 两种视图。

每个 Project：

```text
Project Name
Description
Targets
Runs
Findings
Last Activity
Status
```

例如：

```text
Driver Security Research

24 Targets
17 Runs
8 Findings

Last activity:
2 minutes ago

ACTIVE
```

---

# 12. Project Detail

路由：

```text
/projects/:projectId
```

顶部：

```text
Project Name
Description

[Start Research] [Settings]
```

Tab：

```text
Overview
Targets
Runs
Hypotheses
Experiments
Findings
Evidence
Detection
Lab
Activity
```

---

# 13. Targets 页面

路由：

```text
/targets
```

主要是驱动资产管理。

表格：

| Target     | Version | Architecture | Status    | Analysis | Findings |
| ---------- | ------- | ------------ | --------- | -------- | -------- |
| driver.sys | 1.2.3   | x64          | Ready     | Complete | 3        |
| abc.sys    | 2.1.0   | x64          | Analyzing | 62%      | 1        |

支持：

```text
Search
Filter
Sort
Upload
Import
```

---

# 14. Target Detail

这是非常重要的页面。

路由：

```text
/targets/:id
```

顶部：

```text
driver.sys

SHA256:
xxxxxxxxxxxxxxxx

x64
Windows Driver

[Start Research]
[Analyze]
```

---

## Target Detail Tabs

```text
Overview
Static Analysis
Reverse Engineering
Attack Surface
Hypotheses
Experiments
Evidence
Timeline
```

---

# 15. Target Overview

显示：

### Metadata

```text
File Name
Size
SHA256
Architecture
Compiler
Timestamp
Signing
Version
```

### Sections

```text
.text
.rdata
.data
.pdata
.reloc
```

使用表格：

| Section |  VA | Size | Entropy | Permissions |
| ------- | --: | ---: | ------: | ----------- |
| .text   | ... |  ... |     ... | RX          |
| .data   | ... |  ... |     ... | RW          |

---

# 16. Attack Surface Card

重点显示：

```text
Attack Surface

IOCTL Interfaces       12
Device Interfaces       3
IRP Handlers             8
User-Kernel Boundary     7
Privileged Operations   15
```

下面可以显示：

```text
Risk Distribution

HIGH       ████████
MEDIUM     ███████████
LOW        █████
```

---

# 17. Reverse Engineering 页面

路由：

```text
/targets/:id/reverse
```

这个页面建议做成类似 IDE。

```text
┌─────────────┬────────────────────────────┬─────────────────────┐
│ Functions   │                            │ Function Info       │
│             │      Code / Graph         │                     │
│ DriverEntry │                            │ Name                │
│ DispatchX   │                            │ Address             │
│ IoctlX      │                            │ Risk                │
│ HandlerY    │                            │ Evidence             │
│ ...         │                            │                     │
└─────────────┴────────────────────────────┴─────────────────────┘
```

左：

Function Tree

中：

Monaco / Code View / Graph

右：

Function Information

---

# 18. Call Graph

使用：

```text
React Flow
```

显示：

```text
DriverEntry
     │
     ▼
DispatchDeviceControl
     │
     ├─────────────┐
     ▼             ▼
HandlerA        HandlerB
     │
     ▼
SensitiveOperation
```

节点支持：

* 点击
* 高亮
* 展开
* 查看 Evidence
* 查看 Hypothesis

---

# 19. Hypotheses 页面

路由：

```text
/hypotheses
```

核心表格：

| ID      | Target     | Category | Priority | Confidence | Status     |
| ------- | ---------- | -------- | -------: | ---------: | ---------- |
| HYP-017 | driver.sys | Memory   |     0.92 |       0.87 | Pending    |
| HYP-018 | driver.sys | IOCTL    |     0.81 |       0.76 | Validating |

状态：

```text
NEW
QUEUED
VALIDATING
CONFIRMED
REJECTED
INCONCLUSIVE
```

---

# 20. Hypothesis Detail

路由：

```text
/hypotheses/:id
```

页面结构：

```text
Hypothesis HYP-017

[CONFIRMED]

Description
────────────
...

Location
─────────
function_xxx

Evidence
────────
EVD-001
EVD-004

Confidence
──────────
87%

Priority
────────
92%
```

下面：

```text
Validation History
```

显示：

```text
EXP-021
EXP-023
EXP-025
```

---

# 21. Experiments 页面

路由：

```text
/experiments
```

表格：

| Experiment | Hypothesis | Environment | Status    | Result    | Duration |
| ---------- | ---------- | ----------- | --------- | --------- | -------: |
| EXP-021    | HYP-017    | WIN11-04    | Completed | Confirmed |    3m12s |
| EXP-022    | HYP-018    | WIN11-05    | Running   | —         |    1m21s |

---

# 22. Experiment Detail

这是整个前端非常核心的页面。

```text
/experiments/:id
```

顶部：

```text
EXP-021

Validation Experiment

● RUNNING

[Pause]
[Stop]
[View Lab]
```

---

## Experiment 页面布局

```text
┌────────────────────────────────────────────────────────────┐
│ Experiment Header                                         │
├───────────────────────────┬────────────────────────────────┤
│ Experiment Timeline       │ Environment                    │
│                           │                                │
│ Planner ✓                 │ VM: WIN11-04                  │
│ Prepare ✓                 │ Snapshot: clean-2026-08-24    │
│ Execute ●                 │ Status: RUNNING               │
│ Collect                   │                                │
│ Triage                    │                                │
├───────────────────────────┴────────────────────────────────┤
│ Live Logs                                                  │
├────────────────────────────────────────────────────────────┤
│ Artifacts                                                  │
└────────────────────────────────────────────────────────────┘
```

---

# 23. Experiment Timeline

显示：

```text
14:21:02 Planner
14:21:10 Environment Prepared
14:21:15 Artifact Deployed
14:21:22 Experiment Started
14:21:30 Telemetry Started
14:22:08 Event Captured
14:22:14 Execution Finished
```

实时滚动。

---

# 24. Live Logs

使用：

```text
xterm.js
```

或者普通日志组件。

要求：

* 自动滚动
* 暂停滚动
* 搜索
* Filter
* Copy
* 时间戳
* Log Level

例如：

```text
14:22:08 INFO  Experiment started
14:22:10 INFO  Telemetry connected
14:22:11 DEBUG Event received
14:22:14 WARN  Unexpected termination
```

---

# 25. Windows Lab 页面

路由：

```text
/lab
```

整体类似虚拟机控制台。

顶部：

```text
Windows Lab

12 VMs
7 Running
3 Idle
2 Offline
```

---

# 26. VM Pool

卡片：

```text
┌─────────────────────────────┐
│ WIN11-04                     │
│ ● RUNNING                   │
│                             │
│ CPU 42%                     │
│ RAM 61%                     │
│                             │
│ Experiment: EXP-021         │
│                             │
│ [Open] [Snapshot] [Stop]    │
└─────────────────────────────┘
```

状态：

```text
RUNNING
IDLE
PREPARING
SNAPSHOTTING
REVERTING
ERROR
OFFLINE
```

---

# 27. VM Detail

```text
/lab/vms/:id
```

Tab：

```text
Overview
Console
Processes
Telemetry
Snapshots
Experiments
Artifacts
```

---

# 28. Snapshot 页面

```text
Snapshots

clean
before-experiment
post-analysis
```

每个：

```text
Snapshot Name
Created At
VM Version
Size
Status

[Restore]
```

恢复操作必须有二次确认。

---

# 29. Agents 页面

路由：

```text
/agents
```

显示所有 Agent：

```text
Planner Agent
● ONLINE

Recon Agent
● ONLINE

Reverse Engineering Agent
● BUSY

Validation Agent
● IDLE

Triage Agent
● ONLINE

Detection Evaluation Agent
● ONLINE

QA Agent
● ONLINE
```

---

# 30. Agent Detail

```text
/agents/:id
```

显示：

```text
Agent Name
Model
Version
Status
Current Task
Success Rate
Average Latency
Token Usage
```

下面：

```text
Recent Runs
```

---

# 31. Agent Run Detail

这是非常重要的 Debug 页面。

```text
/agents/runs/:id
```

显示完整 Agent Trace：

```text
Agent Started
      ↓
Context Built
      ↓
LLM Call
      ↓
Tool Call
      ↓
Tool Result
      ↓
LLM Reasoning Result
      ↓
State Update
      ↓
Next Node
```

注意：

**前端展示 Agent 的可审计事件和结构化输出，不展示模型隐藏 Chain-of-Thought。**

可以显示：

```text
Decision:
Selected HYP-017

Reason Summary:
High confidence based on static analysis and prior evidence.

Evidence:
EVD-004
EVD-009
```

---

# 32. Tools 页面

路由：

```text
/tools
```

工具列表：

```text
PE Analyzer
Reverse Engineering
Debugger
Compiler
VM Manager
Telemetry Collector
Artifact Manager
```

显示：

```text
Tool
Version
Status
Calls
Success Rate
```

---

# 33. Tool Run Detail

```text
/tools/runs/:id
```

显示：

```text
Tool
Request
Parameters
Policy Check
Execution
Result
Artifacts
Logs
Duration
```

敏感参数默认折叠。

---

# 34. Evidence 页面

路由：

```text
/evidence
```

Evidence 是平台最核心的数据资产之一。

表格：

| ID      | Type  | Source     | Related   | Confidence | Created |
| ------- | ----- | ---------- | --------- | ---------: | ------- |
| EVD-001 | Trace | Experiment | HYP-017   |       0.95 | ...     |
| EVD-002 | Dump  | Experiment | CRASH-008 |       0.99 | ...     |

类型：

```text
STATIC
TRACE
LOG
DUMP
SCREENSHOT
TELEMETRY
ANALYSIS
EXPERIMENT
```

---

# 35. Evidence Detail

显示：

```text
Evidence EVD-001

Type:
Trace

SHA256:
...

Source:
EXP-021

Related Hypothesis:
HYP-017

Confidence:
0.95
```

下面：

```text
Artifact Preview
```

以及：

```text
Lineage
```

---

# 36. Evidence Lineage

使用 React Flow：

```text
driver.sys
     │
     ▼
Analysis
     │
     ▼
HYP-017
     │
     ▼
EXP-021
     │
     ▼
RUN-042
     │
     ▼
EVD-001
     │
     ▼
FND-007
```

这是一个非常值得做漂亮的页面。

---

# 37. Findings 页面

路由：

```text
/findings
```

表格：

| Finding | Target     | Severity | Confidence | Status    | Created |
| ------- | ---------- | -------- | ---------: | --------- | ------- |
| FND-007 | driver.sys | HIGH     |        94% | Confirmed | ...     |
| FND-006 | abc.sys    | MEDIUM   |        81% | Confirmed | ...     |

Severity：

```text
CRITICAL
HIGH
MEDIUM
LOW
INFO
```

---

# 38. Finding Detail

这是最终成果页面。

```text
Finding FND-007

HIGH
CONFIRMED

Summary
────────
...

Impact
──────
...

Technical Analysis
──────────────────
...

Validation
──────────
Confirmed

Evidence
────────
EVD-001
EVD-002
EVD-007

Experiments
───────────
EXP-021
EXP-024
```

右侧：

```text
Confidence
94%

Reproducibility
100%

Evidence
7
```

---

# 39. Detection Evaluation 页面

路由：

```text
/detection
```

Dashboard：

```text
Detection Coverage

Overall Coverage
78%

Observed Behaviors
142

Detected
111

Partial
17

Not Observed
14
```

---

# 40. Detection Coverage 图

建议做：

```text
Behavior
     │
     ├── Process
     ├── Driver
     ├── File
     ├── Registry
     ├── Network
     └── Kernel
```

使用：

```text
Bar Chart
Heatmap
Timeline
```

---

# 41. Detection Evaluation Detail

```text
/detection/:id
```

页面：

```text
Baseline
────────

Behavior A     DETECTED
Behavior B     DETECTED
Behavior C     PARTIAL
Behavior D     NOT OBSERVED
```

然后：

```text
Telemetry Timeline
```

以及：

```text
Detection Events
```

最终：

```text
Detection Confidence
87%

Robustness
MEDIUM

Gap
Behavior Correlation
```

---

# 42. Detection Comparison

用于研究受控变体：

```text
Baseline
Variant A
Variant B
Variant C
```

表格：

| Behavior  | Baseline | A | B | C |
| --------- | -------- | - | - | - |
| Process   | ✓        | ✓ | ✓ | ✓ |
| Driver    | ✓        | ✓ | ~ | ✓ |
| Telemetry | ✓        | ✓ | ✕ | ✓ |
| Detection | ✓        | ✓ | ~ | ✓ |

这里的核心是**比较检测覆盖变化**。

---

# 43. Research Run 页面

这是整个系统最重要的页面之一。

路由：

```text
/research/runs/:id
```

建议采用：

```text
左：Research Graph
中：Current Activity
右：Context / Agent
下：Event Timeline
```

---

# 44. Research Graph

使用 React Flow。

节点：

```text
Planner
Recon
Reverse
Hypothesis
Experiment
Validation
Triage
Telemetry
Detection
QA
Finding
```

状态：

```text
WAITING
RUNNING
SUCCESS
FAILED
SKIPPED
PAUSED
```

颜色只作为辅助，不能只依赖颜色表达状态。

---

# 45. Current Activity

显示：

```text
Current Agent

Validation Agent

Current Task

Running EXP-021

Progress

78%

Started
14:21:02

Elapsed
00:03:12
```

按钮：

```text
Pause
Stop
View Logs
View Agent
```

---

# 46. Approval 页面

当 Agent 需要人工审批：

```text
WAITING FOR APPROVAL
```

显示：

```text
Requested By
Validation Agent

Action
Start Experiment

Environment
WIN11-04

Reason
...

Risk
HIGH
```

按钮：

```text
[Approve]
[Reject]
```

---

# 47. Notifications

通知类型：

```text
Experiment completed
Finding confirmed
Agent failed
Approval required
VM error
Detection evaluation completed
```

右上角 Bell。

---

# 48. Global Search

快捷键：

```text
Ctrl + K
```

搜索：

```text
Targets
Hypotheses
Experiments
Findings
Evidence
Runs
Agents
```

例如输入：

```text
HYP-017
```

直接：

```text
Hypothesis
Experiment
Evidence
Finding
```

---

# 49. Command Palette

`Ctrl + K`

支持：

```text
Start Research
Open Target
Open Finding
Create Experiment
View Lab
View Agents
Search Evidence
```

---

# 50. Settings

路由：

```text
/settings
```

Tab：

```text
General
Models
Agents
Tools
Lab
Policies
Notifications
Appearance
```

---

# 51. Model Settings

显示：

```text
Model Router

Small Model
Mid Model
Large Model
```

配置：

```text
Provider
Model
Temperature
Max Tokens
Timeout
```

不要把 API Key 直接明文显示。

---

# 52. Agent Settings

例如：

```text
Validation Agent

Model
GPT-5.x

Temperature
0.1

Max Iterations
20

Timeout
10m

Human Approval
Required
```

---

# 53. Lab Settings

```text
VM Provider
VM Pool
Snapshot Policy
Network Policy
Timeout
Max Concurrent Experiments
```

---

# 54. Policy Settings

采用类似：

```text
┌────────────────────────────────────────────┐
│ Tool Policy                                │
├────────────────────────────────────────────┤
│ run_lab_job                  HIGH          │
│ create_snapshot              LOW           │
│ revert_snapshot              MEDIUM       │
│ collect_dump                 MEDIUM        │
└────────────────────────────────────────────┘
```

支持：

```text
Allow
Deny
Require Approval
```

---

# 55. 全局状态设计

Zustand 管理 UI State：

```text
sidebar
theme
activeProject
notifications
commandPalette
modals
filters
```

TanStack Query 管理 Server State：

```text
projects
targets
runs
hypotheses
experiments
findings
evidence
agents
lab
```

不要把后端数据全部塞进 Zustand。

---

# 56. API Client

统一：

```text
src/lib/api.ts
```

例如：

```typescript
api.projects.list()
api.projects.get(id)

api.targets.list()
api.targets.get(id)

api.research.start()
api.research.get(id)
api.research.pause(id)
api.research.resume(id)

api.hypotheses.list()
api.experiments.list()

api.findings.list()
api.evidence.list()

api.agents.list()
api.lab.vms()
```

---

# 57. WebSocket / SSE

Research Run 必须支持实时更新。

推荐：

```text
WebSocket
```

用于：

```text
Agent status
Experiment logs
Research graph
VM status
Telemetry
Notifications
```

例如：

```text
ws://api/research/runs/{id}
```

事件：

```json
{
  "type": "agent.status",
  "agent": "validation",
  "status": "running"
}
```

---

# 58. 前端事件模型

统一 Event：

```typescript
interface ResearchEvent {
  id: string
  timestamp: string
  type: string
  source: string
  severity: string
  message: string
  metadata?: Record<string, unknown>
}
```

例如：

```text
agent.started
agent.completed
tool.started
tool.completed
experiment.started
experiment.completed
telemetry.received
finding.created
approval.required
```

---

# 59. UI 视觉设计

这是给 Kimi K3 特别重要的一部分。

整体：

```text
Dark First
Industrial
Professional
Dense
Technical
Minimal
```

不要：

```text
Cyberpunk
大量霓虹
大量渐变
发光边框
夸张动画
```

---

# 60. 推荐配色

背景：

```text
#09090B
#0F1115
#14161B
```

Panel：

```text
#15171C
#181A20
```

Border：

```text
#272A32
```

Text：

```text
Primary
#F4F4F5

Secondary
#A1A1AA

Muted
#71717A
```

Accent：

```text
Blue / Cyan
```

状态：

```text
Success → Green
Warning → Amber
Error → Red
Info → Blue
```

但不要大面积使用状态颜色。

---

# 61. 字体

推荐：

```text
Inter
```

代码：

```text
JetBrains Mono
```

中文：

```text
Noto Sans SC
```

---

# 62. Card 设计

不要过度圆角。

推荐：

```text
border-radius: 8px
```

不要：

```text
rounded-3xl
```

整体应该有一点：

> “工程师工具”的感觉。

---

# 63. 动画

只做功能型动画：

```text
Node Running
Progress
Status Transition
Toast
Modal
Skeleton
```

不要：

```text
粒子
背景流光
霓虹动画
大面积浮动
```

---

# 64. Loading

不要统一转圈。

使用：

```text
Skeleton
Progress
Streaming Log
Agent Activity
```

例如：

```text
Reverse Engineering

████████████░░░░ 78%

Analyzing:
DispatchDeviceControl
```

---

# 65. Error UX

错误不能只显示：

```text
Something went wrong.
```

应该：

```text
Experiment failed

Reason:
VM became unreachable.

Affected:
EXP-021

Suggested action:
Restore snapshot and retry.

[Retry]
[View Logs]
[View VM]
```

---

# 66. 空状态

例如没有 Finding：

```text
No findings yet

Run a research task to start discovering validated findings.

[Start Research]
```

---

# 67. Responsive

主要目标：

```text
Desktop
1440 × 900
1920 × 1080
2560 × 1440
```

最低支持：

```text
1280px
```

移动端不是第一优先级。

---

# 68. 权限 UI

角色：

```text
Admin
Researcher
Analyst
Viewer
```

例如：

Researcher：

```text
Start Research
Run Experiment
Approve Medium
```

Viewer：

```text
View Only
```

前端必须隐藏无权限操作，但：

> **权限最终必须由后端控制，前端隐藏只是 UX。**

---

# 69. Audit Log

页面：

```text
/audit
```

记录：

```text
User
Action
Target
Time
Result
IP / Session
```

例如：

```text
14:32
researcher
Approved EXP-021

14:30
agent
Created HYP-017

14:21
validation-agent
Started EXP-021
```

---

# 70. 前端组件目录

推荐：

```text
src/
├── components/
│   ├── layout/
│   ├── navigation/
│   ├── dashboard/
│   ├── research/
│   ├── hypothesis/
│   ├── experiment/
│   ├── finding/
│   ├── evidence/
│   ├── detection/
│   ├── lab/
│   ├── agents/
│   ├── tools/
│   ├── graphs/
│   ├── charts/
│   └── common/
│
├── pages/
│   ├── dashboard/
│   ├── projects/
│   ├── targets/
│   ├── research/
│   ├── hypotheses/
│   ├── experiments/
│   ├── findings/
│   ├── evidence/
│   ├── detection/
│   ├── lab/
│   ├── agents/
│   ├── tools/
│   ├── audit/
│   └── settings/
│
├── hooks/
├── stores/
├── api/
├── types/
├── lib/
└── router/
```

---

# 71. 第一阶段 Kimi K3 不需要实现的内容

为了避免 Kimi 一上来把项目做得过重，第一阶段：

**不要实现：**

```text
真实 VM 控制
真实 Driver 分析
真实 Debugger
真实 EDR 接入
真实 Telemetry
真实 Agent Tool Calling
真实 WebSocket Backend
```

全部先 Mock。

---

# 72. 第一阶段必须实现的页面

优先：

```text
01 Login
02 Dashboard
03 Projects
04 Project Detail
05 Targets
06 Target Detail
07 Hypotheses
08 Hypothesis Detail
09 Experiments
10 Experiment Detail
11 Findings
12 Finding Detail
13 Research Run
14 Agents
15 Windows Lab
16 Evidence
17 Detection Evaluation
18 Settings
```

---

# 73. Mock 数据必须真实感强

不要：

```text
Test 1
Test 2
Test 3
```

使用：

```text
DRV-001
HYP-017
EXP-021
RUN-042
EVD-119
FND-007
WIN11-04
```

例如：

```text
Driver:
AcmeFilter.sys

Version:
4.7.21

Architecture:
x64

Hash:
7c3e...a91d
```

所有数据之间必须有关联。

---

# 74. Mock Research Run

例如：

```text
RUN-042

Target:
AcmeFilter.sys

Status:
RUNNING

Current Agent:
Validation Agent

Current Phase:
Validation

Progress:
78%
```

Graph：

```text
Planner ✓
Recon ✓
Reverse ✓
Hypothesis ✓
Experiment Planner ✓
Validation ●
Triage ○
Telemetry ○
Detection ○
QA ○
```

---

# 75. Mock Finding

```text
FND-007

Severity:
HIGH

Confidence:
94%

Status:
CONFIRMED

Target:
AcmeFilter.sys

Related Hypothesis:
HYP-017

Related Experiment:
EXP-021

Evidence:
7
```

---

# 76. Mock Detection Evaluation

```text
DET-003

Target:
AcmeFilter.sys

Experiment:
EXP-021

Coverage:
78%

Detected:
111

Partial:
17

Not Observed:
14

Robustness:
MEDIUM
```

---

# 77. 页面之间必须互相跳转

例如：

点击：

```text
HYP-017
```

可以进入：

```text
Hypothesis Detail
```

然后：

```text
Validation History
 → EXP-021
```

再：

```text
EXP-021
 → RUN-042
```

再：

```text
Evidence
 → EVD-119
```

最终：

```text
FND-007
```

整个系统形成：

```text
Target
 ↓
Hypothesis
 ↓
Experiment
 ↓
Run
 ↓
Evidence
 ↓
Finding
```

---

# 78. 最重要的交互：Research Run

用户点击：

```text
[Start Research]
```

弹窗：

```text
Start Research

Target
[ AcmeFilter.sys ]

Research Scope
☑ Recon
☑ Reverse Engineering
☑ Hypothesis
☑ Validation
☑ Detection Evaluation

Max Experiments
[ 10 ]

Require Approval
☑ High Risk

[Start Research]
```

点击之后：

```text
Creating Research Run...
```

跳转：

```text
/research/runs/RUN-042
```

然后实时看到 Graph 推进。

---

# 79. 最重要的交互：Approval

当：

```text
WAITING_APPROVAL
```

整个 Run 页面顶部出现：

```text
⚠ Approval Required

Validation Agent requests approval to continue.

Experiment:
EXP-021

Environment:
WIN11-04

[Approve]
[Reject]
```

点击：

```text
Approve
```

Graph 自动继续。

---

# 80. Kimi K3 第一阶段开发任务

可以直接给它下面这段作为执行要求：

> **你现在负责实现 DRA 前端 MVP。**
>
> 使用 React + TypeScript + Vite + TailwindCSS + shadcn/ui + React Router + TanStack Query + Zustand + Recharts + React Flow + Monaco Editor。
>
> 先不连接真实后端，所有 API 使用 Mock Service。
>
> 重点完成：
>
> 1. Dashboard
> 2. Project
> 3. Target
> 4. Hypothesis
> 5. Experiment
> 6. Research Run
> 7. Finding
> 8. Evidence
> 9. Detection Evaluation
> 10. Windows Lab
> 11. Agents
> 12. Settings
>
> 必须实现完整路由、页面跳转、Mock 数据、Loading、Error、Empty、Running、Paused、Approval、Completed 等状态。
>
> 所有 Mock 数据必须具有关联关系，例如 Target → Hypothesis → Experiment → Research Run → Evidence → Finding。
>
> Research Run 页面必须使用 React Flow 实现 Agent Graph。
>
> Target Reverse Engineering 页面必须预留 Monaco + Call Graph 区域。
>
> Experiment Detail 页面必须包含 Timeline、Environment、Live Logs、Artifacts。
>
> Windows Lab 页面必须包含 VM Pool、VM 状态、Snapshot。
>
> Detection Evaluation 页面必须包含 Coverage、Telemetry Timeline、Detection Result、Baseline / Variant Comparison。
>
> 整体 UI 使用深色、专业、工业化安全研究平台风格，避免赛博朋克和过度装饰。
>
> 所有组件保持高复用性，避免把大量 UI 写在单个 Page 文件中。
>
> API、Types、Mock Data、Components、Pages、Hooks、Stores 必须分层。
>
> 第一阶段不要实现真实 VM、真实驱动分析、真实 EDR、真实 Agent Tool Calling，只建立完整前端交互和数据结构。
>
> 最终要求项目可以直接 `npm install && npm run dev` 启动。

---

# 81. 我建议 Kimi K3 的开发顺序

别让它一次性生成整个项目，那样很容易出现“页面很多，但每个页面都半成品”的情况。

按这个顺序让它做：

```text
第一轮
│
├── 项目初始化
├── Layout
├── Sidebar
├── Header
├── Theme
└── Router

        ↓

第二轮
│
├── Dashboard
├── Projects
└── Targets

        ↓

第三轮
│
├── Hypotheses
├── Experiments
└── Findings

        ↓

第四轮
│
├── Research Run
├── React Flow
└── Agent Timeline

        ↓

第五轮
│
├── Evidence
├── Detection
└── Windows Lab

        ↓

第六轮
│
├── Agents
├── Tools
├── Settings
└── Audit

        ↓

第七轮
│
├── 全局 Mock API
├── Loading
├── Error
├── Empty
├── Approval
└── 全链路交互

        ↓

最终
└── UI Polish + Bug Fix
```

**这样做出来的前端会比“一次性让 Kimi 生成 20 个页面”靠谱很多。**

而且最关键的是，前端的数据模型现在已经和我们后面的 **LangGraph State / Agent / Experiment / Evidence / Finding** 对齐了。后面真正接 FastAPI 时，不需要推翻前端重写，只需要把 Mock Service 换成真实 API 即可。
