<div align="center">

# DRA — Driver Research Automation

**Evidence-driven, AI-assisted security research for Windows kernel drivers.**

Static facts → falsifiable hypotheses → generated PoC source → isolated-VM validation → WinDbg crash triage → evidence-backed findings.

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg?logo=python&logoColor=white)](server/pyproject.toml)
[![React 18 + TypeScript](https://img.shields.io/badge/React_18-TypeScript-3178C6.svg?logo=react&logoColor=white)](web/package.json)

</div>

---

## What is DRA?

DRA (Driver Research Automation) is a research platform for Windows kernel
drivers. Given a `.sys` target and a VirtualBox lab, it produces an
auditable research record: static observations, falsifiable hypotheses,
generated PoC source, crash triage, evidence, and QA-gated findings.

The platform is built around one rule: **a conclusion needs structured
evidence that proves a defect**. Attack-surface facts — an IOCTL constant,
a device name, an imported `RtlCopyMemory` — are stored as facts, and the
QA gate keeps them from becoming findings on their own.

> **Use for authorized research only.** See [Responsible use](#responsible-use).

## Design principles

- **Evidence before conclusions.** Findings follow Observation → Hypothesis
  → Experiment → Evidence → Finding. The QA gate re-derives evidence strength
  from structured fields and vetoes unsupported findings before the LLM is
  consulted.
- **Facts and model speculation stay separate.** Agents write observations,
  evidence and triage records from tool output. Model opinions start at E0
  and never qualify as defect evidence.
- **The model never touches the environment directly.** Every tool call goes
  through the Tool Gateway: policy, approvals, audit log, idempotency keys
  and artifact hashes.
- **Zero is a valid result.** The hypothesis agent may return zero
  hypotheses; a driver with only attack-surface facts yields zero findings.
  Missing facts are recorded as `unknown`.
- **Crash ≠ vulnerability.** Triage is deterministic: parse `!analyze -v`,
  classify the defect, attribute the module, assess impact and
  exploitability.
- **Untrusted input stays untrusted.** Sample strings and tool output are
  truncated, flagged and wrapped in `<UNTRUSTED_DATA>` before they enter a
  prompt.

## Capabilities

| Capability | Status | Where |
|---|---|---|
| PE parsing, imports/exports, static strings | Available | `server/dra/tools/tools/analyze_pe.py`, `static_strings.py` |
| IOCTL and dispatch-handler extraction (capstone) | Available | `server/dra/tools/tools/ioctl_extract.py` |
| Attack-surface extraction | Available | `server/dra/tools/tools/attack_surface_extract.py` |
| PoC C source generation (per-METHOD buffer handling) | Available | `server/dra/tools/tools/poc_generate.py` |
| 19-node LangGraph research pipeline | Available | `server/dra/graph/` |
| Hypothesis grounding and rejection records | Available | `server/dra/agents/hypothesis.py` |
| Disassembly-grounded reverse agent | Available | `server/dra/agents/reverse.py` |
| Evidence system: kinds, E0–E7 strength, lineage | Available | `server/dra/evidence/` |
| QA gate: rules + deterministic evidence gate + LLM review | Available | `server/dra/qa/` |
| Tool Gateway: policy, approval, audit, idempotency | Available | `server/dra/tools/` |
| WinDbg crash triage: parse, classify, root cause, impact, exploitability | Available | `server/dra/triage/`, `server/dra/agents/triage.py` |
| VirtualBox lab provider, health check, VM fingerprint | Available | `server/dra/lab/` |
| Anthropic LLM provider with tier routing | Available | `server/dra/llm/` |
| Web console (React SPA) | Available | `web/` |
| In-guest execution (`lab_execute`) | Not yet wired | Reports `not_available`; see [lab setup](docs/lab-setup.md) |
| Input generation, telemetry, visibility / detection / robustness evaluation | Placeholder nodes | `server/dra/agents/` |

## Architecture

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

The graph runs: `planner → recon → reverse → hypothesis →
hypothesis_ranking → input_generation → experiment_planner → validation →
triage → root_cause → impact → exploitability → evidence_registrar →
telemetry → visibility → detection → robustness → qa_auditor → reporter`.
`ResearchState` carries IDs, summaries and status; large records live in
the local JSON store and artifact directory.

For the full description — node-by-node behaviour, evidence model, QA gate,
tool list, API surface — see [docs/architecture.md](docs/architecture.md)
([简体中文](docs/architecture.zh-CN.md)).

## Repository layout

```text
.
├── README.md · README.zh-CN.md     Project overview (English / 简体中文)
├── docs/
│   ├── architecture.md · .zh-CN.md Implementation architecture
│   ├── lab-setup.md · .zh-CN.md    VM + WinDbg lab setup and end-to-end validation
│   └── design/                     Design records (Chinese)
├── server/                         FastAPI + LangGraph backend (package `dra`)
│   ├── dra/                        agents, graph, tools, evidence, qa, lab, llm, triage, ...
│   ├── scripts/                    live LLM smoke test
│   └── tests/                      pytest suite
├── web/                            Vite + React 18 + TypeScript console
├── lab/dra-test-driver/            Deliberately vulnerable WDM driver for pipeline validation
├── AGENTS.md                       Rules for AI contributors
├── CONTRIBUTING.md · SECURITY.md · CODE_OF_CONDUCT.md
└── .github/                        CI, issue templates, PR template, Dependabot
```

## Quick start

**Prerequisites**

- Windows 10/11 for the lab and kernel-driver workflow
- Python 3.12+ (3.13 is the tested runtime)
- Node.js 20+ and pnpm (CI uses pnpm 12.3.4)
- Optional, for lab validation: VirtualBox 7.x, a Windows 11 guest VM,
  WinDbg (`kd.exe`), Visual Studio 2022 + Windows 11 WDK

**Backend**

```bash
cd server
python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux / macOS:  source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m uvicorn dra.main:app --host 127.0.0.1 --port 8000
```

**Frontend**

```bash
cd web
pnpm install
pnpm dev            # http://127.0.0.1:5173 — /api is proxied to :8000
```

**Checks**

```bash
cd server && python -m pytest -q    # backend tests
cd web && pnpm build                # tsc -b && vite build
```

**First run**

1. Open <http://127.0.0.1:5173> (API docs: <http://127.0.0.1:8000/docs>).
2. Create a project with **authorized use** enabled (`authorized_use: true`).
   Uploads and research runs are rejected for projects without it.
3. Upload a `.sys` target, start a research run, then inspect observations,
   hypotheses, evidence, QA reviews and findings.
4. Defaults: the LLM provider is deterministic `mock`; the lab provider is
   explicitly unavailable. Configure real providers with the variables below.

## Configuration

The server reads process environment variables; it does not load `.env`
files automatically. [`server/.env.example`](server/.env.example) lists every
value.

| Variable | Default | Purpose |
|---|---|---|
| `DRA_DATA_DIR` | `<repo>/artifacts/data` | JSON records and audit log |
| `DRA_ARTIFACTS_DIR` | `<repo>/artifacts/artefacts` | Content-addressed artifact store |
| `DRA_LOG_LEVEL` | `INFO` | Log level |
| `DRA_LLM_PROVIDER` | `mock` | `mock` or `anthropic` |
| `DRA_ANTHROPIC_API_KEY` | — | Anthropic key (falls back to `ANTHROPIC_API_KEY`); never commit it |
| `DRA_ANTHROPIC_MODEL_SMALL` / `_MID` / `_LARGE` | `claude-haiku-5-5` / `claude-sonnet-5-5` / `claude-opus-5-5` | Per-tier model ids |
| `DRA_LAB_PROVIDER` | `mock` | `mock` (explicitly unavailable) or `virtualbox` |
| `DRA_LAB_VM` | — | VirtualBox VM name or UUID |
| `DRA_LAB_SNAPSHOT` | — | Golden snapshot restored before experiments |
| `DRA_VBOXMANAGE` | PATH lookup | Explicit path to `VBoxManage.exe` |
| `DRA_KD_PATH` | PATH / Windows Kits lookup | Explicit path to `kd.exe` |

## Lab validation

DRA ships a deliberately vulnerable WDM driver as a pipeline fixture:
[`lab/dra-test-driver/`](lab/dra-test-driver/README.md). It exposes two
vulnerable IOCTLs (`0x222000` stack overflow, `0x222007` untrusted pointer)
and one safe negative control (`0x222008`). Host/guest setup, health check
and expected results are in [docs/lab-setup.md](docs/lab-setup.md)
([简体中文](docs/lab-setup.zh-CN.md)).

## Current status

- The static toolchain, research graph, evidence and QA gates, crash
  triage, PoC source generation, tool gateway, VirtualBox provider and lab
  health checks are implemented and covered by the pytest suite.
- `lab_execute` reports `not_available`; no in-guest execution harness is
  wired. The input-generation, telemetry and visibility/detection/robustness
  nodes are placeholders.
- The full dynamic loop (compile a PoC → deploy → run in a real VM → capture
  a dump → triage) has not yet been exercised against a real VM. The test
  driver and [lab setup guide](docs/lab-setup.md) exist for that validation.
- Real Anthropic calls are covered by transport-stubbed tests; live model
  quality depends on your key. Use `server/scripts/smoke_live_llm.py` to
  exercise it.
- The web console type-checks and builds; browser end-to-end coverage is
  limited.

## Responsible use

DRA is for authorized security research only:

- research drivers you own, are contracted to test, or are coordinating
  disclosure on;
- run experiments only in isolated VMs you control;
- do not point DRA at unauthorized third-party systems or production
  machines;
- findings are candidates for human review — follow coordinated vulnerability
  disclosure and do not export weaponized exploit code.

The design record ([integrated design v2](docs/design/v2-integrated-design.zh-CN.md))
defines the scope, threat-actor profiles and prohibited actions.

## Documentation

| Document | Description |
|---|---|
| [Architecture](docs/architecture.md) · [中文](docs/architecture.zh-CN.md) | Implemented architecture and data flow |
| [Lab setup](docs/lab-setup.md) · [中文](docs/lab-setup.zh-CN.md) | VirtualBox + WinDbg setup and end-to-end validation |
| [Design records](docs/design/README.md) | Design documents (Chinese) |
| [Server README](server/README.md) | Backend install, layout, tests |
| [Web README](web/README.md) | Frontend develop and build |
| [Test driver README](lab/dra-test-driver/README.md) | `DraTestDriver` IOCTLs, build and install (Chinese) |
| [AGENTS.md](AGENTS.md) | Writing and code rules for AI contributors |

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, tests, commit style, PR checklist.
- [SECURITY.md](SECURITY.md) — report vulnerabilities in DRA privately via
  GitHub Security Advisories. Do not attach real third-party driver binaries
  or exploit code to public issues.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant 2.1.

## License

[MIT](LICENSE) © M0t0y-sec
