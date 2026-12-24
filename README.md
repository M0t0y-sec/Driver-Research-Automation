<div align="center">

<img src="docs/assets/banner.svg" alt="DRA — Driver Research Automation: evidence-driven, AI-assisted research for Windows kernel drivers" width="100%" />

# DRA — Driver Research Automation

**Evidence-driven, AI-assisted security research for Windows kernel drivers.**

Static facts → falsifiable hypotheses → generated PoC source → isolated-VM validation → WinDbg crash triage → evidence-gated findings.

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/M0t0y-sec/Driver-Research-Automation/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/M0t0y-sec/Driver-Research-Automation?label=release&color=22d3ee)](https://github.com/M0t0y-sec/Driver-Research-Automation/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg?logo=python&logoColor=white)](server/pyproject.toml)
[![React 18 + TypeScript](https://img.shields.io/badge/React_18-TypeScript-3178C6.svg?logo=react&logoColor=white)](web/package.json)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Architecture](#architecture) · [Capabilities](#capabilities) · [Roadmap](#roadmap) · [Documentation](#documentation)

</div>

<details>
<summary><b>Table of contents</b></summary>

- [What is DRA?](#what-is-dra)
- [Why DRA](#why-dra)
- [How it works](#how-it-works)
- [See it in action](#see-it-in-action)
- [Capabilities](#capabilities)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Lab validation](#lab-validation)
- [Roadmap](#roadmap)
- [FAQ](#faq)
- [Responsible use](#responsible-use)
- [Documentation](#documentation)
- [Contributing and security](#contributing-and-security)
- [Citation](#citation)
- [License](#license)

</details>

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

## Why DRA

LLM-assisted security tooling has a well-known failure mode: confident
prose with nothing reproducible behind it. DRA is designed around the
opposite discipline.

| | Principle | What it means in the code |
|---|---|---|
| 🧱 | **Evidence before conclusions** | Findings must cite defect-level evidence (`sink` / `control_flow` / `crash`) anchored to a real location. Attack-surface material caps at E2. |
| 🔒 | **The model never touches the machine** | Agents reach tools only through the Tool Gateway: policy checks, approvals, audit log, idempotency keys and artifact hashes. |
| 🧪 | **Reproducible experiments** | Golden snapshot → pre-flight health check → VM fingerprint → deterministic triage from `!analyze -v`. |
| 🚫 | **Zero is a valid answer** | Hypotheses need a falsification criterion and real observation IDs. A driver with only an attack surface yields zero findings by design. |

## How it works

<img src="docs/assets/pipeline.svg" alt="DRA research pipeline: 19 LangGraph nodes in four stages" width="100%" />

1. **Ground** — `planner → recon → reverse`: PE facts, IOCTL codes,
   dispatch-handler RVA, disassembly-grounded dataflow findings.
2. **Hypothesize** — `hypothesis → hypothesis_ranking → input_generation →
   experiment_planner → validation`: falsifiable hypotheses grounded in
   observation IDs, experiment plans, and recorded crash ingestion.
3. **Triage** — `triage → root_cause → impact → exploitability`:
   deterministic parsing of `!analyze -v` into defect class, module
   attribution, root cause, impact and exploitability.
4. **Gate** — `evidence_registrar → telemetry → visibility → detection →
   robustness → qa_auditor → reporter`: evidence kinds, E0–E7 strength and
   lineage; structural rules, a deterministic veto gate, then LLM review.

The graph state (`ResearchState`) carries IDs, summaries and status; large
records stay in the local JSON store and are loaded through `AgentOps`.

## See it in action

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

This is real output from a stock Windows driver. `beep.sys` exposes IOCTL
`0x00010000` in a dispatch handler at RVA `0x1010` and the device
`\Device\Beep`. Those facts become four observations and four evidence
records. None of them proves a defect, so the grounded hypothesis step
returns zero hypotheses and the QA gate produces zero findings. When
defect-level evidence exists — a sink, a missing check, or a crash anchored
to a real location — the same pipeline can reach a QA-gated finding.

The demo needs no API key and no VM, and leaves no files behind. Run it on
any driver with `python examples/run_static_research.py <path-to-driver.sys>`.

## Capabilities

| Capability | Status | Where |
|---|---|---|
| PE parsing, imports/exports, static strings | ✅ Available | `server/dra/tools/tools/analyze_pe.py`, `static_strings.py` |
| IOCTL and dispatch-handler extraction (capstone) | ✅ Available | `server/dra/tools/tools/ioctl_extract.py` |
| Attack-surface extraction | ✅ Available | `server/dra/tools/tools/attack_surface_extract.py` |
| PoC C source generation (per-METHOD buffer handling) | ✅ Available | `server/dra/tools/tools/poc_generate.py` |
| 19-node LangGraph research pipeline | ✅ Available | `server/dra/graph/` |
| Hypothesis grounding and rejection records | ✅ Available | `server/dra/agents/hypothesis.py` |
| Disassembly-grounded reverse agent | ✅ Available | `server/dra/agents/reverse.py` |
| Evidence system: kinds, E0–E7 strength, lineage | ✅ Available | `server/dra/evidence/` |
| QA gate: rules + deterministic evidence gate + LLM review | ✅ Available | `server/dra/qa/` |
| Tool Gateway: policy, approval, audit, idempotency | ✅ Available | `server/dra/tools/` |
| WinDbg crash triage: parse, classify, root cause, impact, exploitability | ✅ Available | `server/dra/triage/`, `server/dra/agents/triage.py` |
| VirtualBox lab provider, health check, VM fingerprint | ✅ Available | `server/dra/lab/` |
| Anthropic LLM provider with tier routing | ✅ Available | `server/dra/llm/` |
| Web console (React SPA) | ✅ Available | `web/` |
| In-guest execution (`lab_execute`) | 🚧 Not yet wired | Reports `not_available`; see [lab setup](docs/lab-setup.md) |
| Input generation, telemetry, visibility / detection / robustness evaluation | 🧩 Placeholder nodes | `server/dra/agents/` |

## Architecture

<img src="docs/assets/architecture.svg" alt="DRA system architecture: web console, FastAPI server, LangGraph pipeline, tool gateway, evidence/QA gate, LLM provider, VirtualBox lab and target driver" width="100%" />

- **Web console** — React 18 + Vite + TypeScript, proxying `/api` to the server.
- **DRA server** — FastAPI routers in front of the LangGraph pipeline, the
  Tool Gateway, the evidence store and the QA gate.
- **LLM provider** — Anthropic Claude with small/mid/large tier routing, or
  the deterministic mock (the default).
- **Lab** — VirtualBox via `VBoxManage`, golden snapshot, health check and
  `kd.exe` crash capture.
- **Storage** — local JSON records plus a content-addressed artifact
  directory, with an append-only audit log.

For the full description — node-by-node behaviour, evidence model, QA gate,
tool list, API surface — see [docs/architecture.md](docs/architecture.md)
([简体中文](docs/architecture.zh-CN.md)).

## Repository layout

```text
.
├── README.md · README.zh-CN.md     Project overview (English / 简体中文)
├── CHANGELOG.md · CITATION.cff
├── docs/
│   ├── assets/                     Banner, logo, pipeline and architecture diagrams
│   ├── architecture.md · .zh-CN.md Implementation architecture
│   ├── lab-setup.md · .zh-CN.md    VM + WinDbg lab setup and end-to-end validation
│   ├── roadmap.md · .zh-CN.md      Shipped / next / later
│   └── design/                     Design records (Chinese)
├── server/                         FastAPI + LangGraph backend (package `dra`)
│   ├── dra/                        agents, graph, tools, evidence, qa, lab, llm, triage, ...
│   ├── examples/                   No-key static research demo
│   ├── scripts/                    live LLM smoke test
│   └── tests/                      pytest suite
├── web/                            Vite + React 18 + TypeScript console
├── lab/dra-test-driver/            Deliberately vulnerable WDM driver for pipeline validation
├── AGENTS.md                       Rules for AI contributors
├── CONTRIBUTING.md · SECURITY.md · CODE_OF_CONDUCT.md
└── .github/                        CI, issue forms, PR template, Dependabot, CODEOWNERS
```

## Quick start

**Prerequisites**

- Windows 10/11 for the lab and kernel-driver workflow
- Python 3.12+ (3.13 is the tested runtime)
- Node.js 20+ and pnpm (CI uses pnpm 12.3.4)
- Optional, for lab validation: VirtualBox 7.x, a Windows 11 guest VM,
  WinDbg (`kd.exe`), Visual Studio 2022 + Windows 11 WDK

**1 · Backend**

```bash
cd server
python -m venv .venv
# Windows:        .venv\Scripts\activate
# Linux / macOS:  source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m uvicorn dra.main:app --host 127.0.0.1 --port 8000
```

**2 · Frontend**

```bash
cd web
pnpm install
pnpm dev            # http://127.0.0.1:5173 — /api is proxied to :8000
```

**3 · Verify**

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

## Roadmap

- [x] Static analysis toolchain, grounded hypotheses, evidence and QA
  gate, WinDbg triage, VirtualBox provider and health checks
- [x] Test-signing driver fixture (`DraTestDriver`) with build and install
  scripts
- [ ] In-guest execution harness behind `lab_execute`
- [ ] End-to-end dynamic validation in a real VM
- [ ] Telemetry, visibility, detection and robustness evaluation nodes
- [ ] LLM-backed planner and input generation

See [docs/roadmap.md](docs/roadmap.md) ([简体中文](docs/roadmap.zh-CN.md)) for
the full plan and its ground rules.

## FAQ

**Is DRA an autonomous exploit generator?**
No. DRA is an evidence-driven research assistant. `poc_generate` emits
compilable C source for use in an isolated lab you control; nothing runs
automatically, and `lab_execute` reports `not_available` until an in-guest
harness exists.

**Do I need an Anthropic API key?**
No. The default provider is a deterministic mock and every test runs
offline. Real model quality requires `DRA_LLM_PROVIDER=anthropic` with your
own key.

**Do I need a virtual machine?**
Only for dynamic validation. The static pipeline, evidence and QA gates and
the full test suite run without a VM.

**Why did `beep.sys` produce zero findings?**
Because attack-surface facts are not a defect. The QA gate requires
defect-level evidence anchored to a real location; the zero result is the
platform working as intended.

**Which Python and Node versions are supported?**
Python 3.12+ (3.13 is tested); Node.js 20+ with pnpm 12.

**Where is runtime data stored?**
Under `<repo>/artifacts/` by default: JSON records, `audit.log.jsonl` and
content-addressed artifacts. Override with `DRA_DATA_DIR` and
`DRA_ARTIFACTS_DIR`.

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
| [Architecture](docs/architecture.md) · [中文](docs/architecture.zh-CN.md) | Implemented architecture, node by node |
| [Lab setup](docs/lab-setup.md) · [中文](docs/lab-setup.zh-CN.md) | VirtualBox + WinDbg setup and end-to-end validation |
| [Roadmap](docs/roadmap.md) · [中文](docs/roadmap.zh-CN.md) | Shipped, next and later — plus the ground rules |
| [Design records](docs/design/README.md) | Design documents (Chinese) |
| [Changelog](CHANGELOG.md) | Release history |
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
- [Code owners](.github/CODEOWNERS) · [Issue forms](.github/ISSUE_TEMPLATE) ·
  [PR template](.github/PULL_REQUEST_TEMPLATE.md)

## Citation

If you use DRA in research, cite it through [CITATION.cff](CITATION.cff)
(GitHub's **Cite this repository** menu) or:

```bibtex
@software{dra_2026,
  title  = {DRA — Driver Research Automation},
  author = {M0t0y-sec},
  year   = {2026},
  url    = {https://github.com/M0t0y-sec/Driver-Research-Automation},
  license = {MIT}
}
```

## License

[MIT](LICENSE) © M0t0y-sec

---

<div align="center">

<sub>If DRA helps your research, a ⭐ helps others find it.</sub>

<a href="https://star-history.com/#M0t0y-sec/Driver-Research-Automation&amp;Date">
  <img src="https://api.star-history.com/svg?repos=M0t0y-sec/Driver-Research-Automation&amp;type=Date" alt="Star history" width="560" />
</a>

</div>
