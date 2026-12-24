# Architecture

This document describes what the repository implements today. The
forward-looking design record lives in [`docs/design/`](design/README.md)
(Chinese).

![DRA system architecture](assets/architecture.svg)

## 1. System overview

DRA is three cooperating parts:

| Part | Path | Stack |
|---|---|---|
| Backend API and research pipeline | `server/` | Python 3.12+, FastAPI, LangGraph, Pydantic v2 |
| Web console | `web/` | Vite, React 18, TypeScript, TanStack Query |
| Lab fixture driver | `lab/dra-test-driver/` | WDM kernel driver, Visual Studio 2022 + WDK |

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

The graph state (`ResearchState` in `server/dra/graph/state.py`) carries
IDs, summaries, status and routing fields. Large records live in the
store and are loaded by agents through `AgentOps`
(`server/dra/agents/_ops.py`). The pipeline is defined in
`server/dra/graph/subgraphs/research.py`.

## 2. Research pipeline

![DRA research pipeline](assets/pipeline.svg)

The graph runs these nodes in order:

```text
planner → recon → reverse → hypothesis → hypothesis_ranking
        → input_generation → experiment_planner → validation
        → triage → root_cause → impact → exploitability
        → evidence_registrar → telemetry → visibility → detection
        → robustness → qa_auditor → reporter
```

| Node | Module | Implemented behaviour |
|---|---|---|
| `planner` | `agents/planner.py` | Rejects projects without `authorized_use=true`; records a research plan. |
| `recon` | `agents/recon.py` | Runs `analyze_pe`, `static_strings` and `attack_surface_extract` through the Tool Gateway; stores structured Observations and an AttackSurface. |
| `reverse` | `agents/reverse.py` | Disassembles the IOCTL dispatch handler (and reachable helpers) with capstone, asks the model for structured functions/dataflow findings, then drops any claimed symbol or instruction RVA absent from the listing. |
| `hypothesis` | `agents/hypothesis.py` | Model-generated hypotheses are accepted only when they cite an existing observation id and carry a `falsification` criterion. Others go to `hypothesis_rejected`. Returning zero hypotheses is valid. |
| `hypothesis_ranking` | `agents/hypothesis.py` | Ranks grounded hypotheses from a score breakdown; selects the top candidates. |
| `input_generation` | `agents/input_generation.py` | Placeholder node. |
| `experiment_planner` | `agents/experiment.py` | Writes an `ExperimentPlan` for the top selected hypothesis. |
| `validation` | `agents/validation.py` | Collects recorded crash records for the research run. No crash is fabricated. |
| `triage` | `agents/triage.py` | Parses WinDbg `!analyze -v` text, classifies the defect, attributes it to a module and registers defect-level `crash` evidence. |
| `root_cause` | `agents/triage.py` | Writes a `RootCause` (category, function, instruction region, trigger, reproducibility). Deterministic. |
| `impact` | `agents/triage.py` | Writes a `SecurityImpact` using the threat actor and exploitability inputs. Deterministic. |
| `exploitability` | `agents/triage.py` | Writes an `ExploitabilityAssessment` (theoretical / plausible / demonstrated). Deterministic. |
| `evidence_registrar` | `agents/evidence_registrar.py` | Registers `Evidence` records with types, strengths and lineage links. |
| `telemetry` | `agents/telemetry.py` | Placeholder node. |
| `visibility` | `agents/detection.py` | Records an explicit "no live execution performed" VisibilityResult. |
| `detection` | `agents/detection.py` | Placeholder node. |
| `robustness` | `agents/detection.py` | Placeholder node. |
| `qa_auditor` | `agents/qa_auditor.py` | Builds a candidate finding from the top hypothesis, runs the three-stage QA auditor, and sets the finding status from the decision. |
| `reporter` | `agents/reporter.py` | Produces a report payload for the run's findings. |

Triage, root cause, impact and exploitability are deterministic and
local: no LLM call, no lab call, no network. A crash without a readable
analysis produces explicit `unknown` records.

## 3. Evidence and the QA gate

Evidence is classified along two independent axes.

**What it proves** (`server/dra/evidence/kinds.py`):

| Kind | Meaning |
|---|---|
| `surface` | Interface exists: device name, IOCTL constant, MajorFunction store, imported primitive |
| `sink` | Concrete dangerous operation reachable from attacker input (copy sink, unchecked index) |
| `control_flow` | Concrete path or missing check (missing probe, bounds check, overflow expression) |
| `crash` | Real crash stack / bugcheck tied to attacker input |
| `root_cause` | Defect cause identified |
| `impact` | Security impact confirmed |

`DEFECT_KINDS = {sink, control_flow, crash}`. Attack-surface facts can
be strong evidence that an interface exists; they cannot show that any
path mishandles attacker input.

**How well it is established** (`server/dra/evidence/strength.py`):

| Grade | Meaning |
|---|---|
| E0 | LLM opinion |
| E1 | Static observation |
| E2 | Dynamic observation |
| E3 | Reproducible signal |
| E4 | Crash / dump |
| E5 | Root cause linked |
| E6 | Security impact confirmed |
| E7 | QA passed |

Grades are re-derived from structured fields at review time, with
downgrades: missing `source_artifact_hash` or an unusable location drops
one level; import-table-only material caps at E1; attack-surface material
caps at E2.

The QA auditor (`server/dra/qa/auditor.py`) runs three stages:

1. **Structural rules** — a failed rule returns `retry` without an LLM call.
2. **Deterministic evidence gate** (`evaluate_finding_gate` in
   `server/dra/qa/rules.py`) — vetoes the finding to `inconclusive`
   without consulting the LLM. A finding needs a usable location, at least
   one cited defect-level evidence anchored to a real location, sufficient
   effective strength (E2+, or E1 with a real location), and support that
   is not import-only.
3. **LLM review** — only reached when the gate passes. The model may
   confirm `pass` or be stricter; a missing or malformed verdict defaults
   to `inconclusive`.

Decision to status mapping: `pass → qa_pass`, `retry → evidence_review`,
`reject → false_positive`, `inconclusive → needs_human`.

## 4. Tool Gateway

`server/dra/tools/gateway.py` is the only path from agents to tools. Each
call is a `ToolRequest` with a project, target, requester, parameters and
an idempotency key. The gateway applies the policy engine, handles
approval-gated tools, records a `ToolRun` with the result and artifact
hashes, and appends audit entries.

Built-in tools (`server/dra/tools/tools/`):

| Tool | Risk | What it does |
|---|---|---|
| `analyze_pe` | low | PE header, sections, imports, exports via pefile |
| `ingest_target` | low | Hashes a sample and registers it in the artifact store |
| `static_strings` | low | Printable ASCII / UTF-16LE string extraction |
| `ioctl_extract` | low | Locates `DriverEntry` and the `IRP_MJ_DEVICE_CONTROL` handler, enumerates IOCTL codes, device names and security-relevant imports via capstone |
| `attack_surface_extract` | low | Derives attack-surface items from PE + IOCTL facts; reachability stays `unknown` unless the evidence determines it |
| `poc_generate` | high | Generates compilable C source for an IOCTL PoC with per-METHOD buffer handling, compile commands and run prerequisites. Source only; nothing executes. |
| `lab_health_check` | medium | Pre-experiment health check against the configured lab provider |
| `lab_create_snapshot` | medium | Creates a snapshot on the configured lab VM |
| `lab_execute` | high | Reports `not_available` until an in-guest execution harness exists |

## 5. LLM layer

`server/dra/llm/` defines a provider interface and a task router. Every
LLM task carries a tier (`small`, `mid`, `large`) and a temperature from
`ROUTING_TABLE` in `router.py`.

- `DRA_LLM_PROVIDER=mock` (default) — deterministic, no network.
- `DRA_LLM_PROVIDER=anthropic` — real Claude calls. Requires
  `DRA_ANTHROPIC_API_KEY` (or `ANTHROPIC_API_KEY`). Missing keys and
  unknown providers log a warning and fall back to the mock client.

Untrusted material passes through `server/dra/untrusted/wrapper.py`
before it reaches a prompt: output is truncated to 16 KB, instruction-like
patterns are flagged, and the payload is wrapped in an
`<UNTRUSTED_DATA>` envelope.

## 6. Lab and crash triage

`server/dra/lab/` defines a provider abstraction with a VirtualBox
backend (`virtualbox.py`, driven through `VBoxManage`) and an explicitly
unavailable backend used when no real provider is configured. The
VirtualBox provider covers VM queries, snapshot create/restore,
start/stop, serial kernel-debug wiring and VM fingerprinting.

The pre-experiment health check (`lab/health.py`) verifies:

- `VBoxManage` exists and reports a version
- the configured VM exists and is in a ready state (`poweroff` / `saved`)
- the configured golden snapshot exists
- COM1 is wired to a host pipe for kernel debugging
- `kd.exe` is installed (PATH, `DRA_KD_PATH`, or Windows Kits directories)

`server/dra/triage/` turns WinDbg `!analyze -v` text into structured
results without an LLM: `parse_windbg_analysis` → `classify_defect` →
`assess_impact` → `assess_exploitability`.

## 7. Storage and API

Storage is local JSON plus a content-addressed filesystem artifact store
(`server/dra/storage/`). Under the data directory (`artifacts/data` by
default) each record kind has its own directory — projects, targets,
research, observations, hypotheses, experiments, crashes, evidence,
findings, qa_reviews, approvals, tool_runs, visibility, detection,
robustness, and others — plus `audit.log.jsonl`. Uploaded targets and
artifacts live under `artifacts/artefacts`.

FastAPI routers (`server/dra/api/`) expose:

| Area | Endpoints |
|---|---|
| Health & overview | `GET /health`, `GET /dashboard` |
| Projects | `POST /projects`, `GET /projects`, `GET /projects/{id}`, `GET /projects/{id}/lineage` |
| Targets | `POST /targets` (multipart upload), `GET /targets`, `GET /targets/{id}` |
| Research | `POST /research/start`, `GET /research`, `GET /research/{id}`, `POST /research/{id}/cancel` |
| Reads | `GET /hypotheses…`, `/experiments`, `/findings…` (incl. `/evidence-chain`, `/replay-bundle`), `/evidence…`, `/qa-reviews`, `/approvals…`, `/tool-runs…`, `/visibility`, `/detection-results`, `/robustness-results` |
| Lab | `GET /lab/health`, `GET /lab/snapshots`, `GET /lab/vms` |

A project must be created with `authorized_use: true` before targets can
be uploaded or research started.

## 8. Web console

`web/src/router.tsx` defines the routes: dashboard, projects, targets,
hypotheses, experiments, research runs, findings (with evidence-chain and
replay views), evidence, detection, lab, approvals, QA reviews, agents,
tools and settings. The client (`src/api/client.ts`) calls `/api/...`,
which the Vite dev server proxies to `http://127.0.0.1:8000` with the
`/api` prefix stripped.

## 9. Testing

`server/tests/` is a pytest suite covering the static tools, the research
graph, evidence and QA gates, crash triage, PoC generation, lab health
checks, the tool gateway, the API and the LLM provider layer. The web
console is type-checked and bundled by `pnpm build` (`tsc -b && vite
build`).
