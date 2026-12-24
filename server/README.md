# DRA Server

FastAPI backend for DRA (Driver Research Automation). For the project
overview, architecture and full quick start, see the
[root README](../README.md) and [docs/architecture.md](../docs/architecture.md).

## Requirements

- Python 3.12+ (3.13 is the tested runtime)
- Windows 10/11 for the lab and kernel-driver workflow

## Install and run

```bash
cd server
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m uvicorn dra.main:app --host 127.0.0.1 --port 8000
```

- OpenAPI UI: <http://127.0.0.1:8000/docs>
- Liveness and active providers: `GET /health`

Configuration is read from process environment variables; see
[`.env.example`](.env.example). The server does not load `.env` files
automatically.

## Tests

```bash
python -m pytest -q
```

The suite covers static analysis, the research graph, evidence/QA gates,
crash triage, PoC generation, lab health checks and the LLM provider layer.

## Static research demo

```bash
python examples/run_static_research.py C:\Windows\System32\drivers\beep.sys
```

Runs the 19-node static pipeline with the mock LLM in temporary storage and
prints a JSON summary. No API key, no VM, and no files left behind.

## Package layout

```text
dra/
  main.py       FastAPI entry point
  config.py     environment and storage paths
  api/          FastAPI routers
  agents/       research graph nodes
  graph/        LangGraph state machine
  tools/        tool gateway, policy, approval, audit, built-in tools
  evidence/     evidence kinds, strength derivation, lineage, registrar
  qa/           deterministic finding gate + QA auditor
  lab/          VirtualBox provider, health check, VM fingerprint
  llm/          provider abstraction, Anthropic client, mock, router
  triage/       WinDbg parser, defect classification, impact, exploitability
  untrusted/    untrusted-input wrapper for prompts
  storage/      local JSON stores and artifact store
  compliance/   authorization, threat model, variant policy
  models/       Pydantic v2 models
  prompts/      prompt builders
examples/       no-key static research demo
scripts/        live LLM smoke test
tests/          pytest suite
```

The design source of truth is
[`docs/design/v2-integrated-design.zh-CN.md`](../docs/design/v2-integrated-design.zh-CN.md)
(Chinese).
