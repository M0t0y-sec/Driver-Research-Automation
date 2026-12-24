# Changelog

All notable changes to this project are documented in this file. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-24

### Added

- Static analysis toolchain: PE parsing (`analyze_pe`), printable string
  extraction (`static_strings`), IOCTL and dispatch-handler extraction
  (`ioctl_extract`), attack-surface extraction (`attack_surface_extract`)
  and IOCTL PoC source generation (`poc_generate`).
- 19-node LangGraph research pipeline: grounded hypothesis generation,
  disassembly-grounded reverse agent, evidence registrar, QA auditor and
  reporter.
- Evidence system: evidence kinds, E0–E7 strength with deterministic
  downgrade rules, lineage.
- Three-stage QA auditor: structural rules → deterministic evidence gate →
  LLM review. Attack-surface facts alone cannot pass the gate.
- Tool Gateway: policy engine, approvals, audit log, idempotency keys,
  artifact hashes.
- WinDbg crash triage: `!analyze -v` parser, defect classification, module
  attribution, root cause, security impact and exploitability assessment.
- VirtualBox lab provider, pre-experiment health check and VM
  fingerprinting; `lab_execute` reports `not_available` until an in-guest
  harness exists.
- Anthropic LLM provider with small/mid/large tier routing and a
  deterministic mock fallback.
- FastAPI server, React 18 web console, local JSON and content-addressed
  artifact storage.
- `DraTestDriver`: deliberately vulnerable WDM driver with build script,
  installer and an end-to-end validation guide.
- No-key static research demo (`server/examples/run_static_research.py`);
  on stock `beep.sys` it extracts four observations and correctly returns
  zero hypotheses and zero findings.
- Bilingual README (English / 简体中文) with SVG banner, logo, pipeline and
  architecture diagrams; architecture, lab-setup and roadmap guides; design
  records, changelog, citation metadata and community files.
- CI workflow (server tests on Windows, web build on Linux), issue forms,
  PR template, Dependabot, Code of Conduct, security policy and
  contribution guide.

### Fixed

- `Button` supports `asChild` via `@radix-ui/react-slot`; the web
  production build (`tsc -b && vite build`) succeeds.
- pnpm 12 installs work from a clean checkout: the `esbuild` postinstall is
  approved and the lockfile is in sync.
- Added the missing `lab/dra-test-driver/install.ps1` referenced by the
  build script and the lab README.

[Unreleased]: https://github.com/M0t0y-sec/Driver-Research-Automation/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/M0t0y-sec/Driver-Research-Automation/releases/tag/v0.1.0
