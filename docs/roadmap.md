# Roadmap

DRA is built in vertical slices: each capability lands with tests and a
real path through the research graph. This page tracks where the platform
is and what comes next. The design behind it is recorded in
[`docs/design/`](design/README.md).

## Shipped

- [x] Static analysis toolchain: PE parsing, string extraction, IOCTL and
  dispatch-handler extraction (capstone), attack-surface extraction and
  per-METHOD PoC source generation.
- [x] 19-node LangGraph pipeline with a reference-typed state.
- [x] Grounded hypothesis generation: observation IDs and a falsification
  criterion are required; rejected drafts are recorded.
- [x] Disassembly-grounded reverse agent.
- [x] Evidence system: evidence kinds, E0–E7 strength with deterministic
  downgrade rules, lineage.
- [x] QA auditor: structural rules → deterministic evidence gate → LLM
  review.
- [x] Tool Gateway: policy, approvals, audit log, idempotency keys,
  artifact hashes.
- [x] WinDbg crash triage: `!analyze -v` parser, defect classification,
  root cause, impact, exploitability.
- [x] VirtualBox lab provider, pre-experiment health check and VM
  fingerprinting.
- [x] Anthropic provider with tier routing and a deterministic mock
  fallback.
- [x] FastAPI server, React console, local JSON and artifact storage.
- [x] `DraTestDriver` fixture with build script, installer and an
  end-to-end validation guide.

## Next

- [ ] In-guest execution harness behind `lab_execute`: deploy the PoC, run
  it in a disposable VM, collect the dump.
- [ ] End-to-end dynamic validation with `DraTestDriver` in a real
  VirtualBox guest: compile → run → crash → `kd.exe` → triage → QA-gated
  finding.
- [ ] Telemetry collection and the visibility, detection and robustness
  evaluation nodes.
- [ ] LLM-backed planner and input-generation nodes.
- [ ] Browser end-to-end tests for the web console.

## Later

- [ ] Postgres and object-storage adapters behind the existing storage
  interfaces.
- [ ] Additional lab backends behind the `LabProvider` interface.
- [ ] Replay bundles and experiment replay from stored artifacts.
- [ ] Multi-user authorization (OIDC) and approval workflows.
- [ ] Detection-product evaluation matrix (visibility × detection ×
  robustness) with positive and negative controls.

## Ground rules

These do not change:

- Conclusions require defect-level evidence anchored to a real location.
- Unknown stays unknown; zero hypotheses and zero findings are valid
  results.
- The model stays out of the execution path; every tool call is audited.
- Experiments run only in isolated VMs you control, for authorized targets.
