# Contributing to DRA

Thanks for your interest in DRA. The project deals with kernel-mode
security research, so contributions are held to a few explicit standards.

## Ground rules

- Use the platform for authorized research only. Do not contribute real
  third-party driver binaries, weaponized exploit code, or data obtained
  without authorization.
- Never commit API keys, signing certificates, `.sys` binaries, crash dumps
  or lab output. Runtime data and build output are covered by `.gitignore`.
- Follow [AGENTS.md](AGENTS.md): writing style for Chinese documentation,
  Python conventions and documentation discipline.

## Development setup

Requirements: Python 3.12+ (3.13 tested), Node.js 20+ and pnpm.

```bash
# backend
cd server
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest -q

# frontend
cd web
pnpm install
pnpm build        # tsc -b && vite build
pnpm dev          # http://127.0.0.1:5173
```

Run the backend with `python -m uvicorn dra.main:app --host 127.0.0.1 --port 8000`
from `server/`. A no-key demo of the static pipeline is available with
`python examples/run_static_research.py <path-to-driver.sys>`.

## Commit conventions

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`,
`fix:`, `docs:`, `chore:`, `test:`, `ci:`, `refactor:`. Keep the subject in
imperative mood and scope it where useful (`feat(triage): ...`).

## Making a change

1. Open an issue for larger changes so the approach can be discussed first.
2. Branch from `main`.
3. Keep the checks green: `cd server && python -m pytest -q` and
   `cd web && pnpm build`.
4. Add tests for behaviour changes. Evidence, QA gate and triage changes
   need both positive and negative cases.
5. Update the affected documentation when behaviour or configuration
   changes. Docs describe what the repository does today. Record
   user-visible changes in [CHANGELOG.md](CHANGELOG.md) under `[Unreleased]`
   and keep [docs/roadmap.md](docs/roadmap.md) current when an item ships.

## Evidence integrity

DRA exists to suppress model hallucination. Contributions must preserve that:

- Do not fabricate observations, evidence, crashes, or fixtures that claim
  real-world proof.
- Tests exercise real parsing and logic; stub only external boundaries such
  as LLM transport or `VBoxManage`.
- When a fact cannot be established, record `unknown` or `null`.

## Code conventions

- Python 3.12+ syntax: `list[str]`, `X | None`.
- No unnecessary `from __future__ import ...`; no broad
  `try/except Exception` wrappers; delete dead code instead of commenting
  it out.
- Pydantic v2 models live in `server/dra/models/`; keep the TypeScript
  types in `web/src/types/index.ts` in sync with them.
- Frontend: strict TypeScript, existing UI primitives in
  `web/src/components/ui/`.

## Pull request checklist

- [ ] Tests pass (`python -m pytest -q`) and the frontend builds (`pnpm build`).
- [ ] New behaviour has tests, including a negative case where relevant.
- [ ] Documentation is updated and matches the change.
- [ ] No secrets, binaries, dumps or lab output are included.
- [ ] The change is limited to the stated scope.
