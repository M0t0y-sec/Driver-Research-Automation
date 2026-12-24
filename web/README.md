# DRA Web Console

Vite + React 18 + TypeScript single-page console for DRA. It talks to the
FastAPI server through the `/api` dev proxy defined in `vite.config.ts`.

## Requirements

- Node.js 20+
- pnpm 12 (CI installs pnpm 12.3.4)

## Develop

Start the backend first (see [`server/README.md`](../server/README.md)), then:

```bash
cd web
pnpm install
pnpm dev        # http://127.0.0.1:5173, proxies /api to http://127.0.0.1:8000
```

## Build

```bash
pnpm build      # tsc -b && vite build -> dist/
```

## Structure

```text
src/
  pages/        route-level pages (dashboard, projects, targets, hypotheses,
                experiments, research runs, findings, evidence, detection,
                lab, approvals, QA, agents, tools, settings)
  components/   layout and shared UI primitives
  api/          typed fetch client for the server API
  hooks/        TanStack Query hooks
  types/        domain types mirroring server/dra/models
```
