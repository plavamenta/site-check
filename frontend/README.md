# SiteCheck frontend

React/Vite interface for SiteCheck. The canonical setup guide, API/provider
configuration, features, and limitations are in the [root README](../README.md) and [docs/](../docs/setup.md).

## Development

From `frontend/`, with the backend running on its configured port:

```bash
npm ci
npm run dev
```

Open http://localhost:5173/. Vite forwards `/api` requests to the FastAPI
backend at http://127.0.0.1:8000 by default. Keep provider API keys in the
backend environment and Subfinder provider configuration, never in the browser.

## Structure

- `src/pages/` — dashboard routes and analysis workspaces.
- `src/components/` — module panels and shared UI.
- `src/context/`, `src/hooks/` — shared analysis state, including scoped network evidence.
- `src/api/` — standardized API response handling and request clients.
- `src/utils/` — validation, inventory, severity, and export helpers.
- `src/styles/` — dashboard and panel styles.
- `tests/` — offline frontend regression tests.

The interface includes Domain Intelligence, Infrastructure Discovery, Network
Intelligence, Reputation, Server-Side Analysis, Client-Side Analysis and Script
Threat Hunting (static script collection and analysis; ML classification is not
implemented yet), plus the Investigation Summary and Report Builder.

## Sample report

`/sample` renders `src/data/sampleReport.json` without the backend. To record it
again, start the backend and run from `frontend/`:

```bash
node scripts/record-sample.mjs github.com
```

Check the diff before committing: the file holds what was observed from your
network. DNS history (from VirusTotal) is always left out; `SKIP=general:dns,...`
leaves out further sections by key.

## Checks

```bash
npm test
npm run lint
npm run build
```

The production build is written to `dist/`. Production hosting must serve the
SPA routes and route `/api` requests to the backend. Do not use the Vite development
server as a production server.

Server-side severity counts represent collected observations, not a security
clearance. Incomplete and unchecked analysis coverage remains visible.
