# Vercel + Nitro (Future Phase)

> **Status:** the Nitro port is done (`packages/api/server`), and the API ran on Vercel for a
> short time. It is back on Railway: synchronous scans and ML cold starts used up the Vercel
> Hobby Active CPU allowance. See [DEPLOYMENT.md](DEPLOYMENT.md).

## Switching the API back to Vercel

The Vercel setup is kept, not deleted. [`vercel.full.json`](../vercel.full.json) runs the Nitro
API and the ML model as two Vercel services (the dashboard now lives in the website repo). Vercel
only reads `vercel.json`, so switching is:

```bash
cp vercel.full.json vercel.json
```

Commit and push to a Vercel project connected to this repo; the next deployment builds both
services. Then point the website's `NUXT_NULLVOID_API_URL` at that deployment. To switch back,
delete `vercel.json` again.

Before you switch, keep in mind:

- On Hobby the Active CPU allowance is small. To save CPU, drop the `ml-model` service and its
  binding from `vercel.json` and set `ML_SERVICE_URL` in Vercel to the standalone ML scorer (`https://nullvoid-ml.vercel.app`) instead.
- The API needs `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN` in the Vercel project (they are still
  set there).
- `npm run nitro:build:vercel -w @nullvoid/api` builds the Vercel output locally
  (`packages/api/.vercel/output`) if you want to check the build first.

This document outlines how to deploy the NullVoid API to Vercel using Nitro as an optional future phase.

## Current Limitation

The API uses **better-sqlite3** and a writable filesystem. Vercel serverless has a read-only filesystem (except `/tmp`), so SQLite will not work as-is.

## Migration Path

### 1. Nitro API Package

- Create `packages/api-nitro/` with Nitro server config
- Port Express routes to Nitro handlers (file-based routes in `server/routes/`)
- Replace better-sqlite3 with **Turso** (libSQL, SQLite-compatible, serverless) or PlanetScale/Supabase

### 2. Database Migration

- Current: [packages/api/src/db/](../packages/api/src/db/) uses better-sqlite3 with file path
- Turso: Use `@libsql/client` with `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN`
- Schema stays the same; only the driver changes

### 3. Scan Integration

- API loads scan from `ts/dist`. On Vercel serverless, options:
  - Bundle the scan module (complex, native deps)
  - Call an external scan service
  - Use Vercel Edge with WASM-based scan (if available)

### 4. Deployment

- `vercel.json` or Nitro preset for Vercel
- Set `VITE_API_URL` to the Vercel deployment URL in the Pages workflow

## Recommendation

Defer Phase 3 until needed. Railway/Render remain simpler for the current Express + SQLite setup.
