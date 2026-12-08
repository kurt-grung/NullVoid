# Deployment

## Vercel + Railway (recommended)

Deploy the **Dashboard** on Vercel and the **API** and **ML service** on Railway. Vercel serves
only static files: [vercel.json](../vercel.json) proxies `/api/*` to the Railway API, so the
dashboard calls same-origin `/api` and no Vercel function runs.

### Prerequisites

- [Railway](https://railway.app) – API and ML service deployed (see [RAILWAY.md](RAILWAY.md))
- [Vercel](https://vercel.com) account

### Setup

1. **Connect the repo to Vercel** at [vercel.com](https://vercel.com)
   - Import this repository
   - Vercel uses [vercel.json](../vercel.json) for build config

2. **Point the proxy at your API** – the `/api/(.*)` rewrite in `vercel.json` targets
   `https://nullvoidapi-production.up.railway.app/api/$1`. Change it if your Railway API has
   another domain. No `VITE_API_URL` is needed; set it only to make the browser call the API
   directly (then also set `CORS_ORIGIN` on Railway).

3. **Deploy** – Push to your branch; Vercel builds the dashboard and deploys it. Commits whose message
   contains `[skip ci]` (such as the weekly ML retrain commits) are not deployed: see
   `ignoreCommand` in `vercel.json`.

4. **Connect the API to the ML service** – on the Railway API service set `ML_SERVICE_URL` to the
   ML service's Railway URL (see [RAILWAY.md](RAILWAY.md#4-connect-api-to-ml-optional)).

### Result

- **Dashboard**: `https://your-app.vercel.app` (Vercel)
- **API**: `https://nullvoidapi-production.up.railway.app` (Railway)

---

## GitHub Codespaces (Demo)

Run NullVoid in the cloud for demos or development—100% free (60 hours/month), no credit card. The `.devcontainer` config installs Node, Python, and dependencies automatically.

### Setup

1. Open the repo on GitHub → **Code** → **Codespaces** → **Create codespace on main**
2. Wait for the container to build (postCreateCommand runs `npm install`, `pip install`, `npm run build`)
3. API and Dashboard start automatically (postStartCommand). Open the forwarded port **5174** (Dashboard) in your browser

### ML Pipeline

The ML page (Export, Train) works in Codespaces. Use SQLite (no Turso needed). Optional: `make serve` for the scoring API on port 8000.

**Model files (`model.model.json`, `model.calib.json`, `behavioral.model.json`, `behavioral.calib.json`)** are committed as XGBoost JSON with sha256 hashes recorded in `metadata.json` / `behavioral-metadata.json`; no pickle files are used. To retrain, run **Train** on the ML page (or `npm run ml:train` in the repo root); expect roughly one to two minutes. `make serve` loads the verified model from `ml-model/` for local scoring and exits with code 2 if a hash does not match.

### Notes

- Codespaces is ephemeral—not for 24/7 production
- For production deployment, use [Vercel + Railway](#vercel--railway-recommended).

## Railway (API + ML)

Deploy the **API** and **ML** scoring service on [Railway](https://railway.app) with branch-based deployments. Both services run as separate Railway services; the API uses Turso, and the ML service serves risk scores via FastAPI.

See **[docs/RAILWAY.md](RAILWAY.md)** for full setup: creating the project, adding API and ML services, configuring branch triggers, and environment variables.

### API environment variables (Railway)

| Variable              | Description                                      |
|-----------------------|--------------------------------------------------|
| `TURSO_DATABASE_URL`  | Turso database URL (e.g. `libsql://your-db.turso.io`) |
| `TURSO_AUTH_TOKEN`    | Turso auth token                                 |
| `CORS_ORIGIN`         | (Optional) Restrict CORS, e.g. `https://your-app.vercel.app`. Default `*` |
