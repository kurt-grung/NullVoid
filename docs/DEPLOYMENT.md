# Deployment

## Railway + website (recommended)

The **API** and **ML service** run on Railway (see [Railway (API + ML)](#railway-api--ml) below).
The dashboard is part of the [NullVoid website](https://github.com/kurt-grung/NullVoid-Website) on Vercel: its `/api/nullvoid/*` server route proxies to the
Railway API, using `NUXT_NULLVOID_API_URL` (and optionally `NUXT_NULLVOID_API_KEY` and
`NUXT_NULLVOID_ORG_ID`) from the website's Vercel project.

### Result

- **Dashboard**: [nullvoid-website.vercel.app/dashboard](https://nullvoid-website.vercel.app/dashboard) (Vercel, website repo)
- **API**: `https://nullvoidapi-production.up.railway.app` (Railway)

---

## GitHub Codespaces (Demo)

Run NullVoid in the cloud for demos or development—100% free (60 hours/month), no credit card. The `.devcontainer` config installs Node, Python, and dependencies automatically.

### Setup

1. Open the repo on GitHub → **Code** → **Codespaces** → **Create codespace on main**
2. Wait for the container to build (postCreateCommand runs `npm install`, `pip install`, `npm run build`)
3. The API starts automatically (postStartCommand) on the forwarded port **3001**

### ML Pipeline

Export and training (`npm run ml:export`, `npm run ml:train`) work in Codespaces. Use SQLite (no Turso needed). Optional: `make serve` for the scoring API on port 8000.

**Model files (`model.model.json`, `model.calib.json`, `behavioral.model.json`, `behavioral.calib.json`)** are committed as XGBoost JSON with sha256 hashes recorded in `metadata.json` / `behavioral-metadata.json`; no pickle files are used. To retrain, run `npm run ml:train` in the repo root; expect roughly one to two minutes. `make serve` loads the verified model from `ml-model/` for local scoring and exits with code 2 if a hash does not match.

### Notes

- Codespaces is ephemeral—not for 24/7 production
- For production deployment, use [Railway + website](#railway--website-recommended).

## Railway (API + ML)

Deploy the **API** and **ML** scoring service on [Railway](https://railway.app) with branch-based deployments. Both services run as separate Railway services; the API uses Turso, and the ML service serves risk scores via FastAPI.

See **[docs/RAILWAY.md](RAILWAY.md)** for full setup: creating the project, adding API and ML services, configuring branch triggers, and environment variables.

### API environment variables (Railway)

| Variable              | Description                                      |
|-----------------------|--------------------------------------------------|
| `TURSO_DATABASE_URL`  | Turso database URL (e.g. `libsql://your-db.turso.io`) |
| `TURSO_AUTH_TOKEN`    | Turso auth token                                 |
| `CORS_ORIGIN`         | (Optional) Restrict CORS to origins that call the API from the browser. The website dashboard calls it from its server, so it does not need an entry. Default `*` |
