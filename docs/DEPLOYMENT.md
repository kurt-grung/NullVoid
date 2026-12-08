# Deployment

## Overview

- **REST API**: lives in its own repository,
  [kurt-grung/nullvoid-api](https://github.com/kurt-grung/nullvoid-api). It runs on Railway from
  that repository and uses the published `nullvoid` npm package. Deployment, environment variables
  and health checks are documented there.
- **ML scorer**: deployed from this repository as its own Vercel project (`nullvoid-ml`, root
  directory `ml-model`). See [ML scorer](#ml-scorer) below.
- **Dashboard**: part of the [NullVoid website](https://github.com/kurt-grung/NullVoid-Website)
  on Vercel, served at [nullvoid-website.vercel.app/dashboard](https://nullvoid-website.vercel.app/dashboard).
  Its `/api/nullvoid/*` server route proxies to the API.

---

## ML scorer

The scorer (FastAPI, `/score`, `/behavioral-score`, `/health`) runs as the Vercel project
`nullvoid-ml`: import this repo with **Root Directory** `ml-model` (framework FastAPI;
`ml-model/app.py` is the entrypoint). The API reaches it through `ML_SERVICE_URL`, which
overrides `ML_MODEL_URL` in `.nullvoidrc`.

To run it on Railway instead, add a service with **Root Directory** `ml-model` and **Config file
path** `/ml-model/railway.json`.

The scorer expects `model.model.json` + `model.calib.json` + `metadata.json` (and optionally the
`behavioral.*` equivalents) in `ml-model/`. If they're missing, it starts but returns a default
score of 0.5; if a file's sha256 does not match its metadata, it refuses to start (exit 2).

---

## GitHub Codespaces (Demo)

Run NullVoid in the cloud for demos or development—100% free (60 hours/month), no credit card. The `.devcontainer` config installs Node, Python, and dependencies automatically.

### Setup

1. Open the repo on GitHub → **Code** → **Codespaces** → **Create codespace on main**
2. Wait for the container to build (postCreateCommand runs `npm install`, `pip install`, `npm run build`)
3. Run the scanner with `node ts/dist/bin/nullvoid.js scan`

### ML Pipeline

Export and training (`npm run ml:export`, `npm run ml:train`) work in Codespaces. Optional: `make serve` for the scoring API on port 8000.

**Model files (`model.model.json`, `model.calib.json`, `behavioral.model.json`, `behavioral.calib.json`)** are committed as XGBoost JSON with sha256 hashes recorded in `metadata.json` / `behavioral-metadata.json`; no pickle files are used. To retrain, run `npm run ml:train` in the repo root; expect roughly one to two minutes. `make serve` loads the verified model from `ml-model/` for local scoring and exits with code 2 if a hash does not match.

### Notes

- Codespaces is ephemeral—not for 24/7 production
