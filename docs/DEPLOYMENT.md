# Deployment

## Overview

- **REST API**: lives in its own repository,
  [kurt-grung/nullvoid-api](https://github.com/kurt-grung/nullvoid-api). It runs on Railway from
  that repository and uses the published `nullvoid` npm package. Deployment, environment variables
  and health checks are documented there.
- **ML scorer**: lives in its own private repository,
  [nullvoid-ml](https://github.com/kurt-grung/nullvoid-ml), deployed as the Vercel project `nullvoid-ml`. The API reaches it
  through `ML_SERVICE_URL`. Training, the weekly retrain and deployment are documented there.
- **Dashboard**: part of the [NullVoid website](https://github.com/kurt-grung/NullVoid-Website)
  on Vercel, served at [nullvoid-website.vercel.app/dashboard](https://nullvoid-website.vercel.app/dashboard).
  Its `/api/nullvoid/*` server route proxies to the API.

---

## GitHub Codespaces (Demo)

Run NullVoid in the cloud for demos or development—100% free (60 hours/month), no credit card. The `.devcontainer` config installs Node and dependencies automatically.

### Setup

1. Open the repo on GitHub → **Code** → **Codespaces** → **Create codespace on main**
2. Wait for the container to build (postCreateCommand runs `npm install`, `npm run build`)
3. Run the scanner with `node ts/dist/bin/nullvoid.js scan`

### Notes

- Codespaces is ephemeral—not for 24/7 production
