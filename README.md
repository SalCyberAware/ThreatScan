<div align="center">

# ⚔ ThreatScan

**Free, open-source, self-hostable threat intelligence platform**

Scan URLs, IPs, file hashes & domains across **11 live security engines** simultaneously — results stream live as each engine responds.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-threat--scan.vercel.app-00ff88?style=for-the-badge&logo=vercel&logoColor=black)](https://threat-scan.vercel.app)
[![Tests](https://img.shields.io/github/actions/workflow/status/SalCyberAware/ThreatScan/ci.yml?branch=main&style=for-the-badge&label=tests&logo=github)](https://github.com/SalCyberAware/ThreatScan/actions/workflows/ci.yml)
[![Security](https://img.shields.io/github/actions/workflow/status/SalCyberAware/ThreatScan/security.yml?branch=main&style=for-the-badge&label=security&logo=github)](https://github.com/SalCyberAware/ThreatScan/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://img.shields.io/github/actions/workflow/status/SalCyberAware/ThreatScan/scorecard.yml?branch=main&style=for-the-badge&label=openssf%20scorecard&logo=github)](https://github.com/SalCyberAware/ThreatScan/actions/workflows/scorecard.yml)
[![Deploy verification](https://img.shields.io/github/actions/workflow/status/SalCyberAware/ThreatScan/deploy-verify.yml?branch=main&style=for-the-badge&label=deploy%20verification&logo=github)](https://github.com/SalCyberAware/ThreatScan/actions/workflows/deploy-verify.yml)
[![codecov](https://img.shields.io/codecov/c/github/SalCyberAware/ThreatScan?style=for-the-badge&label=coverage&logo=codecov&logoColor=white)](https://codecov.io/gh/SalCyberAware/ThreatScan)
[![License: MIT](https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge)](LICENSE)
[![Deploy on Railway](https://img.shields.io/badge/Backend-Railway-blueviolet?style=for-the-badge&logo=railway)](https://railway.app)
[![Frontend on Vercel](https://img.shields.io/badge/Frontend-Vercel-black?style=for-the-badge&logo=vercel)](https://vercel.com)


![ThreatScan scan view: a URL scanned across 11 engines, showing a clean final verdict, a threat score of 7 and one result card per engine](docs/images/scan.png)

**Bulk scan** — up to 20 indicators in a single pass, exportable as CSV

![Bulk scan results: five queries scanned at once, summarised as one malicious, one suspicious and three clean, in a table of query, type, verdict and score](docs/images/bulk-scan.png)

**Trending threats** — the session's scans ranked by score

![Trending threats view: scans from the current session listed by score, each with its verdict badge, detected type and timestamp](docs/images/trends.png)

</div>

---

## What is ThreatScan?

ThreatScan is a free, open-source alternative to VirusTotal. Instead of sending your data to a single engine, ThreatScan queries **11 threat intelligence APIs simultaneously** and streams results live — engine by engine — so you see data immediately without waiting for all engines to finish.

**Privacy:** API keys are stored server-side. ThreatScan has no database; scan results are held in memory for five minutes and then dropped. It is not log-free, though: the backend logs error messages, and the hosting platforms (Railway and Vercel) keep their own request logs, which include the indicator you scanned because it travels in the request URL. Each query is also sent to the third-party providers listed under [Engines](#engines). Files are never uploaded; only their SHA256 hash is scanned.

---

## Features

- ⚡ **Live streaming results** — Server-Sent Events stream each engine result as it arrives
- 🔬 **11 engines** — VirusTotal, AbuseIPDB, URLScan, MalwareBazaar, AlienVault OTX, GreyNoise, IPInfo, URLhaus, Google SafeBrowse, ThreatFox, WHOIS/DNS
- 📁 **File upload** — drag & drop any file, hashed locally with SHA256 (file never leaves your device)
- ⚡ **Bulk scan** — paste up to 20 URLs, IPs, or domains and scan them all at once with CSV export
- 🌍 **WHOIS + DNS** — registrar, creation date, expiry, A/MX/NS records for any domain
- 📸 **URLScan screenshots** — inline screenshot preview of scanned pages
- 📊 **Weighted threat score** — 0–100 score weighted by engine reputation (VirusTotal carries more weight than a single-source engine)
- 🔥 **Trending threats** — your scan history ranked by threat score
- 📥 **Export** — download single scan results as JSON or bulk results as CSV
- 🕐 **5-minute cache** — repeat scans return instantly without hitting API limits
- 📱 **Mobile responsive** — works on all screen sizes
- 🔒 **Rate limiting** — 60 scans per 15 minutes per IP
- 🚀 **CI/CD** — auto-deploys on every push to main

---

## Live Demo

**[https://threat-scan.vercel.app](https://threat-scan.vercel.app)**

---

## Engines

| Engine | Supports | Free Tier | Key Required |
|--------|----------|-----------|--------------|
| VirusTotal | URL, IP, Domain, Hash | 500/day | ✅ |
| AbuseIPDB | IP | 1,000/day | ✅ |
| URLScan.io | URL, Domain | 1,000/day | ✅ |
| MalwareBazaar | Hash | Unlimited | ✅ |
| AlienVault OTX | All | Unlimited | ✅ |
| GreyNoise | IP | 1,000/day | ✅ |
| IPInfo | IP | 50,000/month | ✅ |
| URLhaus (abuse.ch) | URL, Domain, Hash | Unlimited | ✅ |
| Google SafeBrowse | URL, Domain | 10,000/day | ✅ |
| ThreatFox | All | Unlimited | ✅ |
| WHOIS / DNS | URL, Domain | Unlimited | ❌ |

---

## How ThreatScan compares

ThreatScan is an aggregator built for analysts who don't want to paste an IOC into eleven different tabs. Honest comparison vs the established options:

| Tool | Sources | Cost | Strengths | Where ThreatScan differs |
|------|---------|------|-----------|--------------------------|
| VirusTotal | 70+ AV engines, single platform | Free tier + paid | Massive AV coverage, file sandbox detonation | ThreatScan blends reputation, threat-feed, and ASN/WHOIS data — VirusTotal is included as one of 11 sources, not the whole story |
| URLScan.io | Web crawler, single source | Free tier + paid | Deep page inspection, screenshots, DOM/HAR | ThreatScan calls URLScan alongside 10 other sources and surfaces the screenshot inline with the rest of the verdict |
| AbuseIPDB | IP reputation, single source | Free tier + paid | Best-in-class community IP abuse reports | ThreatScan correlates AbuseIPDB with GreyNoise, IPInfo, OTX, and VirusTotal for a single weighted IP verdict |
| MISP / OpenCTI | Self-hosted threat platforms | Free, self-hosted | Enterprise-grade IOC management, sharing communities | ThreatScan is zero-install (hosted demo, or one Railway + Vercel deploy) — no database, no schema, no operator |

### When to use what

- **Use VirusTotal** when you need deep file analysis or sandbox detonation of an actual binary.
- **Use URLScan.io directly** when you need the full DOM tree, HAR file, or a fresh crawl of a specific URL.
- **Use MISP/OpenCTI** when you need to manage, share, and persist IOCs across a team.
- **Use ThreatScan** when you want one weighted verdict aggregated from 11 sources, streamed live as each engine responds, with bulk-IOC support (up to 20) and CSV export — the analyst triage workflow most single-source tools don't cover.

---

## Quick Start (Local)

```bash
# 1. Clone the repo
git clone https://github.com/SalCyberAware/ThreatScan.git
cd ThreatScan

# 2. Install backend dependencies
cd backend && npm install

# 3. Create your .env file
cp .env.example .env
# Add your API keys (see API Keys section below)

# 4. Start the backend
node server.js

# 5. In a new terminal, install and start the frontend
cd ../frontend && npm install && npm run dev
```

Open [http://localhost:5173](http://localhost:5173)

---

## API Keys

All keys are free. Get them here:

| Key | Where to get it |
|-----|----------------|
| `VT_API_KEY` | [virustotal.com](https://virustotal.com) → Sign up → API Key |
| `ABUSEIPDB_KEY` | [abuseipdb.com](https://abuseipdb.com) → Account → API |
| `URLSCAN_KEY` | [urlscan.io](https://urlscan.io) → Profile → API Key |
| `OTX_KEY` | [otx.alienvault.com](https://otx.alienvault.com) → Settings → OTX Key |
| `GREYNOISE_KEY` | [greynoise.io](https://greynoise.io) → Account → API |
| `IPINFO_KEY` | [ipinfo.io](https://ipinfo.io) → Token |
| `MALWAREBAZAAR_KEY` | [bazaar.abuse.ch](https://bazaar.abuse.ch) → Profile → Generate Key. One abuse.ch key covers MalwareBazaar, URLhaus and ThreatFox; it is sent as the `Auth-Key` header. |
| `GSB_KEY` | [console.cloud.google.com](https://console.cloud.google.com) → Safe Browsing API |

---

## Deploy Your Own

### Backend → Railway

1. Fork this repo
2. Go to [railway.app](https://railway.app) → New Project → Deploy from GitHub
3. Select `ThreatScan` → set **Root Directory** to `backend`
4. Add all API keys as environment variables
5. Set `PORT=4000`
6. Set `NODE_ENV=production` and `FRONTEND_URL` to your frontend's origin, for example `FRONTEND_URL=https://your-app.vercel.app` (scheme and host, no path). In production the backend refuses to start without `FRONTEND_URL`, and answers any other browser origin with 403.

Railway builds `backend/Dockerfile`. Leave the service's **Custom Start Command** empty: the image already runs `node server.js`, and a custom command would replace it.

### Backend → Docker (any host)

The same image runs anywhere Docker does. It runs as an unprivileged user, defaults to `NODE_ENV=production`, and listens on `PORT` (4000 if unset):

```bash
docker build -t threatscan-backend backend
docker run -p 4000:4000 --env-file backend/.env \
  -e FRONTEND_URL=https://your-app.example threatscan-backend
```

API keys are read at runtime from the environment. None is baked into the image, and `.dockerignore` keeps `.env` files out of the build.

#### How CI uses the mirror

CI's **Backend container (build + smoke test)** job builds this same Dockerfile, but takes the base image from `ghcr.io/salcyberaware/mirror`, a copy of the same digest that PromptShield's `mirror-base-images.yml` workflow keeps (public.ecr.aws often answers GitHub runners with 429). The job pulls `ghcr.io/salcyberaware/mirror/<name>:<tag>@<pinned digest>`, fails unless the pulled image has exactly the Dockerfile's digest, and passes `--build-context <FROM ref>=docker-image://<mirror ref>` to `docker build`. It points public.ecr.aws at 0.0.0.0 first, so a build that tried to reach it would fail. The FROM line stays literal on public.ecr.aws, so Railway, Dependabot and `.github/scripts/base-image-watch.sh` see no change. A Dependabot digest bump passes this job only once the new digest is in the mirror; if it is not, run PromptShield's **Mirror base images** workflow by hand.

### Frontend → Vercel

1. Go to [vercel.com](https://vercel.com) → New Project → Import from GitHub
2. Set **Root Directory** to `frontend`
3. Add environment variable: `VITE_API_URL=https://your-railway-url.up.railway.app/api`
4. Deploy

`frontend/vercel.json` sets the security headers. Its Content-Security-Policy is in Report-Only mode and names the Railway API origin in `connect-src`; if your backend URL differs, change it there too, or the browser console will report every scan request.

---

## Architecture

```
User Browser
     │
     ▼
Vercel (React + Vite)          Railway (Node.js + Express)
threat-scan.vercel.app    →    Port 4000
     │                              │
     │  Server-Sent Events          │
     │◄─────────────────────────────│
                                    │
                        ┌───────────┴────────────┐
                        │     11 Engine Modules  │
                        │  virustotal.js         │
                        │  abuseipdb.js          │
                        │  urlscan.js            │
                        │  malwarebazaar.js      │
                        │  otx.js                │
                        │  greynoise.js          │
                        │  ipinfo.js             │
                        │  urlhaus.js            │
                        │  safebrowsing.js       │
                        │  threatfox.js          │
                        │  whois.js              │
                        └────────────────────────┘
```

---

## Adding a New Engine

1. Create `backend/engines/yourengine.js` and export `scanUrl`, `scanIp`, `scanHash`, `scanDomain`
2. Register it in `backend/server.js` under `engines`, `ENGINE_KEYS`, `ENGINE_TIMEOUTS`, `ENGINE_WEIGHTS`
3. Add it to `ENGINE_META` in `frontend/src/App.jsx` with a name and icon

```js
// backend/engines/yourengine.js
async function scanUrl(url) {
  // call your API
  return { verdict: "clean" | "suspicious" | "malicious" | "info", detail: "..." };
}
module.exports = { scanUrl, scanIp, scanHash, scanDomain };
```

---

## Tech Stack

- **Frontend:** React, Vite, Server-Sent Events
- **Backend:** Node.js, Express
- **Deployment:** Vercel (frontend), Railway (backend)
- **Security:** Helmet.js, fail-closed CORS allowlist, rate limiting, security headers on the frontend (`frontend/vercel.json`)

---

## Dependency update lanes

Dependabot PRs are sorted into three lanes:

| Lane | What | How it merges |
|---|---|---|
| GREEN | GitHub Actions minor or patch bumps that only change pinned `uses:` lines; Docker base image digest refreshes (same tag); npm devDependency patch or minor bumps | `.github/workflows/dependabot-automerge.yml` enables auto-merge (rebase), and GitHub merges once every required check passes |
| AMBER | Runtime patch or minor bumps, lockfile regenerations | Reviewed and merged by hand |
| RED | Any major on a runtime dependency; anything touching security controls, auth, CSP, rate limits, verdict logic, prompts, workflow permissions, Dockerfile bases beyond a digest refresh, keys or paid calls | Reviewed and merged by hand |

The workflow never checks out or runs PR code. It reads Dependabot's metadata and the PR's file list through the API, checks every dependency in a grouped PR on its own, and leaves anything it cannot prove is GREEN for manual review. It does nothing until "Allow auto-merge" is turned on in the repository settings.

A merge made by the workflow's token may not start push workflows, so Deploy verification may not run after an auto-merge. `.github/workflows/live-matches-main.yml` covers that: every 30 minutes it checks that the live backend and frontend run the head of `main`, and fails if they still differ after 15 minutes.

## Contributing

Pull requests welcome. Please open an issue first for major changes.

1. Fork the repo
2. Create a feature branch: `git checkout -b feature/new-engine`
3. Commit your changes
4. Open a pull request

---

## License

MIT — free to use, modify, and self-host.

---

<div align="center">

Made with ⚔ by [SalCyberAware](https://github.com/SalCyberAware)

**[Live Demo](https://threat-scan.vercel.app) · [Report a Bug](https://github.com/SalCyberAware/ThreatScan/issues) · [Request a Feature](https://github.com/SalCyberAware/ThreatScan/issues)**

</div>
