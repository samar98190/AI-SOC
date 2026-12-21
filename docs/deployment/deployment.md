# Live Deployment Guide — AI-SOC

AI-SOC ships as a **single unified production web service**: FastAPI serves the REST API (`/api/*`), authenticated WebSockets (`/ws/alerts`), and the compiled React SPA (`frontend/dist`), eliminating cross-origin issues in production.

---

## Option 1: Deploy Live on Render (Recommended — Free Tier Ready)
1. Push the `AI-SOC` folder to a GitHub repository.
2. Open [Render Dashboard](https://dashboard.render.com) -> **New +** -> **Blueprint**.
3. Connect your GitHub repository — Render automatically detects `render.yaml` (`ai-soc-platform` web service + `ai-soc-db` PostgreSQL database + auto-generated `JWT_SECRET`).
4. Click **Apply**. Once the build finishes, your live HTTPS URL (e.g. `https://ai-soc-platform.onrender.com`) is ready!

*(Security tip: once you verify your account, set `AUTO_SEED_DEMO=false` in Render Environment settings if you don't want public demo logins enabled.)*

---

## Option 2: Deploy Live on Railway
1. Push `AI-SOC` to GitHub (or deploy via Railway CLI).
2. In [Railway](https://railway.app), choose **New Project -> Deploy from GitHub repo**.
3. `railway.json` automatically builds the multi-stage `Dockerfile` (React + FastAPI + ML models).
4. Add environment variables in Railway:
   - `APP_ENV=production`
   - `JWT_SECRET=<random-32+-character-secret>`
   - `AUTO_SEED_DEMO=true` (optional for demo accounts)
   - Link a Railway **PostgreSQL** plugin (`DATABASE_URL` is auto-normalized to `postgresql+psycopg://`).

---

## Option 3: Chrome Extension with Live Cloud URL
1. After deployment, open `chrome-extension/background.js` / Extension Popup Settings or update `API_BASE` to your `https://your-app.onrender.com` URL.
2. Set `CORS_ORIGINS=https://your-app.onrender.com` in your cloud environment variables (`chrome-extension://*` is already permitted).

---

## Option 4: Local Docker Compose
```bash
docker compose up --build
```
