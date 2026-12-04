# DEPENDENCIES.md — Runtime, Dev & External Service Inventory

## 1. Python Runtime Dependencies (`requirements`: None / Zero Third-Party)

The entire production application and verification suite run on **Python 3.11 standard library** only (`sqlite3`, `http.server`, `concurrent.futures`, `threading`, `hashlib`, `hmac`, `secrets`, `ssl`, `smtplib`, `urllib`, `gzip`, `csv`, `json`, `ipaddress`, `email.message`).

- **Container Base Image (`Dockerfile`):** `python:3.11-slim`
- **No `requirements.txt` / `pyproject.toml` runtime pip packages are required to boot `server.py`, run `migrations.py`, `backup_db.py`, `preflight.py`, `db_optimize.py`, `security_audit.py`, `traffic_sim.py`, or `load_test_1500.py`.**

## 2. Optional Development & Browser Audit Tools

| Tool | Where Used | Status |
| :--- | :--- | :--- |
| **Node.js 20** | `.github/workflows/ci.yml` (`new Function(...)` JS syntax validation; zero runtime npm dependencies) | CI tool only |
| **`selenium` + Headless Chrome/Chromium** | `perf_benchmark.py` (optional live Core Web Vitals script; fails gracefully with `ImportError` / missing browser if absent) | Optional local/staging tool |
| **Caddy v2** | `Caddyfile.example` (production HTTPS reverse proxy, security headers, 64 KB POST limit, `X-Real-IP`) | Production edge proxy |
| **Docker & Docker Compose** | `Dockerfile`, `docker-compose.yml` (`./data:/app/data`, `./backups:/app/backups`) | Production container runtime |

## 3. Frontend External Origins (Restricted via CSP)

- **Google Fonts:** `https://fonts.googleapis.com` and `https://fonts.gstatic.com` (public homepage/typography).
- **Razorpay Checkout SDK:** `https://checkout.razorpay.com` (`public/index.html` / `site.v1.js` when online Razorpay payment is initiated; server-side API calls to `https://api.razorpay.com` if live keys are enabled).
- **Self-Hosted Video UI:** Teleconsultation room links (`meet.jit.si` Jitsi room URLs generated/started exclusively by the owning doctor after payment confirmation).
- **Zero CDN JS/CSS Frameworks:** Tailwind CDN and jsDelivr were completely removed and blocked in CSP.

## 4. Server-Side Notification & Payment Gateways (Optional with Safe Fallbacks)

- **Razorpay Orders & Webhooks:** Offline simulation fallback when placeholder/test keys are active; live verification via HMAC-SHA256 when real keys are configured.
- **India TRAI DLT SMS (`Fast2SMS` / `MSG91`):** Falls back cleanly to queued/local records if `SMS_GATEWAY_API_KEY` is unconfigured.
- **SMTP (`smtplib` STARTTLS):** Sends recovery OTP emails when `SMTP_HOST`/`SMTP_USER`/`SMTP_PASSWORD` are set.
- **WhatsApp (`Meta Cloud API` / `Interakt`):** Queues locally unless `WHATSAPP_API_TOKEN` (+ `WHATSAPP_PHONE_NUMBER_ID` for Meta) is configured.
