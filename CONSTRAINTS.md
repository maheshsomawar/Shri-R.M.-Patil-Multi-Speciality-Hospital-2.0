# CONSTRAINTS.md — Hard Engineering & Operational Boundaries

Every change to this repository must respect the following non-negotiable constraints:

## 1. Architecture & Dependency Constraints
- **Zero External Runtime Packages:** `server.py`, `db.py`, `migrations.py`, `backup_db.py`, `db_optimize.py`, `preflight.py`, `security_audit.py`, `traffic_sim.py`, and `load_test_1500.py` must run on **Python 3.11 standard library only**. (`perf_benchmark.py` is an optional dev script that uses `selenium` if installed.)
- **Zero Frontend Build / External CDN Scripts:** Do not reintroduce `cdn.tailwindcss.com`, `cdn.jsdelivr.net`, React, or third-party CSS/JS frameworks into `public/`. All styles and logic for `/` live in `public/assets/site.v1.css` and `public/assets/site.v1.js`.
- **CI Invariants (`.github/workflows/ci.yml`):**
  - Zero retired tokens (`shiv`, `pharmac`, `lab_tech`, `sec-lab`, `lab-`, `lab`, `laboratory`, `/patient`, or Marathi pharmacy/lab strings) may appear in `public/*.html|css|js`.
  - Every `data-i18n="..."` and `data-i18n-ph="..."` key in `public/index.html` must exist in `MR_DICT` (`4-space` key format `    key: '...'`) inside `public/assets/site.v1.js`.
  - Every `document.getElementById('...')` call in `public/index.html`/`site.v1.js`, `public/staff.html`, and `public/admin.html` must resolve to an `id="..."` in the target HTML (except the dynamically injected `offline-banner` and `retry-slots-btn`).

## 2. Retired Modules (Do Not Restore)
- **Shiv Medical Stores (Pharmacy)** and **Pathology Laboratory** remain permanently decommissioned (`015_decommission_pharmacy_and_lab`).
  - `/api/pharmacy` and `/api/lab` prefixes return HTTP `410 Gone` via `_guard_request()`.
  - `pharmacist` and `lab_tech` login attempts return uniform `401 Invalid username or password` and reset OTP generation returns `None`.
  - `render.yaml` and `public/patient.html` remain deleted; `/patient` and `/patient.html` redirect `302` to `/#appointment-hub`.

## 3. Data, Database & Secret Safety
- **Migrations `001`–`015` Immutable:** Never alter, overwrite, or delete historical migrations `001`–`015`.
- **SQLite Concurrency & Serialization:** Preserve WAL mode (`PRAGMA journal_mode=WAL;` initialized once in `_init_schema()`, plus per-connection `PRAGMA synchronous=NORMAL;`, `PRAGMA foreign_keys=ON;`, and `PRAGMA busy_timeout=10000;` in `_connect()`) and `_booking_lock` (`threading.Lock`) serialization for slot bookings, bed admissions, refunds, and token consumption.
- **Timezone:** All dates, slots, appointment numbers (`APT-YYYYMMDD-NNN`), billing reports, and audit timestamps use `Asia/Kolkata` (`IST`, UTC+05:30).
- **Local Artifacts Protected:** Never delete `data/`, `backups/`, `.env`, or untracked archival directories such as `hospital/`. Never point destructive test commands at `data/hospital.db`.
- **Private Responses Uncached:** Authenticated `/api/*`, `/staff`, `/admin`, `/api/billing/invoices/*/print`, `/api/receipts/*/print`, and `/api/prescriptions/*/print` must always carry `Cache-Control: no-store, ...` and never leak into public caches (`_STATIC_FILE_CACHE` via `_load_cached_static()` caches only static file bytes on disk and still serves `/staff` and `/admin` with `no-store` and `X-Robots-Tag: noindex, nofollow` HTTP headers).
- **No Secrets in Client or Git:** Never expose `SESSION_SECRET`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET`, `SMS_GATEWAY_API_KEY`, `SMTP_PASSWORD`, `WHATSAPP_API_TOKEN`, or staff passwords in `public/` or commit `.env`.
- **Verification Gate:** Every code modification requires running the applicable verification suite after the final edit with real command output evidence before approval or completion.

## 4. Security & Deployment Topology Limits
- **Proxy Trust (`TRUST_PROXY` + `TRUSTED_PROXY_CIDRS`):** Accept `X-Real-IP` only when `TRUST_PROXY=true` AND the TCP peer matches explicit CIDRs in `TRUSTED_PROXY_CIDRS` (default `127.0.0.1/32,::1/128`). Never blanket-trust arbitrary `is_private` peers.
- **Process-Local vs. Persisted State Topology:** `TokenSigner` session revocations (`revoked_tokens`), `forgot-password` cooldown/global limits (`recovery_rate_limits`), and durable notification outbox jobs (`background_jobs`) persist in SQLite (`016_durable_jobs_and_security_state`) across restarts and processes sharing the same database. Per-IP `SlidingWindowRateLimiter`, `BoundedFailureMap` (login & OTP failure maps), `PublicTTLCache` (`idempotency_cache` / `public_cache`), `_STATIC_FILE_CACHE`, and `MetricsCollector` remain process-local (`HospitalServer`) for single-host deployment.
- **Strict Production Boot:** Set `STRICT_STARTUP=true` in production (`.env.production.example`) so server startup aborts on missing/placeholder `SESSION_SECRET`, `DEBUG=true`, `SECURE_COOKIES=false`, localhost/wildcard `ALLOWED_ORIGINS`, or empty `TRUSTED_PROXY_CIDRS`.
