# ARCHITECTURE.md — System Architecture

## 1. High-Level Topology

```
Internet Client (HTTPS)
        │
        ▼
  Caddy Reverse Proxy (Caddyfile.example)
  - Terminates TLS, enforces HSTS, strips Server header
  - Limits API/POST request bodies to 64 KB at edge (16 KB JSON cap in app)
  - Sets X-Real-IP and X-Forwarded-Proto
        │  HTTP/1.1 (127.0.0.1:8080 or configured Docker bridge)
        ▼
  server.py — HospitalServer(ThreadingHTTPServer)
  - Bounded ThreadPoolExecutor (MAX_WORKERS=64 default)
  - BoundedSemaphore overload shed (MAX_CONCURRENT_REQUESTS=256 default -> HTTP 503)
  - _guard_request(): CRLF/null-byte check, Host check, 410 Gone for /api/pharmacy/* & /api/lab/*
  - SlidingWindowRateLimiter (max 4,096 keys) & BoundedFailureMap (login + OTP, max 4,096 keys each)
  - TokenSigner (HMAC-SHA256 HttpOnly SameSite=Strict cookie + in-memory jti revocation)
  - PublicTTLCache (30s public info/slots, 600s idempotency keys, max entries bounded)
        │
        ▼
  db.py — HospitalDB (SQLite WAL Mode)
  - Parameterized SQL queries only
  - Threading RLock (_booking_lock) for atomic slot/bed/token state transitions
  - Migrations 001–015 (migrations.py)
```

## 2. Core Components

| Module | Responsibility |
| :--- | :--- |
| `server.py` | HTTP request handler (`HospitalRequestHandler`), `AppConfig`, `BoundedFailureMap`, `SlidingWindowRateLimiter`, `TokenSigner`, `PublicTTLCache`, `MetricsCollector`, TLS SMTP OTP email, Meta/Interakt WhatsApp dispatch, Fast2SMS/MSG91 SMS queue, Razorpay order/signature/webhook verification, printable HTML receipts/prescriptions/invoices, CSV formula-safe export. |
| `db.py` | SQLite connection setup (`WAL`, `busy_timeout=5000`, `foreign_keys=ON`), `scrypt` password hashing, RFC 6238 TOTP (`verify_totp_code`, step anti-replay), transactional booking/slot validation, payments/refunds/invoices, IPD beds/admissions, DPDP consents/exports/requests, audit logging, background job queue. |
| `migrations.py` | IST helpers (`IST`, `ist_today`, `ist_now_iso`) and forward-only ordered migrations `001_initial_schema` through `015_decommission_pharmacy_and_lab`. |
| `preflight.py` | Zero-secret runtime & production readiness audit (`run_preflight`, CLI `--strict`), validating `SESSION_SECRET`, `DEBUG`, `SECURE_COOKIES`, `TRUST_PROXY` + `TRUSTED_PROXY_CIDRS`, `STRICT_STARTUP`, `ALLOWED_ORIGINS`, staff passwords, gateways, SQLite WAL & latest migration, Admin MFA count, and backups. |
| `backup_db.py` | SQLite online backup API (`sqlite3.Connection.backup`), IST timestamping, `PRAGMA integrity_check`, companion `.sha256` digests, `0o600` file permissions, retention pruning, `--list`, `--verify`, `--verify-latest`. |
| `db_optimize.py` | Runs `ANALYZE` and `EXPLAIN QUERY PLAN` against critical queries on a disposable SQLite database to ensure index utilization. |

## 3. Web Interfaces (`public/`)

| Route | File | Caching & Indexing | Audience |
| :--- | :--- | :--- | :--- |
| `/` | `public/index.html` + `public/assets/site.v1.{css,js}` | HTML: `public, max-age=300, must-revalidate` + ETag `304` + gzip; Assets: `max-age=31536000, immutable` | Public patients (booking, status check, teleconsult link, EN/मराठी switcher, KYC policy modals) |
| `/staff` | `public/staff.html` | `Cache-Control: no-store, ...` + `X-Robots-Tag: noindex, nofollow` | Doctors, Receptionist, Nurse, Billing Desk, Patients (account portal tab), MFA & password recovery |
| `/admin` | `public/admin.html` | `Cache-Control: no-store, ...` + `X-Robots-Tag: noindex, nofollow` | Admin role only (`GET /admin` returns `401`/`403` JSON without admin session) |
| `/patient` | Redirect (`302`) | `Cache-Control: no-store, private` | Redirects permanently deleted standalone page to `/#appointment-hub` |
| Unmatched HTML | `public/404.html` | `Cache-Control: no-store, private` | Branded 404 linking back to `/#appointment-hub` (zero staff links) |

## 4. Known Single-Process Boundaries

- Rate limits, login/OTP lockouts, revoked JTIs before cookie expiration, and cached public slot snapshots reside in process memory (`HospitalServer`). Deploy as a single worker process (`docker-compose.yml`) rather than multi-worker replicas unless backed by shared external state in a future phase.
- Server-side `TokenSigner._revoked` works together with database-backed `users.session_epoch` checked per authenticated request in `_get_session()`, ensuring password changes, resets, and deactivations invalidate all sessions immediately even across process restarts.
