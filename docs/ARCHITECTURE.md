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
  - Bounded ThreadPoolExecutor (MAX_WORKERS=64 default) & TCP backlog (request_queue_size=512)
  - BoundedSemaphore overload shed (MAX_CONCURRENT_REQUESTS=256 default -> HTTP 503)
  - _guard_request(): CRLF/null-byte check, Host check, 410 Gone for /api/pharmacy/* & /api/lab/*
  - SlidingWindowRateLimiter (max 4,096 keys) & BoundedFailureMap (login + OTP, max 4,096 keys each)
  - TokenSigner (HMAC-SHA256 HttpOnly SameSite=Strict cookie + fail-closed SHA-256 `sig_hash` revocation persisted in SQLite `revoked_tokens`)
  - Persistent forgot-password cooldown/global caps (`recovery_rate_limits` keyed by HMAC) + bounded async non-persisted OTP pool (`_notify_pool`, max 2 workers / queue 64)
  - Conservative background outbox worker (`JOB_WORKERS=1`, lease recovery, exponential backoff + Retry-After, bounded `server_close()` drain)
  - PublicTTLCache: public_cache (30s TTL on GET /api/public/info only) & idempotency_cache (600s POST /api/appointments replay cache)
  - _load_cached_static() / _STATIC_FILE_CACHE (max 64 entries, mtime_ns + size validated raw/gzip/ETag cache for allowlisted HTML & /assets/*)
        │
        ▼
  db.py — HospitalDB (SQLite WAL Mode)
  - Parameterized SQL queries only (`PRAGMA busy_timeout=10000` per connection; WAL initialized once in _init_schema; `BEGIN IMMEDIATE` + bounded BUSY retries)
  - Threading Lock (_booking_lock) for atomic slot/bed/token state transitions + transactional outbox enqueue
  - Migrations 001–016 (migrations.py)
```

## 2. Core Components

| Module | Responsibility |
| :--- | :--- |
| `server.py` | HTTP request handler (`HospitalRequestHandler`), `AppConfig`, `BoundedFailureMap`, `SlidingWindowRateLimiter`, persistent fail-closed `TokenSigner`, `PublicTTLCache`, `_load_cached_static()`, `MetricsCollector`, durable leased outbox worker (`_job_worker_loop`), non-persisted async OTP dispatch (`_notify_pool` + TLS SMTP / SMS), Meta/Interakt WhatsApp dispatch, Fast2SMS/MSG91 SMS dispatch, Razorpay order/signature/webhook verification, printable HTML receipts/prescriptions/invoices, CSV formula-safe export. *(External SMS/WhatsApp HTTP dispatches run outside DB transactions via `background_jobs`; synchronous Razorpay order/payment verification/refund transitions remain inline.)* |
| `db.py` | SQLite connection setup (`WAL` in `_init_schema()`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=10000` in `_connect()`), `BEGIN IMMEDIATE` busy-retry helper (`_run_with_busy_retry`), `scrypt` password hashing, RFC 6238 TOTP (`verify_totp_code`, step anti-replay), transactional booking + outbox notification creation, leased job queue (`enqueue_job()`, `claim_next_due_job()`, `complete_job()`, `fail_job_attempt()`, `process_pending_jobs()`, `get_job_stats()`), persistent token revocation (`revoked_tokens`), persistent recovery limits (`recovery_rate_limits`), payments/refunds/invoices, IPD beds/admissions, DPDP consents/exports/requests, audit logging. |
| `migrations.py` | IST helpers (`IST`, `ist_today`, `ist_now_iso`) and forward-only ordered migrations `001_initial_schema` through `016_durable_jobs_and_security_state`. |
| `preflight.py` | Zero-secret runtime & production readiness audit (`run_preflight`, CLI `--strict`), validating `SESSION_SECRET`, `DEBUG`, `SECURE_COOKIES`, `TRUST_PROXY` + `TRUSTED_PROXY_CIDRS`, `STRICT_STARTUP`, `ALLOWED_ORIGINS`, staff passwords, gateways, SQLite WAL & latest migration, Admin MFA count, and backups. |
| `backup_db.py` | SQLite online backup API (`sqlite3.Connection.backup`), IST timestamping, `PRAGMA integrity_check`, companion `.sha256` digests, `0o600` file permissions, retention pruning, `--list`, `--verify`, `--verify-latest`. |
| `db_optimize.py` | Runs `ANALYZE` and `EXPLAIN QUERY PLAN` against critical queries on a disposable SQLite database to ensure index utilization. |

## 3. Web Interfaces (`public/`)

| Route | File | Caching & Indexing | Audience |
| :--- | :--- | :--- | :--- |
| `/` | `public/index.html` + `public/assets/site.v1.{css,js}` | `_load_cached_static()` serves gzip/ETag; HTML sends `public, max-age=300, must-revalidate` + `304`, `/assets/*` sends `max-age=31536000, immutable` | Public patients (booking, status check, teleconsult link, EN/मराठी switcher, KYC policy modals) |
| `/staff` | `public/staff.html` | `_load_cached_static()` reads/gzips file skeleton; HTTP response sends `Cache-Control: no-store, ...` + `X-Robots-Tag: noindex, nofollow` (never `304`) | Doctors, Receptionist, Nurse, Billing (`billing_desk`), Patients (account portal tab), MFA & password recovery |
| `/admin` | `public/admin.html` | `_load_cached_static()` reads/gzips file skeleton; HTTP response sends `Cache-Control: no-store, ...` + `X-Robots-Tag: noindex, nofollow` (`401`/`403` JSON without admin session) | Admin role only |
| `/patient` | Redirect (`302`) | `Cache-Control: no-store, private` | Redirects permanently deleted standalone page to `/#appointment-hub` |
| Unmatched HTML | `public/404.html` | `Cache-Control: no-store, private` (`_load_cached_static()` raw/gzip cache) | Branded 404 linking back to `/#appointment-hub` (zero staff links) |

## 4. Persistence & Single-Process Boundaries

- **Persisted in SQLite (`016_durable_jobs_and_security_state`):** Durable appointment/staff notification outbox jobs (`background_jobs` with lease recovery & `dead` state), hashed revoked session signatures (`revoked_tokens`), and keyed forgot-password cooldown/global windows (`recovery_rate_limits`) survive restarts and are shared across processes pointing to the same database file.
- **Process-Memory Only:** Per-IP `SlidingWindowRateLimiter`, `BoundedFailureMap` (login & OTP lockouts before DB token burn), `PublicTTLCache` (including `idempotency_cache`), `_STATIC_FILE_CACHE`, and ephemeral password-reset async dispatch queue (`_notify_pool`, non-persisted pending approved external payload encryption) reside in `HospitalServer` memory. Deploy as a single container/host per SQLite database rather than stateless multi-host replicas without an external shared store.
- **Session Invalidation:** `TokenSigner` verifies signature, expiration, persistent `revoked_tokens` (failing closed if DB lookup errors), and live `users.active` + `users.session_epoch` per request.
