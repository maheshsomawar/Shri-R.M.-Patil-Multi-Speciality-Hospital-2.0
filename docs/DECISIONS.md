# DECISIONS.md — Architectural Decision Log

Confirmed design decisions derived from the implemented repository (for chronological commit details, consult `git log`):

1. **Python 3.11 Standard Library HTTP Server over WSGI/ASGI Frameworks**
   - Keeps supply-chain surface near zero (`ThreadingHTTPServer` + `ThreadPoolExecutor` + `BoundedSemaphore`).
   - Eliminates third-party web-framework CVEs and simplifies containerized VPS deployment (`python:3.11-slim`).

2. **SQLite WAL + Serialized Critical Sections (`_booking_lock`)**
   - Avoids separate database daemon operations while supporting concurrent public reads alongside ACID bookings, bed assignments, refunds, and OTP consumption.
   - `PRAGMA journal_mode=WAL` + `busy_timeout=5000` + explicit `BEGIN IMMEDIATE`/RLock synchronization prevent double-booked OPD slots and double-occupied IPD beds.

3. **Decommission Pharmacy & Laboratory with `410 Gone` (Not Hard Deletion)**
   - Migration `015_decommission_pharmacy_and_lab` preserves historical tables/records (`pharmacy_*`, `lab_*`) while deactivating legacy `pharmacist`/`lab_tech` accounts (`active = 0`).
   - `_guard_request()` returns `410 Gone` for `/api/pharmacy/*` and `/api/lab/*`, while legacy UI panes and `render.yaml`/`public/patient.html` are removed.

4. **Inline Patient Hub (`/`) + Role-Separated `/staff` & `/admin`**
   - Patient appointment booking, status check, and teleconsultation join live directly on the public landing page (`/`) for fast mobile load without external CDNs.
   - Internal workflows stay isolated on `no-store`/`noindex` portals (`/staff`, `/admin`) with server-side RBAC, CSRF headers, and optional RFC 6238 TOTP MFA.

5. **Session Epoch (`users.session_epoch`) + In-Memory Token Revocation (`TokenSigner._revoked`)**
   - Cookie logout immediately revokes the cookie's `jti` in memory.
   - Password change, password reset, admin password reset, and user deactivation increment `users.session_epoch` in SQLite so stale tokens fail verification even after a server restart.

6. **Explicit Proxy Allowlist (`TRUSTED_PROXY_CIDRS`) + `STRICT_STARTUP`**
   - Accepting `X-Real-IP` from any private IP risks spoofing inside shared Docker/VPC networks when `TRUST_PROXY=true`.
   - `_client_ip()` restricts `X-Real-IP` trust exclusively to explicit `TRUSTED_PROXY_CIDRS` networks (`127.0.0.1/32,::1/128` by default).
   - `STRICT_STARTUP=true` fails server startup immediately when production secrets or cookie/CORS flags are insecure, instead of falling back to ephemeral keys.

7. **Formula-Safe Accounting Export & Printable Hospital Documents**
   - Printable receipts (`/api/receipts/<id>/print`), prescriptions (`/api/prescriptions/<id>/print`), and invoices (`/api/billing/invoices/<id>/print`) render sanitized server HTML under strict `no-store` + RBAC checks.
   - Monthly CSV exports (`/api/billing/export`) validate `YYYY-MM` strictly, enforce SQL `LIMIT`, and prefix spreadsheet formula characters (`=`, `+`, `-`, `@`, tab, CR).
