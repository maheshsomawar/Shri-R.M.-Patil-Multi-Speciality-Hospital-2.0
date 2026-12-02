# FLOW.md — Core Application Flows

All timestamps and calendar rules operate in **`Asia/Kolkata` (IST)**. Sundays (`weekday == 6`) are blocked for OPD bookings alongside configured `doctor_holidays`.

## 1. Public Patient Appointment & Payment Flow

1. **Homepage Load (`GET /`, `GET /assets/site.v1.{css,js}`):**
   - Delivers self-hosted gzipped HTML + immutable JS/CSS assets (`PublicTTLCache` caches `GET /api/public/info` and `/api/doctors/*/slots` for 30s).
2. **Slot Discovery (`GET /api/doctors/<username>/slots?date=YYYY-MM-DD`):**
   - Validates doctor & IST date (today or future working day), returns active 15/20-minute OPD slots marking booked vs available times.
3. **Booking Submission (`POST /api/appointments`):**
   - Guarded by `website_url` honeypot (`400` if non-empty), `Idempotency-Key` response cache (`600s`), per-IP booking rate limit, strict field validation, and pre-booking `payment_method` check (`cash_at_hospital` or `online_razorpay`; `video_call` requires `online_razorpay`).
   - Under `_booking_lock`, creates patient link if applicable, allocates sequential `APT-YYYYMMDD-NNN`, `PAT-YYYYMMDD-NNN`, random `qr_token`, creates payment record, and queues confirmation SMS / optional WhatsApp notification.
4. **Online Razorpay Verification & Webhook:**
   - `GET /api/payments/config` exposes public Razorpay Key ID (never Key Secret).
   - `POST /api/payments/online/verify` validates HMAC-SHA256 signature using either internal or Razorpay SDK field names (`razorpay_order_id`, `razorpay_payment_id`, `razorpay_signature`), marks payment paid, and syncs any linked invoice.
   - `POST /api/payments/webhook` validates `X-Razorpay-Signature`, handles `payment.captured`/`order.paid`, and explicitly blocks `payment.failed` events from marking paid.
5. **Status Lookup (`POST /api/appointments/check`):**
   - Rejects `GET` with `405 Allow: POST`. Requires BOTH `appointment_number` and normalized 10-digit Indian `mobile`; returns uniform `404` on mismatch, omits clinical notes/mobile/QR, and reveals `video_join_url` only for paid active teleconsultations started by the attending doctor.

## 2. Authentication, MFA & Password Recovery Flow

1. **Login (`POST /api/auth/login`):**
   - Checks IP rate limit (`RATE_LIMIT_LOGIN`) and per-username failure lockout (`5` failures / `300s` -> `429 Retry-After: 300`).
   - Rejects unknown users, wrong `scrypt` passwords, inactive users, and retired `pharmacist`/`lab_tech` roles with uniform `401`.
   - If `totp_enabled == 1`, requires a valid, unconsumed 6-digit RFC 6238 TOTP code (`consume_totp_login_step` prevents TOTP replay within the same 30s time step).
   - Mints HMAC-SHA256 cookie (`HttpOnly; SameSite=Strict`, `Secure` when `SECURE_COOKIES=true`) containing `username`, `role`, `csrf`, `session_epoch`, `jti`, and `exp` (1 hour).
2. **Logout & Session Validation:**
   - Every authenticated route verifies signature, expiry, `jti` non-revocation, and live DB `active == 1` + matching `session_epoch`.
   - `POST /api/auth/logout` revokes the token `jti` immediately and clears the cookie.
3. **Password Recovery (`/api/auth/contact-info`, `forgot-password`, `reset-password`):**
   - `create_password_reset_code()` burns any older unused OTP for the account, generates a 6-digit `secrets.randbelow` OTP (`10`-minute TTL), stores only `SHA-256(username:code)`, and dispatches via TLS SMTP (`smtplib` STARTTLS) when configured (never returned in HTTP JSON).
   - `POST /api/auth/reset-password` enforces IP rate limit + per-account OTP failure tracking (`5` bad guesses in `600s` -> burns active unused tokens in SQLite + returns `429 Retry-After: 600`). Successful reset hashes new password (`scrypt`), bumps `session_epoch`, and marks tokens used.

## 3. Clinical, IPD, Billing & Admin Workflows

- **OPD Check-In & Doctor Care (`/staff`):** Reception scans `qr_token` (`POST /api/staff/checkin/scan`) -> assigns queue token -> attending doctor views doctor-scoped appointments (`GET /api/staff/appointments`), creates prescriptions (`POST /api/doctor/prescriptions`), manages holidays (`/api/staff/holidays`), starts/ends paid teleconsult video rooms (`/api/doctor/video/<id>/{start,end}`), and dispatches patient alerts (`POST /api/staff/appointments/<id>/notify`).
- **IPD Ward & Beds (`/staff`, `/admin`):** Doctors/Admins/Nurses view beds (`GET /api/ipd/beds`, masking cross-doctor occupant PII for doctors) and admit patients under `_booking_lock` (`409` if bed occupied). Only attending doctor or Admin may discharge (`POST /api/ipd/admissions/<id>/discharge`).
- **Billing & Accounting (`/staff` billing desk, `/admin`):** Collect desk payments (`/api/staff/payments/<id>/collect`), issue/list invoices & refunds (`/api/billing/invoices`, `/api/billing/refunds`), print receipts/invoices (`/print`), view monthly IST summaries (`/api/billing/summary`), and export formula-safe CSVs (`/api/billing/export`).
- **Governance, DPDP & Backups (`/admin`):** Manage staff users/MFA/passwords, review audit logs, export/fulfill patient DPDP requests, trigger/verify SHA-256 backups (`/api/admin/backup`, `/api/admin/backups/verify`), and inspect live `/api/admin/preflight` + `/api/admin/metrics`.
