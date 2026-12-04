# ROADMAP.md — Observed Gaps & Candidate Future Phases

Track approved work in GitHub Issues. Only documented, verified engineering gaps are listed below:

## Near-Term Operational Hardening (Pre-Go-Live)
1. **Production Credential Provisioning & Strict Preflight Pass:** Populate live Razorpay KYC keys, TRAI DLT Entity/Template IDs, TLS SMTP credentials, Meta/Interakt WhatsApp token, and unique 20+ char staff passwords until `python3 preflight.py --strict` exits `0`, and enable TOTP MFA on Admin/Doctor accounts.
2. **Off-Site Encrypted Backup Replication:** Wrap `backup_db.py` `.db` + `.sha256` artifacts with age/GPG encryption and scheduled off-host sync (S3/object storage or secondary VPS).
3. **CI/Staging Browser Core Web Vitals Gate:** `perf_benchmark.py` was executed locally against Windows Google Chrome using an isolated temporary `selenium` virtualenv (`LCP` `896 ms` mobile / `960 ms` desktop, `CLS` `0`); install Chromium + `selenium` in CI/staging runners to automate regression gating across environments.

## Completed Hardening Items (Phase B & Phase C)
- **Durable Transactional Outbox (`016_durable_jobs_and_security_state`):** Booking confirmation SMS/WhatsApp notifications and staff manual patient notifications enqueue atomically alongside `notifications` rows, run outside SQLite write locks via a bounded lease worker (`JOB_WORKERS=1`) with crash lease recovery, exponential backoff + jitter + `Retry-After` respect, and terminal `dead` state.
- **Persistent Security State:** `TokenSigner` session revocations (`revoked_tokens`, fail-closed on DB errors) and forgot-password cooldown/global limits (`recovery_rate_limits`) persist across restarts/processes sharing SQLite, alongside bounded `404.html` caching and IST midnight `PublicTTLCache` date keys.
- **Secondary Query Indexes (`db_optimize.py`):** Added and verified `idx_refunds_appointment`, `idx_refunds_created_at`, `idx_audit_logs_created_at`, `idx_jobs_status_lease`, `idx_revoked_tokens_expires`, `idx_recovery_limits_bucket_ts`, and `idx_recovery_limits_expires` (`16 / 16` indexed).

## Medium-Term Scaling & Security Enhancements
1. **Password-Reset Notification Persistence (Blocked Pending Approved Crypto):** Persisting password-reset OTP email/SMS delivery jobs in `background_jobs` requires an approved authenticated-encryption dependency (`cryptography` AES-GCM/Fernet + KMS/key management) so temporary reset codes are never written plaintext to SQLite.
2. **External Shared State (If Multi-Host Horizontal Scaling Required):** Move per-IP `SlidingWindowRateLimiter`, login/OTP failure lockouts (`BoundedFailureMap`), and `idempotency_cache` to Redis/shared store if deployment ever scales beyond a single container host.
3. **External Vulnerability & Secret Scanning:** Schedule automated third-party VAPT / OWASP ZAP, Trivy container scan, and Gitleaks repository scan prior to formal DPDP Act 2023 / Rules 2025 compliance review.
4. **Database-Persisted Login/OTP Attempt Counters:** If per-account failed login / OTP guess counters (prior to token burn threshold 5) must survive full process restarts, add a dedicated migration persisting keyed failure counters cleanly.
