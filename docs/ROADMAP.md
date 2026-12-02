# ROADMAP.md — Observed Gaps & Candidate Future Phases

Track approved work in GitHub Issues. Only documented, verified engineering gaps are listed below:

## Near-Term Operational Hardening (Pre-Go-Live)
1. **Production Credential Provisioning & Strict Preflight Pass:** Populate live Razorpay KYC keys, TRAI DLT Entity/Template IDs, TLS SMTP credentials, Meta/Interakt WhatsApp token, and unique 20+ char staff passwords until `python3 preflight.py --strict` exits `0`.
2. **Off-Site Encrypted Backup Replication:** Wrap `backup_db.py` `.db` + `.sha256` artifacts with age/GPG encryption and scheduled off-host sync (S3/object storage or secondary VPS).
3. **Real-Browser Core Web Vitals Baseline in CI/Staging:** Install `selenium` + Chromium in staging/CI runner to execute `perf_benchmark.py` for automated real-browser LCP/INP/CLS assertions on mobile (`390x844`) and desktop (`1366x768`).

## Medium-Term Scaling & Security Enhancements
1. **External Shared Rate-Limit / Session Store (If Horizontal Scaling Required):** Move `SlidingWindowRateLimiter`, `TokenSigner._revoked`, and `BoundedFailureMap` to Redis or SQLite-shared buckets if deployment ever scales beyond a single `server.py` container process.
2. **External Vulnerability & Secret Scanning:** Schedule automated third-party VAPT / OWASP ZAP, Trivy container scan, and Gitleaks repository scan prior to formal DPDP Act 2023 / Rules 2025 compliance review.
3. **Database-Persisted OTP Attempt Counter:** If cross-restart OTP attempt counting (before threshold 5 is reached) is desired later, add a dedicated migration (`016+`) adding an `attempts` column to `password_reset_tokens`.
