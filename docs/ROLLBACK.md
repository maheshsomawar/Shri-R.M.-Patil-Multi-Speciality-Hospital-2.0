# ROLLBACK.md — Safe Recovery & Rollback Procedures

Reference [INCIDENT_RESPONSE_RUNBOOK.md](../INCIDENT_RESPONSE_RUNBOOK.md) for emergency key rotation and breach response.

## 1. Application Code Rollback (Git)

1. Identify the last known-good commit (`git log -n 10 --oneline`).
2. Never rewrite shared branch history destructively or revert committed security fixes without compensating controls.
3. On staging/host, checkout or deploy the known-good tag/commit, rebuild Docker if containerized (`docker compose build && docker compose up -d`), and re-run:
   ```bash
   python3 preflight.py
   python3 security_audit.py
   ```
4. **Migration Compatibility Note:** Migrations `001`–`015` are additive forward-only DDL steps (no destructive drops of patient/appointment/billing tables). Rolling back application code must remain compatible with existing columns; do **not** drop historical tables (`pharmacy_*`, `lab_*`) or rows.

## 2. Database Recovery from Verified Backup (`backup_db.py`)

1. Stop the running server process (`docker compose down` or `systemctl stop ...`) so no active writes touch SQLite.
2. Preserve forensic state before overwriting: copy `data/hospital.db`, `data/hospital.db-wal`, and `data/hospital.db-shm` to a timestamped quarantine path.
3. Select and verify the target backup integrity & `.sha256` checksum:
   ```bash
   python3 backup_db.py --list
   python3 backup_db.py --verify backups/hospital_YYYYMMDD_HHMMSS.db
   ```
4. Restore only after `"status": "ok"` and `"integrity_check": "ok"` confirm checksum match:
   - Remove stale `-wal` and `-shm` sidecars alongside `data/hospital.db`.
   - Copy the verified `.db` into `data/hospital.db` (keep `0o600` permissions).
5. Restart the server and verify `/api/health` and `python3 preflight.py`.

## 3. Emergency Session / Credential Revocation

- Rotate `SESSION_SECRET` in `.env` and restart the server to immediately invalidate all signed session cookies.
- For individual staff compromise, deactivate user or reset password in `/admin` (`users.session_epoch` increments and immediately invalidates active cookies).
- If Razorpay/SMS/WhatsApp/SMTP keys were exposed, follow the rotation checklist in [INCIDENT_RESPONSE_RUNBOOK.md](../INCIDENT_RESPONSE_RUNBOOK.md).
