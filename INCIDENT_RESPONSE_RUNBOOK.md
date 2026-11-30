# Incident Response & Recovery Runbook — Shri R.M. Patil Multi-Speciality Hospital 2.0

**Important Rules During Any Incident:**
- **Never** delete logs (`audit_logs`) or overwrite the live SQLite database (`data/hospital.db`) while investigating.
- **Never** automatically restore an older backup over current data without human administrator approval and first copying the current database for forensic preservation.

---

## 1. Suspected Administrator Compromise
- **Detection:** Unexpected `ADMIN_LOGIN_SUCCESS`, unfamiliar client IPs, or unauthorized staff changes in `/api/admin/audit`.
- **Containment:** Immediately rotate `SESSION_SECRET` and `ADMIN_PASSWORD` in `.env`, run `python db.py --sync-passwords`, and restart `server.py` (rotating `SESSION_SECRET` immediately invalidates every active session cookie).
- **Evidence Preservation:** Copy `data/hospital.db`, `data/hospital.db-wal`, and server logs into a read-only forensic folder before making further changes.
- **Recovery & Verification:** Review the last 200 rows of `audit_logs`, verify `users` table roles/active flags, enable TOTP MFA on admin accounts, and run `python security_audit.py`.

## 2. Stolen Staff Credentials
- **Detection:** Repeated `401`/`429` login failures followed by login from an unusual IP or off-shift hour.
- **Containment:** Deactivate the affected staff account (`users.active = 0`) or rotate their password and force session invalidation.
- **Recovery:** Issue a new strong password out-of-band, verify no unauthorized prescriptions, invoices, or appointment cancellations occurred, and re-enable account.

## 3. Suspected Patient Data Exposure
- **Detection:** Unexpected bulk queries, unusual `PUBLIC_APPT_CHECK` bursts, or misconfigured proxy headers.
- **Containment:** Verify `Caddyfile.example` enforces `no-store, private` on `/staff*`, `/admin*`, `/patient*`, `/api/*`, confirm `DEBUG=false`, and block abusive IPs at the firewall/reverse proxy.
- **Escalation & Review:** Under India's DPDP Act, 2023, escalate confirmed personal data breaches to hospital leadership and legal counsel for required notifications.

## 4. Database Corruption
- **Detection:** `PRAGMA integrity_check;` returns anything other than `ok`, or SQLite raises `DatabaseError`.
- **Containment:** Stop `server.py` cleanly so no new writes hit the corrupted file; copy `data/hospital.db*` to a safe forensic location.
- **Recovery (Human Approval Required):** Select the latest SHA-256-verified backup from `backups/db/`, test it first on a disposable copy (`python backup_db.py --verify <file>`), then swap into `data/hospital.db`, run `python migrations.py`, and restart `server.py`.

## 5. Ransomware Incident
- **Detection:** Unexpected encrypted file extensions, ransom notes, or mass file modifications on the host.
- **Containment:** Immediately disconnect the machine from the network (unplug Ethernet / disable Wi-Fi). **Do not** pay ransom and **do not** connect offline backup drives to the infected host.
- **Recovery:** Provision a clean OS image, pull clean application code from GitHub, restore the verified off-server SQLite backup, rotate every secret in `.env`, and run `python security_audit.py`.

## 6. Unexpected Service Crash
- **Detection:** `/api/health` fails uptime monitor checks.
- **Containment & Recovery:** Inspect process logs (`docker logs` or Windows Event Viewer), confirm disk space and SQLite WAL integrity, restart the service, and verify `/api/health` returns `200 OK`.

## 7. Automated Bot / Traffic Abuse
- **Detection:** Surge in `429 Too Many Requests`, `BOT_HONEYPOT_TRIGGERED` audit events, or `503 Service Unavailable` backpressure responses.
- **Containment:** Confirm `TRUST_PROXY=true` behind Caddy so per-IP limits isolate abusive sources; apply upstream firewall / WAF / Cloudflare rate rules for volumetric floods (application-level limits cannot stop network-link saturation alone).

## 8. Suspicious Database Exports
- **Detection:** Unexpected filesystem access to `data/hospital.db` or `backups/db/` outside scheduled backup windows.
- **Containment:** Restrict OS file permissions on `data/` and `backups/` to the dedicated service user only, rotate host SSH/Windows credentials, and audit shell/login history.

## 9. Backup Compromise
- **Detection:** `backup_db.py --verify` fails SHA-256 checksum comparison or backup files are missing.
- **Containment & Recovery:** Immediately revoke off-server backup credentials, generate a fresh verified backup from the live healthy database, verify `PRAGMA integrity_check;`, and store a new copy on isolated off-server storage.

## 10. Dependency or Python Vulnerability Discovery
- **Detection:** Security advisory for Python 3.11 or container base image (`python:3.11-slim`).
- **Recovery:** Update Python / Docker base image in a staging branch, run `python -m compileall -q .`, `python security_audit.py`, `python traffic_sim.py`, and `python load_test_1500.py`, then redeploy after verification.
