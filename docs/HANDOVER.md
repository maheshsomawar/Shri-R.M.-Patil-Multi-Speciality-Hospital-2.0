# HANDOVER.md — Engineering Handover Notes

## 1. Current Repository State

- **Active Development Branch Target:** `decommission-pharmacy-lab-render` (aligned cleanly with Phase 26 + subsequent security, cleanup, documentation, and homepage hardening).
- **Runtime:** Python 3.11 stdlib (`server.py` + `db.py` + `migrations.py`), SQLite WAL mode through migration `015_decommission_pharmacy_and_lab`.
- **Untracked Protected Paths:** `backups/` (ignored via `.gitignore`, contains local backups if present), `.env` (local secret config, ignored), `data/` (local SQLite DB, ignored), `hospital/` (archival local folder; never delete or track).

## 2. Production Deployment Summary

See [DEPLOY_PRODUCTION_GUIDE.md](../DEPLOY_PRODUCTION_GUIDE.md) and [INCIDENT_RESPONSE_RUNBOOK.md](../INCIDENT_RESPONSE_RUNBOOK.md) for full VPS setup and incident playbooks. Key launch requirements:

1. Copy `.env.production.example` to `.env` on the production server and populate real secrets (`SESSION_SECRET`, `RAZORPAY_*`, `SMS_*`, `SMTP_*`, `WHATSAPP_*`, and 20+ character staff passwords).
2. Keep `STRICT_STARTUP=true`, `DEBUG=false`, `SECURE_COOKIES=true`, `TRUST_PROXY=true`, and set `TRUSTED_PROXY_CIDRS` to the exact loopback or Docker proxy subnet (`127.0.0.1/32,::1/128` by default).
3. Run strict preflight before starting:
   ```bash
   python3 preflight.py --strict
   ```
4. Serve behind Caddy (`Caddyfile.example`) with container volumes `./data:/app/data` and `./backups:/app/backups` (`docker-compose.yml`).
5. Enable optional RFC 6238 TOTP MFA from the Security tab in `/admin` and `/staff` for all Admin and Doctor accounts prior to public go-live.

## 3. Where to Track Changes & Issues

- **Code changes:** Use Git history (`git log --oneline`) rather than maintaining manual changelog markdown files.
- **Work items & bugs:** Track open tasks in GitHub Issues.
- **Security history & test reports:** Historical and current reports remain in `SECURITY_AUDIT_REPORT.md`, `PERFORMANCE_TEST_REPORT.md`, and `PERFORMANCE_OPTIMIZATION_REPORT.md`.
