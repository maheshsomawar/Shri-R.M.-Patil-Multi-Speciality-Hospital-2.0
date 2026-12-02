# CHECKLIST.md — Pre-Merge & Go-Live Verification Checklist

Run every verification step after code or config edits. Use isolated/disposable SQLite databases for test scripts; never test mutations against `data/hospital.db`.

## 1. Local Code & Security Gate

- [ ] Syntax-compile all Python modules:
  `python -m py_compile server.py db.py migrations.py backup_db.py preflight.py db_optimize.py security_audit.py traffic_sim.py load_test_1500.py perf_benchmark.py`
- [ ] Run JS syntax check across `public/assets/site.v1.js`, `public/staff.html`, and `public/admin.html`.
- [ ] Verify zero retired Pharmacy/Lab strings in `public/`, complete `data-i18n` parity in `MR_DICT`, and valid DOM IDs.
- [ ] Verify idempotent SQLite migrations on a disposable temporary database (run twice).
- [ ] Run `python preflight.py` (and `python preflight.py --strict` against target production `.env`).
- [ ] Verify `STRICT_STARTUP=true` rejects missing/placeholder `SESSION_SECRET` or `DEBUG=true`.
- [ ] Run `python db_optimize.py` (`"all_indexed": true` required).
- [ ] Run `python security_audit.py` (`0` failed checks required).
- [ ] Run `python traffic_sim.py` and `python load_test_1500.py` (`0` 5xx errors and valid DB integrity).
- [ ] Run `python perf_benchmark.py` when `selenium` + headless Chrome are available in the environment.

## 2. Production Launch Checklist

- [ ] `.env` created from `.env.production.example` with zero placeholder strings and unique 64-hex `SESSION_SECRET`.
- [ ] `TRUSTED_PROXY_CIDRS` matches the actual reverse proxy IP/CIDR (`127.0.0.1/32,::1/128` for host Caddy; bridge CIDR if containerized proxy).
- [ ] `STRICT_STARTUP=true`, `SECURE_COOKIES=true`, `DEBUG=false`, `ALLOWED_ORIGINS` strictly HTTPS hospital domain(s).
- [ ] Fresh WAL backup created and SHA-256 verified (`python3 backup_db.py && python3 backup_db.py --verify-latest`).
- [ ] Admin & Doctor accounts have RFC 6238 TOTP MFA enabled.
- [ ] Off-site encrypted backup copy configured (local `.db` + `.sha256` backups on VPS disk are integrity-checked, not encrypted at rest).
