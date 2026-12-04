# PROJECT_NOTES.md — Engineering Maintenance Notes

## 1. Local Workspace Layout Rules

- Keep source code minimal and reviewable (`server.py` + `db.py` + `migrations.py` + static `public/`).
- Preserve untracked operational directories:
  - `data/` — local runtime SQLite WAL files (`hospital.db`, `-wal`, `-shm`)
  - `backups/` — local verified SQLite `.db` + `.sha256` backups (gitignored)
  - `hospital/` — archival local directory; never delete or stage
- Existing historical audit/perf reports at repo root are authoritative records:
  - `SECURITY_AUDIT_REPORT.md`
  - `PERFORMANCE_TEST_REPORT.md`
  - `PERFORMANCE_OPTIMIZATION_REPORT.md`
  - `INCIDENT_RESPONSE_RUNBOOK.md`
  - `DEPLOY_PRODUCTION_GUIDE.md`

## 2. Historical Reports vs. Current Measurements (`5af6ae8`)

- **Historical Reports (Preserved Immutable Records):**
  - `PERFORMANCE_TEST_REPORT.md` (dated `2026-11-27`) records earlier short-burst loopback benchmarks inside the Linux sandbox VM (`866.4 req/s` at `1,500` users, `70.34 MB` RAM, `7/7` indexed queries).
  - `PERFORMANCE_OPTIMIZATION_REPORT.md` (dated `2026-11-28`) records the initial `/` CSS/JS/WebP split (`51/51` audit pass); its closing note about migrating `/staff` off Tailwind CDN is historical and was completed later in Phase 25 (zero Tailwind CDN remains anywhere in `public/`).
  - `SECURITY_AUDIT_REPORT.md` tracks remediations cumulatively from Phase 1 through Phase 27 (`95 / 95 PASS`, preserving historical Phase 10/18/21 references to decommissioned Pharmacy/Lab controls).
- **Current Verified Baseline (Phase C on Windows 11 Local Runner):**
  - With `016_durable_jobs_and_security_state`, durable outbox worker, persistent `revoked_tokens` + `recovery_rate_limits`, `_load_cached_static()`, and one-time `PRAGMA journal_mode=WAL`, `1,500`-user loopback load tests measured `1,009.1 req/s` (`0` 5xx, `45.7 MB` peak RAM), `traffic_sim.py` measured `260.6 req/s` (`p50=13.02 ms`, `0` 5xx), `db_optimize.py` verified `16 / 16` indexed queries, and `security_audit.py` passed `107 / 107` checks. *(Loopback synthetic load metrics are not substitutes for public internet real-user monitoring.)*

## 3. Operational Gotchas Verified in Testing

1. **`python` / Test Databases:** `security_audit.py`, `traffic_sim.py`, `load_test_1500.py`, and `db_optimize.py` each create isolated temporary directories (`tempfile.TemporaryDirectory`) and never mutate `data/hospital.db`. By contrast, running `python migrations.py` or `python backup_db.py` without overriding `DB_PATH` operates on `DB_PATH` (`data/hospital.db` by default). Always verify `DB_PATH` before invoking CLI DB tools directly.
2. **Windows Firewall / Concurrency Notes:** `HospitalServer.process_request()` drains unread socket bytes briefly before sending `503 Service Unavailable` so Windows TCP stacks emit a clean HTTP 503 instead of resetting sockets prematurely under saturation.
3. **Browser Performance Benchmarks (`perf_benchmark.py`):** `perf_benchmark.py` requires optional `selenium` + Chrome/Chromium (not bundled in `python:3.11-slim` or GitHub Actions CI). On this Windows workstation, it was executed locally via a temporary scratch virtualenv + installed Chrome (`LCP` `896 ms` mobile / `960 ms` desktop, `CLS` `0`, `INP` proxy `25.9 ms` / `67.2 ms`, E2E booking/check/staff load verified; note Windows `--window-size=390,844` clamped effective client width to `489px`, Google Fonts requests were blocked, and unauthenticated `/staff` logged an expected `401` on `/api/auth/me`).
4. **Windows Git Workspaces:** Running inside restricted terminal sandboxes may fail on `.git/index.lock` writes; project scripts themselves (`security_audit.py`, etc.) run cleanly locally.
5. **Security Audit Coupling:** `security_audit.py` Check 68 validates several UI invariants including the pass badge string inside `public/admin.html`. When adding new checks to `security_audit.py`, keep `public/admin.html`, `SECURITY_AUDIT_REPORT.md`, and Check 68 synchronized cleanly.
