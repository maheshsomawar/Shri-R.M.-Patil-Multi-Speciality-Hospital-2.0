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

## 2. Operational Gotchas Verified in Testing

1. **`python` / Test Databases:** `security_audit.py`, `traffic_sim.py`, `load_test_1500.py`, and `db_optimize.py` each create isolated temporary directories (`tempfile.TemporaryDirectory`) and never mutate `data/hospital.db`. By contrast, running `python migrations.py` or `python backup_db.py` without overriding `DB_PATH` operates on `DB_PATH` (`data/hospital.db` by default). Always verify `DB_PATH` before invoking CLI DB tools directly.
2. **Windows Firewall / Concurrency Notes:** `HospitalServer.process_request()` drains unread socket bytes briefly before sending `503 Service Unavailable` so Windows TCP stacks emit a clean HTTP 503 instead of resetting sockets prematurely under saturation.
3. **Browser Performance Benchmarks (`perf_benchmark.py`):** `perf_benchmark.py` requires `selenium` and a Chrome/Chromium driver, which are not bundled in Python's stdlib or required at runtime. When unavailable locally, HTTP/transfer latency & gzip wire sizes are measured directly while browser CWV runs remain marked not-run/blocked by missing dependency.
4. **Windows Git Workspaces:** Running inside restricted terminal sandboxes may fail on `.git/index.lock` writes; project scripts themselves (`security_audit.py`, etc.) run cleanly locally.
5. **Security Audit Coupling:** `security_audit.py` Check 68 validates several UI invariants including the pass badge string inside `public/admin.html`. When adding new checks to `security_audit.py`, keep `public/admin.html`, `SECURITY_AUDIT_REPORT.md`, and Check 68 synchronized cleanly.
