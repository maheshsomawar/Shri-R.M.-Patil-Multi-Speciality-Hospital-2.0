# AGENTS.md — AI Engineering Guidance

This repository is the **Shri R.M. Patil Multi Speciality Hospital & Trauma Care (Hospital 2.0)** web platform and Hospital Management System (`Chakur, Dist. Latur, Maharashtra`, timezone `Asia/Kolkata`).

## 1. Repository Working Rules

1. **Inspect Before Editing:** Read target symbols, routes, database methods, and corresponding `security_audit.py` assertions before modifying code.
2. **Preserve Core Architecture:**
   - Backend: Python 3.11 standard library (`ThreadingHTTPServer` in `server.py` with `request_queue_size = 512`, SQLite WAL in `db.py` / `migrations.py` with `PRAGMA busy_timeout=10000`), zero external third-party Python or JS runtime dependencies.
   - Preserve all active clinical and operational workflows: public booking (`pay_at_hospital` and `online_razorpay`), Razorpay checkout/webhooks, QR check-in, doctor consultations & teleconsultation video rooms, nurse roster alerts, IPD ward/beds, billing (`role='billing'`, username `billing_desk`, invoices, refunds, CSV export), TOTP MFA, DPDP consents/exports, and WAL backups.
   - Frontend: Static Vanilla HTML/CSS/JS under `public/` (`index.html`, `staff.html`, `admin.html`, `404.html`, `manifest.json`, `assets/site.v1.css`, `assets/site.v1.js`). Do not introduce React, Tailwind CDN, build steps, or `note.js`.
   - Historical schema: Keep migrations `001`–`015` intact in `migrations.py` without overwriting history. Never delete local `data/`, `backups/`, `.env`, or untracked archival directories such as `hospital/`.
3. **Permanent Retirements (`410 Gone`):**
   - **Shiv Medical Stores (Pharmacy)** and **Pathology Laboratory** are decommissioned.
   - Do **not** restore Pharmacy/Lab routes, UI panels, roles (`pharmacist`, `lab_tech` remain `users.active = 0` via `015_decommission_pharmacy_and_lab`), or Render deployment (`render.yaml`, `public/patient.html` are retired; `/patient` redirects `302` to `/#appointment-hub`).
   - Historical audit/report mentions and legacy SQLite tables are preserved intentionally; `/api/pharmacy/*` and `/api/lab/*` must keep returning `410 Gone`.
4. **Evidence Before Approval / Completion:** Require running applicable verification tests (`py_compile`, frontend CI invariants, `preflight.py`, `db_optimize.py`, `security_audit.py`, `traffic_sim.py`, `load_test_1500.py`) after final edits and reporting exact observed pass/fail outputs before approving or concluding code changes. Never cite prior runs or unexecuted checks as current evidence.
5. **Documentation Boundary:** Keep all documentation (`AGENTS.md`, `CONSTRAINTS.md`, `docs/*.md`, `*.md`) strictly outside `public/`. Never expose documentation routes, internal environment variable names, or credentials inside `public/`.
6. **AI / ML Usage:** This codebase contains **no AI or ML models, inference APIs, or vector stores**. Do not fabricate AI model inventories.

## 2. Canonical Entry Points & Verification

- App startup: `python server.py` (reads optional `.env` via `load_dotenv_file()`, initializes `HospitalDB`, seeds staff passwords if unset, binds `HOST:PORT`, serves pre-compressed/ETag static files via `_load_cached_static()`).
- Migrations (idempotent, disposable-DB safe when pointed cleanly): `python migrations.py`
- Preflight check: `python preflight.py` (add `--strict` in production)
- Online backup & integrity: `python backup_db.py`, `python backup_db.py --list`, `python backup_db.py --verify-latest`
- Query-plan audit: `python db_optimize.py`
- Security & functional regression: `python security_audit.py` (runs against isolated temp SQLite DBs)
- Traffic & load tests (local synthetic only): `python traffic_sim.py`, `python load_test_1500.py`
- Browser Core Web Vitals (optional, requires `selenium` + Chrome; verified locally in an isolated temp venv outside CI/runtime deps): `python perf_benchmark.py`

## 3. Must-Read Governance Docs

- Hard boundaries & non-negotiables: [CONSTRAINTS.md](CONSTRAINTS.md)
- System design & request lifecycle: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Architectural decisions: [docs/DECISIONS.md](docs/DECISIONS.md)
- End-to-end user & staff flows: [docs/FLOW.md](docs/FLOW.md)
- Entities & schema roles: [docs/DOMAIN_MODEL.md](docs/DOMAIN_MODEL.md)
- Environment & config pointers: [docs/ENVIRONMENT.md](docs/ENVIRONMENT.md)
- Pre-change / release checklist: [docs/CHECKLIST.md](docs/CHECKLIST.md)
- Historical vs current benchmark context: [docs/PROJECT_NOTES.md](docs/PROJECT_NOTES.md)
