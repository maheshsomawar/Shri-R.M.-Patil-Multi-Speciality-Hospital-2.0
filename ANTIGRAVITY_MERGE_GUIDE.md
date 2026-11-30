# Safe Merge Guide for GitHub Commit `abf8d88` (Phase 24 -> Phase 25)

This patch archive is **100% safe to extract** into `D:\dr didi\shri_rm_patil_hospital 2.0` on a new Git branch because it updates ONLY the verified `public/` frontend files and adds `INCIDENT_RESPONSE_RUNBOOK.md` — it does **not** overwrite your `abf8d88` `server.py`, `db.py`, `migrations.py` (`010`–`014`), `preflight.py`, `security_audit.py` (`75/75`), `.env`, or `data/hospital.db`.

## What This Safe Patch ZIP Updates Directly
- `public/index.html` — Shiv Medical Stores & Lab Technician removed (zero replacement cards), mandatory online payment, **Video Call from Home**, and **Check / Join Video Appointment** (`Appointment Number (Login ID)` + `10-Digit Mobile Number (Password)`).
- `public/staff.html` — Shiv Medical Stores & Lab Technician removed; Doctor **Start Video / End Video** controls wired.
- `public/admin.html` — Shiv Medical Stores & Lab Technician removed.
- `public/assets/site.v1.css`, `public/assets/site.v1.js`, `public/manifest.json`, `public/404.html`, and responsive WebP hospital photos.
- `INCIDENT_RESPONSE_RUNBOOK.md` — Incident response & backup/restore procedures.

## Backend & Repo Cleanup Checklist (Apply on a New Branch via Antigravity)
1. Create a safe rollback branch: `git checkout -b phase25-video-login-and-decommission`
2. Delete retired files: `git rm render.yaml public/patient.html`
3. In `migrations.py`: Keep `001`–`014` untouched and append `015_decommission_pharmacy_and_lab` to set `UPDATE users SET active = 0 WHERE role IN ('pharmacist', 'lab_tech')` (preserving all historical tables/records).
4. In `server.py`:
   - Block login for `role in ('pharmacist', 'lab_tech')` or `active == 0` (`401`).
   - Return `410 Gone` for all `/api/pharmacy/*` and `/api/lab/*` routes.
   - Redirect `GET /patient` and `GET /patient.html` (`302`) to `/#appointment-hub`.
   - Remove `"pharmacy"` from `GET /api/public/info` and remove the Shiv Medical footer line from printable receipts.
   - Tighten HTML `Content-Security-Policy`: remove `https://cdn.tailwindcss.com` and add `object-src 'none'; form-action 'self'`.
   - Ensure HTTP `413 Payload Too Large` on oversized JSON bodies, `website_url` honeypot trap (`400`), and `BoundedSemaphore` (`503` + `Retry-After: 5`).
5. In `.env.example`, `.env.production.example`, and `README.md`: Remove `PHARMACIST_PASSWORD`, `LAB_TECH_PASSWORD`, and retired role/API docs; update active roles to `admin`, `doctor`, `receptionist`, `billing`, `nurse`.
6. In `security_audit.py`: Keep your existing `75/75` checks (updating any legacy pharmacy/lab tests to assert `410 Gone` / `401`) and append the 15 new adversarial checks (video anti-enumeration, IDOR/entropy, forged cookies, SQLi, mass assignment, CRLF/Host poisoning, malformed JSON, CSP, CSRF, encoded traversal, `/api/public/info` zero-pharmacy guard).
7. Verify locally before merging:
   - `python preflight.py`
   - `python migrations.py`
   - `python db_optimize.py`
   - `python security_audit.py`
   - `python traffic_sim.py`
