# DOMAIN_MODEL.md — Hospital Entities & SQLite Schema (`001`–`016`)

All schema definitions live in `migrations.py` (`001_initial_schema` through `016_durable_jobs_and_security_state`).

## 1. Active Staff Roles & Clinical Directory

- **Roles (`users.role`):**
  - `admin` — Full operational governance, user management, preflight/metrics, backups, billing/IPD/privacy administration.
  - `doctor` — Scoped strictly to own appointments (`doctor_username`), prescriptions, schedules/holidays, video rooms, attending IPD beds/admissions, and patient notifications.
  - `receptionist` — OPD queue check-in (`qr_token`), desk payment collection, appointment status coordination.
  - `nurse` — Scoped strictly to ward notifications & today's OPD queue roster (`/api/nurse/notifications`, IPD bed status updates; blocked from admin/billing/clinical discharge).
  - `billing` *(seeded account username: `billing_desk`)* — Hospital invoices, desk collections, refunds, monthly IST accounting summary, and formula-safe CSV export.
  - `patient` — Self-registered patients viewing own appointments, prescriptions, receipts, DPDP consents, export, and privacy requests.
  - **Retired Roles (`active = 0` in `015`):** `pharmacist`, `lab_tech` (login blocked `401`).

- **Seeded Consultant Directory (`doctors` & `DEPARTMENT_TO_DOCTOR`):**
  - `dr_rohan` — **Dr. Rohan Patil**, Orthopaedics (`MBBS, MD, D.Ortho, DNB (Ortho)`), Reg `2008/10/3539`, 15-min slots
  - `dr_rahul` — **Dr. Rahul Patil**, Obstetrics & Gynaecology (`MBBS, DGO, DNB (Obs & Gyn)`), Reg `2022/12/9582`, 15-min slots
  - `dr_manjusha` — **Dr. Manjusha Patil**, Dental Surgery (`BDS`), Reg `A-29811`, 20-min slots
  - `dr_snehal` — **Dr. Snehal Patil**, General Medicine (`MBBS`), Reg `A-2018/03/0645`, 15-min slots

## 2. Database Tables Summary

| Domain | Tables | Notes |
| :--- | :--- | :--- |
| **Auth & Security** | `users`, `password_reset_tokens`, `revoked_tokens`, `recovery_rate_limits`, `audit_logs` | `scrypt` password hashes, `session_epoch`, `totp_secret`/`totp_enabled`/`totp_last_step`, `active`, `email`/`phone`; SHA-256 single-use 10-min reset OTPs; hashed `sig_hash` logout revocations; keyed `bucket_key` persistent recovery cooldown/global limits. |
| **OPD Scheduling** | `departments`, `doctors`, `doctor_schedules`, `doctor_holidays`, `patients`, `appointments` | IST slot durations (`09:00`–`17:00`-class OPD windows), sequential `APT-YYYYMMDD-NNN` & `PAT-YYYYMMDD-NNN`, `qr_token`, `queue_token`, `consultation_type` (`in_person` / `video_call`), `video_room_active`. |
| **Billing & Payments** | `payments`, `payment_webhooks`, `invoices`, `refunds` | Online Razorpay orders/signatures + desk collections, webhook idempotency & `payment.failed` protection, synced `INV-*` invoices & `RFD-*` refunds (indexed on `appointment_id` and `created_at`). |
| **Clinical & IPD Ward** | `prescriptions`, `nurse_notifications`, `ipd_beds`, `ipd_admissions` | Doctor-authored prescriptions, ward roster alerts, atomic bed locking & attending-doctor admission/discharge records. |
| **Compliance & Ops** | `patient_consents`, `privacy_requests`, `notifications`, `background_jobs`, `schema_migrations` | DPDP Act consent logs & requests, SMS/WhatsApp dispatch logs synced from durable transactional outbox (`background_jobs` lifecycle `pending -> processing -> completed/dead` with `lease_owner`/`lease_until`), applied migration versions `001`–`016`. |
| **Retired / Historical (Read-Preserved Only)** | `pharmacy_inventory`, `pharmacy_bills`, `pharmacy_purchases`, `lab_tests`, `lab_test_catalog` | Retained untouched in SQLite for historical accounting integrity; public/API endpoints return `410 Gone`. |
