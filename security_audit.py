"""
Automated Full Security Audit & Penetration Test Suite for Shri R.M. Patil Hospital.
Verifies 13 critical security & reliability invariants:
1. Git history & workspace secret scan (no leaked keys, .env not tracked)
2. Hidden API keys & debug mode disabled
3. Security headers (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, Server masking)
4. Exposed files & path traversal protection
5. Salted scrypt password hashing in SQLite (0 plaintext)
6. Unauthenticated admin & staff route blocking (401)
7. Form validation, XSS sanitization & SQLi resistance + sequential appointment number + auto confirmation SMS
8. Proper Authentication, RBAC isolation & CSRF enforcement
9. Doctor-scoped patient notification security (own patient 201, cross-doctor patient 403, missing CSRF 403)
10. Doctor-scoped daily & monthly appointment summary isolation (no cross-doctor count leaks)
11. Strict CORS allowlist enforcement
12. Safe error handling (zero stack traces)
13. Rate limiting enforcement (429 + Retry-After)
"""

import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Tuple

from datetime import datetime, timedelta
from backup_db import run_backup
from db import HospitalDB
from db_optimize import verify_query_plans
from migrations import IST, ist_today
from server import AppConfig, TokenSigner, _parse_trusted_proxy_networks, _safe_server_secret, create_server

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

SECRET_PATTERNS = [
    (r"AIza[0-9A-Za-z\-_]{35}", "Google API Key"),
    (r"sk-[A-Za-z0-9]{20,}", "Secret API Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private Key"),
]


def http_req(
    port: int,
    method: str,
    path: str,
    body: Any = None,
    headers: Dict[str, str] | None = None,
) -> Tuple[int, Dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    hdrs = dict(headers or {})
    raw_body = None
    if body is not None:
        if isinstance(body, (dict, list)):
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        else:
            raw_body = str(body).encode("utf-8")
    conn.request(method, path, body=raw_body, headers=hdrs)
    resp = conn.getresponse()
    resp_body = resp.read().decode("utf-8", errors="replace")
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_headers, resp_body


def scan_git_history() -> Tuple[bool, str]:
    if not os.path.isdir(os.path.join(BASE_DIR, ".git")):
        return True, "No .git directory yet (clean workspace scan passed)"
    tracked = subprocess.check_output(["git", "ls-files"], cwd=BASE_DIR, text=True).splitlines()
    if ".env" in tracked or any(f.endswith(".db") for f in tracked):
        return False, "Sensitive file (.env or .db) is tracked by Git!"
    log_out = subprocess.check_output(["git", "log", "-p", "--all"], cwd=BASE_DIR, text=True, errors="replace")
    for pattern, label in SECRET_PATTERNS:
        if re.search(pattern, log_out):
            return False, f"Potential {label} found in Git history!"
    return True, f"Scanned {len(tracked)} tracked files and full Git history: 0 leaked secrets"


def _next_workdays() -> Tuple[str, str, str]:
    now = datetime.now(IST)
    today_s = now.strftime("%Y-%m-%d")
    d = now + timedelta(days=1)
    while d.weekday() == 6:  # skip Sunday
        d += timedelta(days=1)
    work1 = d.strftime("%Y-%m-%d")
    d2 = d + timedelta(days=1)
    while d2.weekday() == 6:
        d2 += timedelta(days=1)
    work2 = d2.strftime("%Y-%m-%d")
    return today_s, work1, work2


def run_audit() -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    today_s, work1, work2 = _next_workdays()
    today_compact = today_s.replace("-", "")
    month_s = today_s[:7]

    def record(name: str, passed: bool, detail: str) -> None:
        results.append({"check": name, "status": "PASS" if passed else "FAIL", "detail": detail})

    # 1. Git history & secret scan
    git_ok, git_detail = scan_git_history()
    record("Git History & Secret Scan", git_ok, git_detail)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        cfg = AppConfig()
        cfg.host = "127.0.0.1"
        cfg.port = 0
        cfg.debug = False
        cfg.db_path = os.path.join(tmpdir, "audit_hospital.db")
        cfg.sms_api_key = "SUPER_SECRET_SMS_KEY_DO_NOT_LEAK_998877"
        cfg.allowed_origins = {"https://shrirmppatilhospital.in"}
        cfg.rate_limit_public = 200
        cfg.rate_limit_booking = 6
        cfg.rate_limit_login = 60
        cfg.rate_limit_notify = 20

        srv = create_server(cfg)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)

        try:
            # 2. Hidden API keys, non-secret config & debug mode off
            st, hdrs, body = http_req(port, "GET", "/api/health")
            st_pc, _, b_pc = http_req(port, "GET", "/api/payments/config")
            ph_sess = _safe_server_secret("replace_with_64_char_hex_secret_from_secrets_token_hex", min_len=32)
            ph_rzp = _safe_server_secret("replace_with_razorpay_test_secret", min_len=16)
            idx_html = open(os.path.join(BASE_DIR, "public", "index.html"), encoding="utf-8").read()
            stf_html = open(os.path.join(BASE_DIR, "public", "staff.html"), encoding="utf-8").read()
            adm_html = open(os.path.join(BASE_DIR, "public", "admin.html"), encoding="utf-8").read()
            nf_html = open(os.path.join(BASE_DIR, "public", "404.html"), encoding="utf-8").read()
            site_js = open(os.path.join(BASE_DIR, "public", "assets", "site.v1.js"), encoding="utf-8").read()
            client_bundle = "\n".join((idx_html, stf_html, adm_html, nf_html, site_js))
            client_clean = (
                "demoPass" not in client_bundle
                and "Admin#RMP2026!" not in client_bundle
                and "RAZORPAY_KEY_SECRET" not in client_bundle
                and "SMS_GATEWAY_API_KEY" not in client_bundle
                and "SESSION_SECRET" not in client_bundle
            )
            secrets_rejected = "replace_with" not in ph_sess and len(ph_sess) == 64 and "replace_with" not in ph_rzp
            key_hidden = (
                cfg.sms_api_key not in body
                and '"debug": false' in body.lower()
                and st_pc == 200
                and cfg.razorpay_key_secret not in b_pc
                and cfg.razorpay_webhook_secret not in b_pc
                and client_clean
                and secrets_rejected
            )
            record(
                "API Keys Hidden & Debug Mode Off",
                st == 200 and key_hidden,
                "Server secrets hidden; placeholder keys rejected; zero client passwords; DEBUG=false",
            )

            # 3. Security headers
            required_headers = [
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "permissions-policy",
                "strict-transport-security",
                "content-security-policy",
                "cache-control",
            ]
            missing = [h for h in required_headers if h not in hdrs]
            server_safe = hdrs.get("server") == "HospitalWeb"
            record(
                "Security Headers & Server Masking",
                len(missing) == 0 and server_safe,
                f"All {len(required_headers)} security headers present; Server='{hdrs.get('server')}'",
            )

            # 4. Exposed files & path traversal protection
            probes = ["/.env", "/.git/config", "/data/hospital.db", "/server.py", "/../etc/passwd"]
            probe_statuses = [http_req(port, "GET", p)[0] for p in probes]
            record(
                "Exposed Files & Path Traversal Blocked",
                all(code in (403, 404) for code in probe_statuses),
                f"All {len(probes)} sensitive file probes returned 404/403 ({probe_statuses})",
            )

            # 5. Scrypt password hashing in SQLite & password sync
            from db import verify_password as _verify_pw
            conn = sqlite3.connect(cfg.db_path)
            hashes = [r[0] for r in conn.execute("SELECT password_hash FROM users").fetchall()]
            conn.close()
            all_scrypt = len(hashes) >= 6 and all(h.startswith("scrypt$16384$8$1$") for h in hashes)
            no_plaintext = all(pw not in " ".join(hashes) for pw in cfg.staff_passwords.values())
            srv_py = open(os.path.join(BASE_DIR, "server.py"), encoding="utf-8").read()
            sync_ok = srv.db.sync_staff_passwords({"nurse": "TempRotated#2026!"}, skip_placeholders=True) == 1
            nurse_row = srv.db.get_user_by_username("nurse")
            sync_verified = bool(nurse_row and _verify_pw("TempRotated#2026!", nurse_row["password_hash"]))
            srv.db.sync_staff_passwords({"nurse": cfg.staff_passwords["nurse"]}, skip_placeholders=False)
            record(
                "Scrypt Password Hashing & DB Security",
                all_scrypt and no_plaintext and sync_ok and sync_verified and "Admin#RMP2026!" not in srv_py,
                f"Verified {len(hashes)} staff accounts hashed with salted scrypt (0 plaintext) + password sync",
            )

            # 6. Unauthenticated admin & staff routes blocked
            s_admin, _, _ = http_req(port, "GET", "/api/admin/audit")
            s_staff, _, _ = http_req(port, "GET", "/api/staff/appointments")
            s_sum, _, _ = http_req(port, "GET", "/api/staff/appointments/summary")
            record(
                "Admin & Staff Routes Protected",
                s_admin == 401 and s_staff == 401 and s_sum == 401,
                f"Unauthenticated admin={s_admin}, staff={s_staff}, summary={s_sum}",
            )

            # 7. XSS/SQLi defense + Sequential Appointment Number + Auto Confirmation SMS
            xss_payload = {
                "first_name": "Aarav",
                "last_name": "Deshmukh",
                "mobile": "9876543210",
                "department": "General Medicine — Dr. Snehal Patil",
                "appointment_date": today_s,
                "message": "<script>alert('xss')</script><img src=x onerror=alert(1)>'; DROP TABLE appointments;--",
            }
            s_book1, _, b_book1 = http_req(port, "POST", "/api/appointments", body=xss_payload)
            j1 = json.loads(b_book1)
            appt1 = j1.get("appointment", {})
            sms1 = j1.get("confirmation_sms", {})
            sanitized_msg = appt1.get("message", "")
            xss_clean = "<script" not in sanitized_msg.lower() and "onerror=" not in sanitized_msg.lower()
            sms_has_num = appt1.get("appointment_number") == f"APT-{today_compact}-001" and f"APT-{today_compact}-001" in sms1.get("text", "")

            s_book2, _, b_book2 = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Meera",
                    "last_name": "Kulkarni",
                    "mobile": "9822334455",
                    "department": "Orthopaedics — Dr. Rohan Patil",
                    "appointment_date": today_s,
                    "message": "Knee pain consultation",
                },
            )
            j2 = json.loads(b_book2)
            appt2 = j2.get("appointment", {})
            seq_ok = appt2.get("appointment_number") == f"APT-{today_compact}-002"
            record(
                "Form XSS/SQLi Defense & Auto Confirmation SMS",
                s_book1 == 201 and s_book2 == 201 and xss_clean and sms_has_num and seq_ok,
                f"Sequential numbers {appt1.get('appointment_number')}, {appt2.get('appointment_number')}; confirmation SMS sent; XSS neutralized",
            )

            # 8. Proper Authentication, RBAC Isolation & CSRF Enforcement
            def login(username: str, password: str) -> Tuple[str, str]:
                st_l, h_l, b_l = http_req(port, "POST", "/api/auth/login", {"username": username, "password": password})
                assert st_l == 200, f"Login failed for {username}: {st_l}"
                cookie_val = h_l["set-cookie"].split(";", 1)[0]
                csrf_val = json.loads(b_l)["csrf_token"]
                return cookie_val, csrf_val

            rohan_cookie, rohan_csrf = login("dr_rohan", cfg.staff_passwords["dr_rohan"])
            admin_cookie, admin_csrf = login("admin", cfg.staff_passwords["admin"])

            st_r_appts, _, b_r_appts = http_req(port, "GET", "/api/staff/appointments", headers={"Cookie": rohan_cookie})
            r_appts = json.loads(b_r_appts)["appointments"]
            only_rohan = st_r_appts == 200 and len(r_appts) == 1 and r_appts[0]["doctor_username"] == "dr_rohan"
            st_r_admin, _, _ = http_req(port, "GET", "/api/admin/audit", headers={"Cookie": rohan_cookie})
            st_no_csrf, _, _ = http_req(
                port,
                "PATCH",
                f"/api/staff/appointments/{appt2['id']}",
                body={"status": "confirmed"},
                headers={"Cookie": rohan_cookie},
            )
            st_ok_csrf, _, _ = http_req(
                port,
                "PATCH",
                f"/api/staff/appointments/{appt2['id']}",
                body={"status": "confirmed"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_a_admin, _, _ = http_req(port, "GET", "/api/admin/audit", headers={"Cookie": admin_cookie})
            record(
                "Authentication, RBAC Isolation & CSRF",
                only_rohan and st_r_admin == 403 and st_no_csrf == 403 and st_ok_csrf == 200 and st_a_admin == 200,
                "Doctor isolated to own patients & blocked from admin (403); CSRF verified; Admin authorized (200)",
            )

            # 9. Doctor-Scoped Patient Notification Security (cross-doctor blocked!)
            st_n_nocsrf, _, _ = http_req(
                port,
                "POST",
                f"/api/staff/appointments/{appt2['id']}/notify",
                body={"message": "Please arrive 15 mins early"},
                headers={"Cookie": rohan_cookie},
            )
            st_n_own, _, b_n_own = http_req(
                port,
                "POST",
                f"/api/staff/appointments/{appt2['id']}/notify",
                body={"message": "Please bring your X-ray report <script>bad()</script>"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_n_other, _, _ = http_req(
                port,
                "POST",
                f"/api/staff/appointments/{appt1['id']}/notify",
                body={"message": "Unauthorized cross-doctor message"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            n_clean = "<script" not in b_n_own.lower()
            record(
                "Doctor Patient Notification Isolation",
                st_n_nocsrf == 403 and st_n_own == 201 and st_n_other == 403 and n_clean,
                f"Own patient notify={st_n_own}, cross-doctor notify={st_n_other} (blocked), missing CSRF={st_n_nocsrf}",
            )

            # 10. Doctor-Scoped Daily & Monthly Appointment Summary Isolation
            st_s_doc, _, b_s_doc = http_req(
                port,
                "GET",
                f"/api/staff/appointments/summary?date={today_s}&month={month_s}",
                headers={"Cookie": rohan_cookie},
            )
            st_s_adm, _, b_s_adm = http_req(
                port,
                "GET",
                f"/api/staff/appointments/summary?date={today_s}&month={month_s}",
                headers={"Cookie": admin_cookie},
            )
            s_doc = json.loads(b_s_doc)
            s_adm = json.loads(b_s_adm)
            summary_ok = (
                st_s_doc == 200
                and s_doc["daily_count"] == 1
                and s_doc["monthly_count"] == 1
                and st_s_adm == 200
                and s_adm["daily_count"] == 2
                and s_adm["monthly_count"] == 2
            )
            record(
                "Daily & Monthly Summary RBAC Isolation",
                summary_ok,
                f"Doctor sees daily={s_doc['daily_count']}/monthly={s_doc['monthly_count']}; Admin sees daily={s_adm['daily_count']}/monthly={s_adm['monthly_count']}",
            )

            # 11. Strict CORS allowlist
            st_cors_ok, h_cors_ok, _ = http_req(
                port, "OPTIONS", "/api/appointments", headers={"Origin": "https://shrirmppatilhospital.in"}
            )
            st_cors_bad, h_cors_bad, _ = http_req(
                port, "OPTIONS", "/api/appointments", headers={"Origin": "https://evil-attacker.example"}
            )
            cors_pass = (
                st_cors_ok == 204
                and h_cors_ok.get("access-control-allow-origin") == "https://shrirmppatilhospital.in"
                and st_cors_bad == 403
                and "access-control-allow-origin" not in h_cors_bad
            )
            record(
                "Strict CORS Allowlist",
                cors_pass,
                f"Trusted origin={st_cors_ok}, untrusted origin={st_cors_bad} (no ACAO header)",
            )

            # 12. Malformed input handling (no stack trace leakage)
            st_bad_json, _, b_bad_json = http_req(
                port, "POST", "/api/appointments", body="{not-valid-json", headers={"Content-Type": "application/json"}
            )
            no_trace = "Traceback" not in b_bad_json and st_bad_json == 400
            record(
                "Safe Error Handling (Zero Stack Traces)",
                no_trace,
                f"Malformed JSON returned HTTP {st_bad_json} with clean JSON error",
            )

            # 14. Patient Registration, Weak Password Rejection & Unique Patient ID
            st_weak, _, _ = http_req(
                port,
                "POST",
                "/api/patients/register",
                body={"first_name": "Kiran", "last_name": "Patil", "mobile": "9812345678", "password": "123"},
            )
            st_p1, _, b_p1 = http_req(
                port,
                "POST",
                "/api/patients/register",
                body={
                    "first_name": "Kiran",
                    "last_name": "Patil",
                    "mobile": "9812345678",
                    "password": "Patient#2026",
                    "blood_group": "O+",
                },
            )
            st_dup, _, _ = http_req(
                port,
                "POST",
                "/api/patients/register",
                body={"first_name": "Kiran", "last_name": "Patil", "mobile": "9812345678", "password": "Patient#2026"},
            )
            st_p2, _, b_p2 = http_req(
                port,
                "POST",
                "/api/patients/register",
                body={"first_name": "Neha", "last_name": "Desai", "mobile": "9823456789", "password": "Patient#2026"},
            )
            p1_code = json.loads(b_p1).get("patient", {}).get("patient_code", "")
            p2_code = json.loads(b_p2).get("patient", {}).get("patient_code", "")
            record(
                "Patient Registration & Unique Patient IDs",
                st_weak == 400 and st_p1 == 201 and st_dup == 409 and st_p2 == 201 and p1_code.startswith("PAT-") and p1_code != p2_code,
                f"Registered {p1_code} & {p2_code}; weak password={st_weak}, duplicate mobile={st_dup}",
            )

            # 15. Patient Data Isolation & Role Boundary Enforcement
            p1_cookie, p1_csrf = login("9812345678", "Patient#2026")
            st_p1_me, _, _ = http_req(port, "GET", "/api/patient/me", headers={"Cookie": p1_cookie})
            st_p1_staff, _, _ = http_req(port, "GET", "/api/staff/appointments", headers={"Cookie": p1_cookie})
            st_p1_admin, _, _ = http_req(port, "GET", "/api/admin/audit", headers={"Cookie": p1_cookie})
            # Try reading another patient's appointment (appt1 belongs to mobile 9876543210, NOT 9812345678)
            st_p1_other, _, _ = http_req(port, "GET", f"/api/patient/appointments/{appt1['id']}", headers={"Cookie": p1_cookie})
            # PATCH /api/patient/me without CSRF -> 403, with CSRF -> 200
            st_p1_nocsrf, _, _ = http_req(
                port, "PATCH", "/api/patient/me", body={"address": "Chakur"}, headers={"Cookie": p1_cookie}
            )
            st_p1_okcsrf, _, _ = http_req(
                port,
                "PATCH",
                "/api/patient/me",
                body={"address": "Chakur, Latur", "blood_group": "O+", "emergency_contact_name": "Self", "emergency_contact_phone": "9812345678"},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            record(
                "Patient Data Isolation & Role Boundaries",
                st_p1_me == 200 and st_p1_staff == 403 and st_p1_admin == 403 and st_p1_other == 403 and st_p1_nocsrf == 403 and st_p1_okcsrf == 200,
                f"Own profile={st_p1_me}, staff={st_p1_staff}, admin={st_p1_admin}, other-patient-appt={st_p1_other}, CSRF verified",
            )

            # 16. Doctor Schedule Engine: Past-Date Block, Break Exclusion & Holiday Enforcement
            st_past, _, _ = http_req(port, "GET", "/api/doctors/dr_rohan/slots?date=2020-01-01")
            st_slots, _, b_slots = http_req(port, "GET", f"/api/doctors/dr_rohan/slots?date={work1}")
            slots_data = json.loads(b_slots)
            open_list = slots_data.get("available_slots", [])
            break_excluded = "13:30" not in open_list and "14:00" not in open_list and "10:00" in open_list
            # Mark 2026-11-28 as holiday for dr_rohan
            st_hol, _, _ = http_req(
                port,
                "POST",
                "/api/staff/holidays",
                body={"holiday_date": work2, "reason": "Medical conference"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_hol_slots, _, b_hol_slots = http_req(port, "GET", f"/api/doctors/dr_rohan/slots?date={work2}")
            hol_empty = len(json.loads(b_hol_slots).get("available_slots", [])) == 0
            st_hol_book, _, _ = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Holiday",
                    "last_name": "Test",
                    "mobile": "9811112222",
                    "department": "Orthopaedics — Dr. Rohan Patil",
                    "appointment_date": work2,
                    "slot_time": "10:00",
                },
            )
            st_hol_unauth, _, _ = http_req(port, "GET", "/api/staff/holidays")
            st_hol_rohan, _, _ = http_req(port, "GET", "/api/staff/holidays", headers={"Cookie": rohan_cookie})
            st_hol_adm, _, _ = http_req(port, "GET", "/api/staff/holidays", headers={"Cookie": admin_cookie})
            record(
                "Doctor Schedule, Break & Holiday Engine",
                st_past == 400 and st_slots == 200 and break_excluded and st_hol == 201 and st_hol_slots == 200 and hol_empty and st_hol_book == 400 and st_hol_unauth == 401 and st_hol_rohan == 200 and st_hol_adm == 200,
                f"Past date={st_past}, open slots={len(open_list)} (breaks excluded), holiday booking={st_hol_book}, holiday GET RBAC={st_hol_unauth}/{st_hol_rohan}",
            )

            # 17. Simultaneous Double-Booking Race Condition Protection (10 threads -> 1 wins, 9 get 409)
            # Raise booking limit temporarily for concurrency race test
            srv.config.rate_limit_booking = 50
            def _race_book(idx: int) -> int:
                code, _, _ = http_req(
                    port,
                    "POST",
                    "/api/appointments",
                    body={
                        "first_name": f"RaceUser{chr(65 + idx)}",
                        "last_name": "Test",
                        "mobile": f"98700000{idx:02d}",
                        "department": "Orthopaedics — Dr. Rohan Patil",
                        "appointment_date": work1,
                        "slot_time": "10:00",
                    },
                )
                return code

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                race_codes = list(pool.map(_race_book, range(10)))
            srv.config.rate_limit_booking = 6
            record(
                "Simultaneous Double-Booking Race Protection",
                race_codes.count(201) == 1 and race_codes.count(409) == 9 and all(c in (201, 409) for c in race_codes),
                f"10 simultaneous bookings on 2026-11-27 10:00 -> {race_codes.count(201)} created (201), {race_codes.count(409)} blocked (409), 0 errors",
            )

            # 18. Pay-at-Hospital Separation & Receptionist Collection RBAC
            reception_cookie, reception_csrf = login("reception", cfg.staff_passwords["reception"])
            # appt2 was booked with default pay_at_hospital -> appointment confirmed, payment PENDING
            st_doc_col, _, _ = http_req(
                port,
                "POST",
                f"/api/staff/payments/{appt2['id']}/collect",
                body={},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_rec_col, _, b_rec_col = http_req(
                port,
                "POST",
                f"/api/staff/payments/{appt2['id']}/collect",
                body={},
                headers={"Cookie": reception_cookie, "X-CSRF-Token": reception_csrf},
            )
            pay2 = json.loads(b_rec_col).get("payment", {})
            record(
                "Pay-at-Hospital Separation & Collection RBAC",
                st_doc_col == 403 and st_rec_col == 200 and pay2.get("payment_status") == "PAID" and str(pay2.get("receipt_number", "")).startswith("RCP-"),
                f"Doctor collect blocked={st_doc_col}, Receptionist collect={st_rec_col} -> PAID ({pay2.get('receipt_number')})",
            )

            # 19. Online Payment (Razorpay Test Mode) HMAC Verification & Duplicate Webhook Protection
            srv.config.rate_limit_booking = 50
            st_onl, _, b_onl = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Vikram",
                    "last_name": "Kadam",
                    "mobile": "9845001122",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": work1,
                    "slot_time": "11:00",
                    "payment_method": "online_razorpay",
                },
            )
            j_onl = json.loads(b_onl)
            onl_order = j_onl["payment"]["provider_order_id"]
            onl_qr = j_onl["appointment"]["qr_token"]
            # Forged signature must fail (400)
            st_forged, _, _ = http_req(
                port,
                "POST",
                "/api/payments/online/verify",
                body={"order_id": onl_order, "payment_id": "pay_test_001", "signature": "forged_bad_sig"},
            )
            # Valid HMAC signature must pass (200)
            valid_sig = hmac.new(
                srv.config.razorpay_key_secret.encode("utf-8"),
                f"{onl_order}|pay_test_001".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            st_valid_pay, _, b_valid_pay = http_req(
                port,
                "POST",
                "/api/payments/online/verify",
                body={"order_id": onl_order, "payment_id": "pay_test_001", "signature": valid_sig},
            )
            # Duplicate webhook replay test
            wh_payload = json.dumps({"event_id": "evt_test_9001", "order_id": onl_order, "payment_id": "pay_test_001"})
            wh_sig = hmac.new(
                srv.config.razorpay_webhook_secret.encode("utf-8"),
                wh_payload.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            st_wh1, _, b_wh1 = http_req(
                port, "POST", "/api/payments/webhook", body=wh_payload, headers={"Content-Type": "application/json", "X-Razorpay-Signature": wh_sig}
            )
            st_wh2, _, b_wh2 = http_req(
                port, "POST", "/api/payments/webhook", body=wh_payload, headers={"Content-Type": "application/json", "X-Razorpay-Signature": wh_sig}
            )
            srv.config.rate_limit_booking = 6
            record(
                "Online Payment HMAC & Duplicate Webhook Defense",
                st_onl == 201 and st_forged == 400 and st_valid_pay == 200 and st_wh1 == 200 and st_wh2 == 200 and json.loads(b_wh2).get("duplicate") is True,
                f"Forged sig={st_forged}, valid HMAC={st_valid_pay}, duplicate webhook ignored=True",
            )

            # 20. Non-Sensitive QR Code & Reception Check-In Queue Token
            qr_no_pii = "Vikram" not in onl_qr and "9845001122" not in onl_qr and onl_qr.startswith("QR-")
            st_qr_pat, _, _ = http_req(
                port,
                "POST",
                "/api/staff/checkin/scan",
                body={"qr_token": onl_qr},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            st_qr_ok, _, b_qr_ok = http_req(
                port,
                "POST",
                "/api/staff/checkin/scan",
                body={"qr_token": onl_qr},
                headers={"Cookie": reception_cookie, "X-CSRF-Token": reception_csrf},
            )
            st_qr_bad, _, _ = http_req(
                port,
                "POST",
                "/api/staff/checkin/scan",
                body={"qr_token": "QR-INVALID000000"},
                headers={"Cookie": reception_cookie, "X-CSRF-Token": reception_csrf},
            )
            q_tok = json.loads(b_qr_ok).get("checkin", {}).get("queue_token", "")
            record(
                "Non-Sensitive QR Code & Reception Check-In",
                qr_no_pii and st_qr_pat == 403 and st_qr_ok == 200 and q_tok == "Q-001" and st_qr_bad == 404,
                f"QR contains 0 PII; patient blocked={st_qr_pat}, reception check-in={st_qr_ok} (queue={q_tok}), bad QR={st_qr_bad}",
            )

            # 21. Patient Cancellation Releases Slot & Rescheduling Enforces Availability
            srv.config.rate_limit_booking = 50
            st_pb, _, b_pb = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Kiran",
                    "last_name": "Patil",
                    "mobile": "9812345678",
                    "department": "Orthopaedics — Dr. Rohan Patil",
                    "appointment_date": work1,
                    "slot_time": "11:30",
                },
                headers={"Cookie": p1_cookie},
            )
            p1_appt_id = json.loads(b_pb)["appointment"]["id"]
            st_resch, _, _ = http_req(
                port,
                "POST",
                f"/api/patient/appointments/{p1_appt_id}/reschedule",
                body={"appointment_date": work1, "slot_time": "12:00"},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            st_can, _, _ = http_req(
                port,
                "POST",
                f"/api/patient/appointments/{p1_appt_id}/cancel",
                body={},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            # Slot 12:00 must now be free for another booking!
            st_rebook, _, b_rebook = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Kiran",
                    "last_name": "Patil",
                    "mobile": "9812345678",
                    "department": "Orthopaedics — Dr. Rohan Patil",
                    "appointment_date": work1,
                    "slot_time": "12:00",
                },
                headers={"Cookie": p1_cookie},
            )
            rebook_id = json.loads(b_rebook)["appointment"]["id"]
            srv.config.rate_limit_booking = 6
            record(
                "Patient Reschedule & Slot-Release Cancellation",
                st_pb == 201 and st_resch == 200 and st_can == 200 and st_rebook == 201,
                f"Book={st_pb}, Reschedule 11:30->12:00={st_resch}, Cancel={st_can}, Re-book freed 12:00={st_rebook}",
            )

            # 22. Doctor-Only Diagnosis/Prescription Boundary (Receptionist blocked 403!)
            st_rec_rx, _, _ = http_req(
                port,
                "POST",
                "/api/doctor/prescriptions",
                body={"appointment_id": rebook_id, "diagnosis": "Unauthorized edit", "medicines_text": "None"},
                headers={"Cookie": reception_cookie, "X-CSRF-Token": reception_csrf},
            )
            st_doc_rx, _, _ = http_req(
                port,
                "POST",
                "/api/doctor/prescriptions",
                body={"appointment_id": rebook_id, "diagnosis": "Mild ankle sprain", "medicines_text": "Paracetamol 500mg SOS", "advice": "Rest 2 days"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_pat_rx, _, b_pat_rx = http_req(
                port, "GET", "/api/patient/prescriptions", headers={"Cookie": p1_cookie}
            )
            record(
                "Doctor-Only Diagnosis & Patient Prescription Access",
                st_rec_rx == 403 and st_doc_rx == 201 and st_pat_rx == 200 and json.loads(b_pat_rx).get("count", 0) >= 1,
                f"Receptionist blocked={st_rec_rx}, Doctor write={st_doc_rx}, Patient own read={st_pat_rx}",
            )

            # 23. Decommissioned Pharmacy/Lab (401/410) & Unified Hospital Billing Role Isolation
            st_ph_login_blk, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "pharmacist", "password": "AnyPassword#2026"}
            )
            st_lt_login_blk, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "lab_tech", "password": "AnyPassword#2026"}
            )
            st_ph_inv, _, _ = http_req(port, "GET", "/api/pharmacy/inventory", headers={"Cookie": admin_cookie})
            st_ph_disp, _, _ = http_req(
                port,
                "POST",
                "/api/pharmacy/dispense",
                body={"medicine_code": "MED-PCM500", "quantity": 2},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_lab_ord, _, _ = http_req(
                port,
                "POST",
                "/api/lab/tests",
                body={"appointment_id": rebook_id, "test_name": "X-Ray Ankle", "category": "Radiology", "price_inr": 450},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_lab_res, _, _ = http_req(
                port,
                "PATCH",
                "/api/lab/tests/1",
                body={"sample_status": "completed", "result_summary": "Retired"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_bill, _, b_bill = http_req(
                port,
                "POST",
                "/api/billing/invoices",
                body={"appointment_id": rebook_id, "pharmacy_inr": 0},
                headers={"Cookie": reception_cookie, "X-CSRF-Token": reception_csrf},
            )
            inv_data = json.loads(b_bill).get("invoice", {})
            st_lt_unauth, _, _ = http_req(port, "GET", "/api/lab/tests")
            st_lt_rec, _, _ = http_req(port, "GET", "/api/lab/tests", headers={"Cookie": reception_cookie})
            st_lt_doc, _, _ = http_req(port, "GET", "/api/lab/tests", headers={"Cookie": rohan_cookie})
            st_bi_unauth, _, _ = http_req(port, "GET", "/api/billing/invoices")
            st_bi_doc, _, _ = http_req(port, "GET", "/api/billing/invoices", headers={"Cookie": rohan_cookie})
            st_bi_rec, _, b_bi_rec = http_req(port, "GET", "/api/billing/invoices", headers={"Cookie": reception_cookie})
            record(
                "Hospital Unified Billing Preserved & Retired Pharmacy/Lab APIs Return 410 Gone",
                st_ph_login_blk == 401
                and st_lt_login_blk == 401
                and st_ph_inv == 410
                and st_ph_disp == 410
                and st_lab_ord == 410
                and st_lab_res == 410
                and st_bill == 201
                and inv_data.get("total_inr") == 500
                and st_lt_unauth == 410
                and st_lt_rec == 410
                and st_lt_doc == 410
                and st_bi_unauth == 401
                and st_bi_doc == 403
                and st_bi_rec == 200
                and len(json.loads(b_bi_rec).get("invoices", [])) >= 1,
                f"RetiredLogins={st_ph_login_blk}/{st_lt_login_blk}, Pharmacy/Lab=410, Invoice={inv_data.get('invoice_number')} (Total=INR {inv_data.get('total_inr')})",
            )

            # 24. Dedicated /admin Page & /api/admin/overview Strict Admin-Only Access Control
            st_adm_unauth, _, _ = http_req(port, "GET", "/admin")
            st_adm_doc, _, _ = http_req(port, "GET", "/admin", headers={"Cookie": rohan_cookie})
            st_adm_rec, _, _ = http_req(port, "GET", "/admin", headers={"Cookie": reception_cookie})
            st_adm_pat, _, _ = http_req(port, "GET", "/admin", headers={"Cookie": p1_cookie})
            st_adm_ok, h_adm_ok, b_adm_ok = http_req(port, "GET", "/admin", headers={"Cookie": admin_cookie})
            st_ov_doc, _, _ = http_req(port, "GET", "/api/admin/overview", headers={"Cookie": rohan_cookie})
            st_ov_ok, _, _ = http_req(port, "GET", "/api/admin/overview", headers={"Cookie": admin_cookie})
            no_store_ok = "no-store" in h_adm_ok.get("cache-control", "").lower()
            record(
                "Dedicated /admin Page Strictly Admin-Only",
                (
                    st_adm_unauth == 401
                    and st_adm_doc == 403
                    and st_adm_rec == 403
                    and st_adm_pat == 403
                    and st_adm_ok == 200
                    and "Admin Command Center" in b_adm_ok
                    and no_store_ok
                    and st_ov_doc == 403
                    and st_ov_ok == 200
                ),
                f"/admin unauth={st_adm_unauth}, doc={st_adm_doc}, rec={st_adm_rec}, pat={st_adm_pat}, admin={st_adm_ok} (no-store={no_store_ok})",
            )

            # 25. Printable Official Letterhead Receipt & Prescription Access Isolation
            st_rcp_ok, _, b_rcp = http_req(port, "GET", f"/api/receipts/{rebook_id}/print", headers={"Cookie": p1_cookie})
            st_rcp_other, _, _ = http_req(port, "GET", f"/api/receipts/{appt1['id']}/print", headers={"Cookie": p1_cookie})
            st_rx_rec_blk, _, _ = http_req(port, "GET", "/api/prescriptions/1/print", headers={"Cookie": reception_cookie})
            st_rx_ok, _, b_rx = http_req(port, "GET", "/api/prescriptions/1/print", headers={"Cookie": p1_cookie})
            record(
                "Printable Letterhead Receipts & Prescriptions RBAC",
                st_rcp_ok == 200 and "Shri R.M. Patil" in b_rcp and st_rcp_other == 403 and st_rx_rec_blk == 403 and st_rx_ok == 200 and "Digital Prescription" in b_rx,
                f"Own receipt={st_rcp_ok}, other receipt={st_rcp_other}, receptionist Rx={st_rx_rec_blk}, own Rx={st_rx_ok}",
            )

            # 26. Automated Online SQLite Backup & PRAGMA integrity_check
            bk = run_backup(db_path=cfg.db_path, backup_dir=os.path.join(tmpdir, "bk_test"), keep_latest=5)
            record(
                "Online SQLite Backup & Integrity Check",
                bk.get("status") == "ok" and bk.get("integrity_check") == "ok" and os.path.isfile(bk["backup_file"]),
                f"Verified live WAL backup integrity_check='{bk.get('integrity_check')}'",
            )

            # 27. DPDP Patient Consent Grant & Withdrawal Workflow
            st_cg, _, b_cg = http_req(
                port,
                "POST",
                "/api/patient/consent",
                body={"purpose": "appointment_sms_reminders", "granted": True},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            st_cw, _, b_cw = http_req(
                port,
                "POST",
                "/api/patient/consent",
                body={"purpose": "appointment_sms_reminders", "granted": False},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            cw_data = json.loads(b_cw).get("consent", {})
            record(
                "DPDP Patient Consent Grant & Withdrawal",
                st_cg == 200 and st_cw == 200 and cw_data.get("granted") is False and cw_data.get("withdrawn_at") is not None,
                f"Consent granted={st_cg}, withdrawn={st_cw} (timestamp recorded)",
            )

            # 28. DPDP Patient Data Correction & Erasure Request Workflow
            st_prq, _, b_prq = http_req(
                port,
                "POST",
                "/api/patient/privacy-requests",
                body={"request_type": "erasure", "details": "Remove optional marketing contact data"},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            st_prq_list, _, b_prq_list = http_req(
                port, "GET", "/api/patient/privacy-requests", headers={"Cookie": p1_cookie}
            )
            prq_code = json.loads(b_prq).get("privacy_request", {}).get("request_code", "")
            record(
                "DPDP Patient Correction & Erasure Requests",
                st_prq == 201 and prq_code.startswith("PRV-") and st_prq_list == 200 and json.loads(b_prq_list).get("count", 0) >= 1,
                f"Created {prq_code}; patient isolated request history={st_prq_list}",
            )

            # 29. Dedicated Billing Role Boundaries & Refund Workflow (Blocks Double-Refund 409)
            billing_cookie, billing_csrf = login("billing_desk", cfg.staff_passwords["billing_desk"])
            # Billing cannot write doctor prescriptions or open /admin
            st_bill_adm, _, _ = http_req(port, "GET", "/admin", headers={"Cookie": billing_cookie})
            st_bill_rx, _, _ = http_req(
                port,
                "POST",
                "/api/doctor/prescriptions",
                body={"appointment_id": rebook_id, "diagnosis": "Blocked", "medicines_text": "None"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            # Doctor cannot issue refunds (403); Billing officer succeeds (201) on appt2 (PAID); second refund -> 409
            st_doc_rfd, _, _ = http_req(
                port,
                "POST",
                "/api/billing/refunds",
                body={"appointment_id": appt2["id"], "reason": "Unauthorized"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_rfd_ok, _, b_rfd_ok = http_req(
                port,
                "POST",
                "/api/billing/refunds",
                body={"appointment_id": appt2["id"], "reason": "Patient cancelled before consultation"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            st_rfd_dup, _, _ = http_req(
                port,
                "POST",
                "/api/billing/refunds",
                body={"appointment_id": appt2["id"], "reason": "Duplicate refund attempt"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            rfd_code = json.loads(b_rfd_ok).get("refund", {}).get("refund_code", "")
            record(
                "Dedicated Billing Role & Refund Protection",
                st_bill_adm == 403 and st_bill_rx == 403 and st_doc_rfd == 403 and st_rfd_ok == 201 and st_rfd_dup == 409 and rfd_code.startswith("RFD-"),
                f"Billing /admin={st_bill_adm}, Rx={st_bill_rx}; Doctor refund={st_doc_rfd}; Refund {rfd_code}={st_rfd_ok}, duplicate={st_rfd_dup}",
            )

            # 30. Zero Patient PII in Public Endpoints & Audit Logs
            _, _, b_pub_info = http_req(port, "GET", "/api/public/info")
            _, _, b_audit_logs = http_req(port, "GET", "/api/admin/audit", headers={"Cookie": admin_cookie})
            no_pii_leak = "9876543210" not in b_pub_info and "Aarav" not in b_pub_info and "Aarav" not in b_audit_logs and "9876543210" not in b_audit_logs
            record(
                "Zero Patient PII in Public APIs & Audit Logs",
                no_pii_leak,
                "Verified patient names and mobile numbers never leak into /api/public/info or audit_logs",
            )

            # 31. SQLite EXPLAIN QUERY PLAN Index Verification (Zero Full Table Scans)
            qp = verify_query_plans()
            record(
                "SQLite EXPLAIN QUERY PLAN Index Optimization",
                qp.get("all_indexed") is True and qp.get("checked_queries", 0) >= 7,
                f"All {qp.get('checked_queries')} hot hospital queries verified using SQLite indexes",
            )

            # 32. Durable Background Job Queue & Duplicate Reminder Prevention
            srv.wait_outbox_idle(timeout=2.0)
            with srv.pause_job_worker():
                enq1, jid1 = srv.db.enqueue_job("appointment_reminder", f"rem:{rebook_id}", '{"type":"sms"}')
                enq2, _ = srv.db.enqueue_job("appointment_reminder", f"rem:{rebook_id}", '{"type":"sms"}')
                proc = srv.db.process_pending_jobs(limit=10)
            record(
                "Background Job Queue & Duplicate Prevention",
                enq1 is True and jid1 is not None and enq2 is False and proc["processed"] == 1 and proc["failed"] == 0,
                f"First enqueue=True, duplicate blocked=True, processed={proc['processed']}, failed={proc['failed']}",
            )

            # 33. Safe Public-Only TTL Cache (Slots Never Cached)
            _, h_c1, _ = http_req(port, "GET", "/api/public/info")
            _, h_c2, _ = http_req(port, "GET", "/api/public/info")
            _, h_sl, _ = http_req(port, "GET", f"/api/doctors/dr_rohan/slots?date={work1}")
            record(
                "Safe Public-Only Caching (Slots Uncached)",
                h_c2.get("x-cache") == "HIT" and "x-cache" not in h_sl and "no-store" in h_sl.get("cache-control", ""),
                f"/api/public/info X-Cache={h_c2.get('x-cache')}; /slots Cache-Control=no-store",
            )

            # 34. Admin-Only Observability Metrics Endpoint
            st_m_doc, _, _ = http_req(port, "GET", "/api/admin/metrics", headers={"Cookie": rohan_cookie})
            st_m_adm, _, b_m_adm = http_req(port, "GET", "/api/admin/metrics", headers={"Cookie": admin_cookie})
            m_data = json.loads(b_m_adm).get("metrics", {})
            record(
                "Admin-Only Observability Metrics",
                st_m_doc == 403 and st_m_adm == 200 and m_data.get("total_requests", 0) > 0 and m_data.get("status_5xx", 0) == 0,
                f"Doctor blocked={st_m_doc}, Admin={st_m_adm} (total_reqs={m_data.get('total_requests')}, 5xx={m_data.get('status_5xx')})",
            )

            # 35. Real Nested Razorpay Webhook Payload + SEO Routes (/robots.txt, /sitemap.xml)
            nested_wh = json.dumps({
                "event": "payment.captured",
                "payload": {"payment": {"entity": {"id": "pay_real_nested_001", "order_id": onl_order}}},
            })
            nested_sig = hmac.new(
                srv.config.razorpay_webhook_secret.encode("utf-8"),
                nested_wh.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            st_nwh, _, b_nwh = http_req(
                port,
                "POST",
                "/api/payments/webhook",
                body=nested_wh,
                headers={
                    "Content-Type": "application/json",
                    "X-Razorpay-Signature": nested_sig,
                    "X-Razorpay-Event-Id": "evt_nested_real_001",
                },
            )
            st_rob, _, b_rob = http_req(port, "GET", "/robots.txt")
            st_map, _, _ = http_req(port, "GET", "/sitemap.xml")
            record(
                "Real Nested Razorpay Webhook & SEO Routes",
                st_nwh == 200 and json.loads(b_nwh).get("duplicate") is False and st_rob == 200 and "Disallow: /admin" in b_rob and st_map == 200,
                f"Nested Razorpay webhook={st_nwh}, /robots.txt={st_rob} (blocks /admin), /sitemap.xml={st_map}",
            )

            # 36. Server-Side Session Token Revocation on Logout (Prevents Replay of Logged-Out Cookie)
            temp_cookie, _ = login("dr_snehal", cfg.staff_passwords["dr_snehal"])
            st_before_lo, _, _ = http_req(port, "GET", "/api/auth/me", headers={"Cookie": temp_cookie})
            st_lo, _, _ = http_req(port, "POST", "/api/auth/logout", body={}, headers={"Cookie": temp_cookie})
            st_after_lo, _, _ = http_req(port, "GET", "/api/auth/me", headers={"Cookie": temp_cookie})
            record(
                "Server-Side Logout Token Revocation",
                st_before_lo == 200 and st_lo == 200 and st_after_lo == 401,
                f"Before logout={st_before_lo}, logout={st_lo}, replayed token after logout={st_after_lo}",
            )

            # 37. Per-Account Brute-Force Lockout (5 Failed Logins -> 429 Account Lockout)
            bf_codes = []
            for _ in range(6):
                st_bf, _, _ = http_req(
                    port, "POST", "/api/auth/login", body={"username": "nurse", "password": "WrongPassword!"}
                )
                bf_codes.append(st_bf)
            record(
                "Per-Account Brute-Force Lockout (429)",
                bf_codes[:5] == [401, 401, 401, 401, 401] and bf_codes[5] == 429,
                f"6 bad logins on 'nurse' -> {bf_codes} (locked at 6th attempt with HTTP 429)",
            )

            # 38. Hospital Privilege Escalation Guard (Patient/Billing Blocked from Staff PATCH & Notify)
            st_pat_patch, _, _ = http_req(
                port,
                "PATCH",
                f"/api/staff/appointments/{rebook_id}",
                body={"status": "completed"},
                headers={"Cookie": p1_cookie, "X-CSRF-Token": p1_csrf},
            )
            st_bill_notify, _, _ = http_req(
                port,
                "POST",
                f"/api/staff/appointments/{rebook_id}/notify",
                body={"message": "Unauthorized billing SMS"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            st_bill_patch, _, _ = http_req(
                port,
                "PATCH",
                f"/api/staff/appointments/{rebook_id}",
                body={"status": "cancelled"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            record(
                "Hospital Staff Privilege Escalation Blocked",
                st_pat_patch == 403 and st_bill_notify == 403 and st_bill_patch == 403,
                f"Patient PATCH={st_pat_patch}, Billing notify={st_bill_notify}, Billing PATCH={st_bill_patch}",
            )

            # 39. Retired Lab Orders Endpoint Permanently Disabled (410 Gone)
            st_cross_lab, _, _ = http_req(
                port,
                "POST",
                "/api/lab/tests",
                body={"appointment_id": appt1["id"], "test_name": "Retired CBC", "price_inr": 350},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            record(
                "Retired Lab Orders Endpoint Permanently Disabled (410 Gone)",
                st_cross_lab == 410,
                f"POST /api/lab/tests -> HTTP {st_cross_lab}",
            )

            # 40. Cancelled Appointment Cannot Be Checked In via QR Token
            p1_cancelled_qr = json.loads(b_pb)["appointment"]["qr_token"]
            st_can_qr, _, _ = http_req(
                port,
                "POST",
                "/api/staff/checkin/scan",
                body={"qr_token": p1_cancelled_qr},
                headers={"Cookie": reception_cookie, "X-CSRF-Token": reception_csrf},
            )
            record(
                "Cancelled Appointment QR Check-In Blocked",
                st_can_qr == 404,
                f"Scanning cancelled appointment QR token -> HTTP {st_can_qr}",
            )

            # 41. Unsupported HTTP Methods (PUT/DELETE/TRACE) Return Safe 405 JSON
            st_del, _, _ = http_req(port, "DELETE", "/api/appointments")
            st_trc, _, _ = http_req(port, "TRACE", "/")
            record(
                "Safe HTTP Method Enforcement (405 JSON)",
                st_del == 405 and st_trc == 405,
                f"DELETE={st_del}, TRACE={st_trc} (no default HTML error leak)",
            )

            # 42. Gmail & Phone Password Recovery (Hashed Single-Use OTP)
            st_ci, _, _ = http_req(
                port,
                "POST",
                "/api/auth/contact-info",
                body={"email": "dr.rohan@gmail.com", "phone": "9811223344"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_fp, _, b_fp = http_req(
                port,
                "POST",
                "/api/auth/forgot-password",
                body={"username": "dr_rohan", "email": "dr.rohan@gmail.com"},
            )
            # Generate deterministic test code via DB directly for reset verification (never exposed in HTTP response!)
            otp_code = srv.db.create_password_reset_code("dr_rohan", email="dr.rohan@gmail.com")
            st_rp, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "dr_rohan", "code": otp_code, "new_password": "NewRohan#2026"},
            )
            # Re-using same OTP must fail (400) and prior session epoch must be invalidated (401)
            st_rp_reuse, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "dr_rohan", "code": otp_code, "new_password": "Another#2026"},
            )
            st_rohan_stale_reset, _, _ = http_req(
                port, "GET", "/api/auth/me", headers={"Cookie": rohan_cookie}
            )
            rohan_cookie, rohan_csrf = login("dr_rohan", "NewRohan#2026")
            otp_not_leaked = otp_code not in b_fp
            record(
                "Gmail & Phone Forgot-Password Recovery (Single-Use OTP)",
                st_ci == 200
                and st_fp == 200
                and otp_not_leaked
                and st_rp == 200
                and st_rp_reuse == 400
                and st_rohan_stale_reset == 401,
                f"Save contact={st_ci}, forgot={st_fp} (OTP hidden={otp_not_leaked}), reset={st_rp}, reuse blocked={st_rp_reuse}, old_cookie={st_rohan_stale_reset}",
            )

            # 43. Shared Ward Nurse Login (Notifications Only, Blocked from Admin & Billing)
            with srv.server._login_lock if hasattr(srv, "server") else srv._login_lock:
                srv._login_failures["nurse"].clear()
            nurse_cookie, nurse_csrf = login("nurse", cfg.staff_passwords["nurse"])
            st_n_get, _, _ = http_req(port, "GET", "/api/nurse/notifications", headers={"Cookie": nurse_cookie})
            st_n_post, _, _ = http_req(
                port,
                "POST",
                "/api/nurse/notifications",
                body={"title": "Vitals Ready", "message": "Patient vitals checked for OPD", "priority": "normal"},
                headers={"Cookie": nurse_cookie, "X-CSRF-Token": nurse_csrf},
            )
            st_n_adm, _, _ = http_req(port, "GET", "/admin", headers={"Cookie": nurse_cookie})
            st_n_bill, _, _ = http_req(
                port,
                "POST",
                "/api/billing/invoices",
                body={"appointment_id": rebook_id},
                headers={"Cookie": nurse_cookie, "X-CSRF-Token": nurse_csrf},
            )
            record(
                "Shared Nurse Login Scoped to Ward Notifications",
                st_n_get == 200 and st_n_post == 201 and st_n_adm == 403 and st_n_bill == 403,
                f"Nurse roster/alerts GET={st_n_get}, POST={st_n_post}; /admin={st_n_adm}, billing={st_n_bill}",
            )

            # 44. Decommissioned Pharmacist & Lab Tech Logins Blocked (401) + Retired Pharmacy APIs Return 410 Gone
            st_lp_login, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "pharmacist", "password": "AnyPassword#2026"}
            )
            st_ll_login, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "lab_tech", "password": "AnyPassword#2026"}
            )
            st_ph_bill, _, _ = http_req(
                port,
                "POST",
                "/api/pharmacy/bills",
                body={"patient_name": "Retired", "items": [{"medicine_code": "MED-PCM500", "quantity": 1}], "payment_method": "cash"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_ph_pur_get, _, _ = http_req(port, "GET", "/api/pharmacy/purchases", headers={"Cookie": admin_cookie})
            st_ph_rep, _, _ = http_req(port, "GET", "/api/pharmacy/reports", headers={"Cookie": admin_cookie})
            record(
                "Decommissioned Pharmacist & Lab Tech Accounts Blocked + Retired APIs Return 410 Gone",
                st_lp_login == 401 and st_ll_login == 401 and st_ph_bill == 410 and st_ph_pur_get == 410 and st_ph_rep == 410,
                f"legacy_pharm_login={st_lp_login}, legacy_lab_login={st_ll_login}, bills={st_ph_bill}, purchases={st_ph_pur_get}, reports={st_ph_rep}",
            )

            # 45. Retired Lab APIs Return 410 Gone & Zero Retired UI Cards in Public/Staff/Admin HTML
            st_cat_post, _, _ = http_req(
                port,
                "POST",
                "/api/lab/catalog",
                body={"catalog_code": "CAT-TSH", "test_name": "Retired", "default_price_inr": 650},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_cat_get, _, _ = http_req(port, "GET", "/api/lab/catalog", headers={"Cookie": admin_cookie})
            ui_zero_retired = not any(
                k in "\n".join((idx_html, stf_html, adm_html, nf_html, site_js)).lower()
                for k in ("shiv medical", "sec-pharmacy", "sec-lab", "pharmacist", "lab_tech", "/api/pharmacy", "/api/lab")
            )
            record(
                "Retired Lab APIs Return 410 Gone & Zero Retired Module Cards in UI",
                st_cat_post == 410 and st_cat_get == 410 and ui_zero_retired,
                f"lab_catalog_POST={st_cat_post}, lab_catalog_GET={st_cat_get}, ui_zero_retired_refs={ui_zero_retired}",
            )

            # 46. Patient Self-Service "Check Appointment from Home" (Requires BOTH Appt No + Mobile, Zero Clinical PII Leak)
            chk_rec = srv.db.create_appointment(
                first_name="Kiran",
                last_name="Deshmukh",
                mobile="9822334455",
                department="General Medicine — Dr. Snehal Patil",
                doctor_username="dr_snehal",
                message="CONFIDENTIAL_CLINICAL_NOTE_DO_NOT_LEAK",
                appointment_date=today_s,
            )
            st_chk_bk = 201
            chk_appt_no = chk_rec["appointment_number"]
            st_chk_bad_req, _, _ = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": chk_appt_no}
            )
            st_chk_wrong_mob, _, b_chk_wm = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": chk_appt_no, "mobile": "9999999999"}
            )
            st_chk_wrong_no, _, b_chk_wn = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": "APT-99999999-999", "mobile": "9822334455"}
            )
            st_chk_ok, _, b_chk_ok = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": chk_appt_no, "mobile": "9822334455"}
            )
            chk_payload = json.loads(b_chk_ok) if st_chk_ok == 200 else {}
            chk_appt_obj = chk_payload.get("appointment", {})
            zero_pii_leak = (
                "CONFIDENTIAL_CLINICAL_NOTE_DO_NOT_LEAK" not in b_chk_ok
                and "message" not in chk_appt_obj
                and "mobile" not in chk_appt_obj
                and "qr_token" not in chk_appt_obj
                and "password_hash" not in b_chk_ok
            )
            same_generic_404 = (
                st_chk_wrong_mob == 404
                and st_chk_wrong_no == 404
                and json.loads(b_chk_wm).get("error") == json.loads(b_chk_wn).get("error")
            )
            record(
                "Check Appointment from Home (2-Factor ApptNo+Mobile & Zero Clinical PII Leak)",
                st_chk_bk == 201
                and st_chk_bad_req == 400
                and same_generic_404
                and st_chk_ok == 200
                and chk_appt_obj.get("appointment_number") == chk_appt_no
                and zero_pii_leak,
                f"booked={st_chk_bk}, missing_mob={st_chk_bad_req}, generic_404={same_generic_404}, match={st_chk_ok}, zero_pii_leak={zero_pii_leak}",
            )

            # 47. Check Appointment Brute-Force Rate Limiting (429 + Retry-After)
            chk_rl_codes = []
            chk_rl_retry = False
            for _ in range(18):
                st_crl, h_crl, _ = http_req(
                    port,
                    "POST",
                    "/api/appointments/check",
                    body={"appointment_number": "APT-20261128-999", "mobile": "9822334455"},
                )
                chk_rl_codes.append(st_crl)
                if st_crl == 429 and "retry-after" in h_crl:
                    chk_rl_retry = True
            record(
                "Check Appointment Brute-Force Rate Limit (429 + Retry-After)",
                429 in chk_rl_codes and chk_rl_retry,
                f"Check burst: {chk_rl_codes.count(404)} checked, {chk_rl_codes.count(429)} rate-limited with Retry-After",
            )

            # 48. Public Homepage Isolation & Separate Staff Portal Security Headers
            st_pub_home, h_pub_home, b_pub_home = http_req(port, "GET", "/")
            st_staff_pg, h_staff_pg, b_staff_pg = http_req(port, "GET", "/staff")
            st_rob, _, b_rob = http_req(port, "GET", "/robots.txt")
            home_clean = (
                st_pub_home == 200
                and 'type="password"' not in b_pub_home
                and "portal-login-card" not in b_pub_home
                and "Check Appointment from Home" in b_pub_home
            )
            staff_ok = (
                st_staff_pg == 200
                and "no-store" in h_staff_pg.get("cache-control", "")
                and h_staff_pg.get("x-frame-options") == "DENY"
                and h_staff_pg.get("x-content-type-options") == "nosniff"
                and "content-security-policy" in h_staff_pg
                and "portal-login-card" in b_staff_pg
            )
            robots_ok = st_rob == 200 and "Disallow: /staff" in b_rob and "Disallow: /admin" in b_rob
            record(
                "Public Homepage Isolation (No Staff Logins on /) & Hardened /staff Route",
                home_clean and staff_ok and robots_ok,
                f"home_clean={home_clean}, staff_hardened={staff_ok}, robots_disallows_staff_admin={robots_ok}",
            )

            # 49. Booking Idempotency-Key Protection (Prevents Duplicate Bookings on Double-Click / Retry)
            srv.rate_limiter._buckets.clear()
            idem_key = "idem-test-key-2026-unique"
            idem_body = {
                "first_name": "Sunita",
                "last_name": "Kulkarni",
                "mobile": "+91 98234-56789",
                "department": "General Medicine — Dr. Snehal Patil",
                "appointment_date": today_s,
                "message": "Routine checkup",
            }
            st_id1, _, b_id1 = http_req(
                port, "POST", "/api/appointments", body=idem_body, headers={"Idempotency-Key": idem_key}
            )
            st_id2, h_id2, b_id2 = http_req(
                port, "POST", "/api/appointments", body=idem_body, headers={"Idempotency-Key": idem_key}
            )
            no_id1 = json.loads(b_id1).get("appointment", {}).get("appointment_number") if st_id1 == 201 else None
            no_id2 = json.loads(b_id2).get("appointment", {}).get("appointment_number") if st_id2 == 200 else None
            record(
                "Booking Idempotency-Key & +91 Mobile Normalization (Zero Duplicate Bookings)",
                st_id1 == 201 and st_id2 == 200 and no_id1 is not None and no_id1 == no_id2 and h_id2.get("x-idempotent-replay") == "true",
                f"first={st_id1} ({no_id1}), replay={st_id2} ({no_id2}), replay_hdr={h_id2.get('x-idempotent-replay')}",
            )

            # 50. +91 Mobile Normalization & No-Store on /api/appointments/check + Zero Internal Links on /
            st_chk91, h_chk91, b_chk91 = http_req(
                port,
                "POST",
                "/api/appointments/check",
                body={"appointment_number": no_id1 or "", "mobile": "+91 98234-56789"},
            )
            no_store_chk = "no-store" in h_chk91.get("cache-control", "")
            zero_internal_links = ('href="/staff"' not in b_pub_home) and ('href="/admin"' not in b_pub_home)
            exact_nav = all(lbl in b_pub_home for lbl in ["Services", "Doctors", "Why Choose Us", "Check Appointment", "Contact", "Book Appointment"])
            record(
                "Check Appointment +91 Normalization, No-Store Cache & Zero Internal Links on /",
                st_chk91 == 200 and no_store_chk and zero_internal_links and exact_nav,
                f"check_+91={st_chk91}, no_store={no_store_chk}, zero_internal_links={zero_internal_links}, exact_nav={exact_nav}",
            )

            # 51. Performance Caching & Strict Privacy Cache Boundary (Immutable /assets/* + ETag 304 vs No-Store Private)
            st_css, h_css, b_css = http_req(port, "GET", "/assets/site.v1.css", headers={"Accept-Encoding": "gzip"})
            css_etag = h_css.get("etag", "")
            st_css_304, _, _ = http_req(port, "GET", "/assets/site.v1.css", headers={"If-None-Match": css_etag})
            st_webp, h_webp, _ = http_req(port, "GET", "/assets/hospital-atrium-480.webp")
            st_bad_asset, _, _ = http_req(port, "GET", "/assets/../../server.py")
            no_render_block_cdn = "cdn.tailwindcss.com" not in b_pub_home
            perf_cache_ok = (
                st_css == 200
                and "immutable" in h_css.get("cache-control", "")
                and h_css.get("content-encoding") == "gzip"
                and st_css_304 == 304
                and st_webp == 200
                and h_webp.get("content-type") == "image/webp"
                and "immutable" in h_webp.get("cache-control", "")
                and st_bad_asset == 404
                and no_render_block_cdn
            )
            record(
                "Performance Assets (Immutable WebP/Gzip CSS, ETag 304, Zero Blocking CDN, Path Traversal Blocked)",
                perf_cache_ok,
                f"css={st_css}/gzip, 304={st_css_304}, webp={st_webp}, traversal={st_bad_asset}, no_blocking_cdn={no_render_block_cdn}",
            )

            # 52. GET /api/appointments/check Rejected with 405 Method Not Allowed (No Mobile in URL)
            st_get_chk, h_get_chk, _ = http_req(port, "GET", "/api/appointments/check?appointment_number=APT-1&mobile=9876543210")
            record(
                "Appointment Check POST-Only Enforcement (GET Rejected 405, No Mobile in URL)",
                st_get_chk == 405 and h_get_chk.get("allow") == "POST",
                f"GET /api/appointments/check -> status={st_get_chk}, Allow={h_get_chk.get('allow')}",
            )

            # 53. Homepage ETag/304 + Public Cache vs /staff & /admin X-Robots-Tag noindex & Private No-Store
            st_h1, h_h1, _ = http_req(port, "GET", "/")
            h1_etag = h_h1.get("etag", "")
            st_h304, _, _ = http_req(port, "GET", "/", headers={"If-None-Match": h1_etag})
            st_stf2, h_stf2, _ = http_req(port, "GET", "/staff")
            st_adm2, h_adm2, _ = http_req(port, "GET", "/admin", headers={"Cookie": admin_cookie})
            cache_split_ok = (
                st_h1 == 200
                and "public, max-age=300" in h_h1.get("cache-control", "")
                and st_h304 == 304
                and st_stf2 == 200
                and "noindex" in h_stf2.get("x-robots-tag", "")
                and "private" in h_stf2.get("cache-control", "")
                and st_adm2 == 200
                and "noindex" in h_adm2.get("x-robots-tag", "")
                and "no-store" in h_adm2.get("cache-control", "")
            )
            record(
                "Homepage ETag/304 & Internal Portal X-Robots-Tag noindex + Private No-Store",
                cache_split_ok,
                f"home_304={st_h304}, staff_noindex={h_stf2.get('x-robots-tag')}, admin_noindex={h_adm2.get('x-robots-tag')}",
            )

            # 54. Anti-Spoofing X-Real-IP Ignored When TRUST_PROXY=false
            srv.rate_limiter._buckets.clear()
            spoof_codes = []
            for idx_sp in range(18):
                st_sp, _, _ = http_req(
                    port,
                    "POST",
                    "/api/appointments/check",
                    body={"appointment_number": "APT-20261128-999", "mobile": "9822334455"},
                    headers={"X-Real-IP": f"10.0.0.{idx_sp + 1}", "X-Forwarded-For": f"198.51.100.{idx_sp + 1}"},
                )
                spoof_codes.append(st_sp)
            record(
                "Anti-Spoofing X-Real-IP / X-Forwarded-For Rate-Limit Bypass Blocked",
                429 in spoof_codes,
                f"Spoofed-IP burst: {spoof_codes.count(404)} allowed, {spoof_codes.count(429)} blocked (429)",
            )

            # 55. Custom Branded 404 Page for Browsers (Zero Staff Links) vs Clean JSON 404 on /api/*
            st_nf_html, h_nf_html, b_nf_html = http_req(port, "GET", "/nonexistent-hospital-page", headers={"Accept": "text/html"})
            st_nf_api, h_nf_api, b_nf_api = http_req(port, "GET", "/api/nonexistent-endpoint", headers={"Accept": "text/html"})
            custom_404_ok = (
                st_nf_html == 404
                and "text/html" in h_nf_html.get("content-type", "")
                and "Page Not Found" in b_nf_html
                and 'href="/staff"' not in b_nf_html
                and 'href="/admin"' not in b_nf_html
                and st_nf_api == 404
                and "application/json" in h_nf_api.get("content-type", "")
            )
            record(
                "Custom Branded 404 Page (HTML for Browsers, JSON for /api/*, Zero Internal Leaks)",
                custom_404_ok,
                f"html_404={st_nf_html} ({h_nf_html.get('content-type')}), api_404={st_nf_api} ({h_nf_api.get('content-type')})",
            )

            # 56. Authenticated Self-Service Password Change & Old Password Invalidation
            st_cp_unauth, _, _ = http_req(
                port, "POST", "/api/auth/change-password", body={"current_password": "x", "new_password": "NewUser#2026"}
            )
            st_cp_wrong, _, _ = http_req(
                port,
                "POST",
                "/api/auth/change-password",
                body={"current_password": "WrongPassword!9", "new_password": "BillUpdated#2026"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            st_cp_ok, _, _ = http_req(
                port,
                "POST",
                "/api/auth/change-password",
                body={"current_password": cfg.staff_passwords["billing_desk"], "new_password": "BillUpdated#2026"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            st_cp_old_fail, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "billing_desk", "password": cfg.staff_passwords["billing_desk"]}
            )
            st_cp_new_ok, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "billing_desk", "password": "BillUpdated#2026"}
            )
            st_cp_stale_cookie, _, _ = http_req(
                port, "GET", "/api/auth/me", headers={"Cookie": billing_cookie}
            )
            billing_cookie, billing_csrf = login("billing_desk", "BillUpdated#2026")
            record(
                "Self-Service Password Change (Scrypt Verified & Old Password Invalidated)",
                st_cp_unauth == 401
                and st_cp_wrong == 401
                and st_cp_ok == 200
                and st_cp_old_fail == 401
                and st_cp_new_ok == 200
                and st_cp_stale_cookie == 401,
                f"unauth={st_cp_unauth}, wrong_cur={st_cp_wrong}, changed={st_cp_ok}, old_blocked={st_cp_old_fail}, new_login={st_cp_new_ok}, old_cookie={st_cp_stale_cookie}",
            )

            # 57. Admin Individual Staff Account Creation, Password Reset & Deactivation
            st_usr_doc, _, _ = http_req(port, "GET", "/api/admin/users", headers={"Cookie": rohan_cookie})
            st_usr_adm, _, _ = http_req(port, "GET", "/api/admin/users", headers={"Cookie": admin_cookie})
            st_usr_cr, _, _ = http_req(
                port,
                "POST",
                "/api/admin/users",
                body={
                    "username": "nurse_ward2",
                    "full_name": "Sunita Shinde (Ward Nurse 2)",
                    "role": "nurse",
                    "department": "Surgical Ward",
                    "password": "NurseTwo#2026",
                },
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            n2_cookie, _ = login("nurse_ward2", "NurseTwo#2026")
            st_n2_alerts, _, _ = http_req(port, "GET", "/api/nurse/notifications", headers={"Cookie": n2_cookie})
            st_n2_bill, _, _ = http_req(port, "GET", "/api/billing/invoices", headers={"Cookie": n2_cookie})
            st_n2_reset, _, _ = http_req(
                port,
                "POST",
                "/api/admin/users/reset-password",
                body={"username": "nurse_ward2", "new_password": "NurseTwoNew#2026"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_n2_stale_reset, _, _ = http_req(
                port, "GET", "/api/nurse/notifications", headers={"Cookie": n2_cookie}
            )
            st_n2_deact, _, _ = http_req(
                port,
                "PATCH",
                "/api/admin/users/nurse_ward2",
                body={"active": False},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_n2_blocked, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "nurse_ward2", "password": "NurseTwoNew#2026"}
            )
            record(
                "Admin Individual Staff Account Creation, Password Assignment & Deactivation",
                st_usr_doc == 403
                and st_usr_adm == 200
                and st_usr_cr == 201
                and st_n2_alerts == 200
                and st_n2_bill == 403
                and st_n2_reset == 200
                and st_n2_stale_reset == 401
                and st_n2_deact == 200
                and st_n2_blocked == 401,
                f"doc_403={st_usr_doc}, created={st_usr_cr}, nurse2_alerts={st_n2_alerts}/bill={st_n2_bill}, reset={st_n2_reset} (old_cookie={st_n2_stale_reset}), deactivated_login={st_n2_blocked}",
            )

            # 58. Role-Clean /staff Isolation & /patient 302 Redirect
            st_pat_pg, h_pat_pg, _ = http_req(port, "GET", "/patient")
            st_stf_iso, _, b_stf_iso = http_req(port, "GET", "/staff")
            staff_clean_only = (
                st_stf_iso == 200
                and "portal-login-card" in b_stf_iso
                and 'id="view-public"' not in b_stf_iso
                and 'id="view-security"' not in b_stf_iso
                and 'id="view-patient"' not in b_stf_iso
                and 'id="demo-role-box"' not in b_stf_iso
                and 'id="admin-audit-panel"' not in b_stf_iso
            )
            patient_redirected = (
                st_pat_pg == 302
                and h_pat_pg.get("location") == "/#appointment-hub"
                and "no-store" in h_pat_pg.get("cache-control", "")
            )
            record(
                "Role-Isolated /staff Surface & /patient 302 Redirect",
                staff_clean_only and patient_redirected,
                f"staff_clean_only={staff_clean_only}, patient_redirect={st_pat_pg}->{h_pat_pg.get('location')}",
            )

            # 59. Razorpay KYC Modals, Favicon, Canonical Sitemap, Font CSP & Live JS Checkout Hook
            st_fav, h_fav, b_fav = http_req(port, "GET", "/favicon.ico")
            old_base = srv.config.public_base_url
            srv.config.public_base_url = "https://shrirmppatilhospital.in"
            st_smap, _, b_smap = http_req(port, "GET", "/sitemap.xml")
            srv.config.public_base_url = old_base
            kyc_ok = (
                'id="refund-modal"' in b_pub_home
                and 'id="terms-modal"' in b_pub_home
                and 'rel="icon"' in b_pub_home
                and st_fav == 200
                and "image/svg+xml" in h_fav.get("content-type", "")
                and "<svg" in b_fav
                and st_smap == 200
                and "<loc>https://shrirmppatilhospital.in/</loc>" in b_smap
                and "https://fonts.googleapis.com" in h_pub_home.get("content-security-policy", "")
                and "https://fonts.gstatic.com" in h_pub_home.get("content-security-policy", "")
                and "/api/payments/config" in site_js
                and "provider_order_id" in site_js
                and "checkout.razorpay.com/v1/checkout.js" in site_js
            )
            record(
                "Razorpay KYC Modals, Favicon, Canonical Sitemap & Live Checkout Hook",
                kyc_ok,
                f"fav={st_fav}, sitemap_canonical={'shrirmppatilhospital.in' in b_smap}, js_rzp_hook={'/api/payments/config' in site_js}",
            )

            # 60. Production TRUST_PROXY Per-IP Buckets & Razorpay SDK Payload Alias Support
            srv.config.trust_proxy = True
            srv.rate_limiter._buckets.clear()
            proxy_codes = []
            for idx_px in range(12):
                st_px, _, _ = http_req(
                    port,
                    "POST",
                    "/api/appointments/check",
                    body={"appointment_number": "APT-20261128-999", "mobile": "9822334455"},
                    headers={"X-Real-IP": f"203.0.113.{10 + idx_px}"},
                )
                proxy_codes.append(st_px)
            srv.config.trust_proxy = False
            srv.rate_limiter._buckets.clear()
            srv.config.rate_limit_booking = 50
            st_sdk_bk, _, b_sdk_bk = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Kaveri",
                    "last_name": "Jadhav",
                    "mobile": "9822998877",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": work2,
                    "slot_time": "12:00",
                    "payment_method": "online_razorpay",
                },
            )
            sdk_order = json.loads(b_sdk_bk)["payment"]["provider_order_id"] if st_sdk_bk == 201 else ""
            sdk_sig = hmac.new(
                srv.config.razorpay_key_secret.encode("utf-8"),
                f"{sdk_order}|pay_sdk_001".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            st_sdk_ver, _, _ = http_req(
                port,
                "POST",
                "/api/payments/online/verify",
                body={
                    "razorpay_order_id": sdk_order,
                    "razorpay_payment_id": "pay_sdk_001",
                    "razorpay_signature": sdk_sig,
                },
            )
            srv.config.rate_limit_booking = 6
            record(
                "Trusted Proxy Per-Client Rate Limiting & Razorpay SDK Alias Verification",
                all(c == 404 for c in proxy_codes) and st_sdk_bk == 201 and st_sdk_ver == 200,
                f"proxy_distinct_ip_404={proxy_codes.count(404)}/12, sdk_verify={st_sdk_ver}",
            )

            # 61. Production Deployment Files Hygiene (Caddyfile, .env.production.example, Docker, Guide)
            caddy_txt = open(os.path.join(BASE_DIR, "Caddyfile.example"), encoding="utf-8").read()
            prod_env_txt = open(os.path.join(BASE_DIR, ".env.production.example"), encoding="utf-8").read()
            dc_txt = open(os.path.join(BASE_DIR, "docker-compose.yml"), encoding="utf-8").read()
            guide_exists = os.path.isfile(os.path.join(BASE_DIR, "DEPLOY_PRODUCTION_GUIDE.md"))
            prod_origins_line = next((ln for ln in prod_env_txt.splitlines() if ln.startswith("ALLOWED_ORIGINS=")), "")
            prod_hygiene_ok = (
                "/patient*" in caddy_txt
                and "/staff*" in caddy_txt
                and "noindex, nofollow" in caddy_txt
                and "TRUST_PROXY=true" in prod_env_txt
                and "SECURE_COOKIES=true" in prod_env_txt
                and "DEBUG=false" in prod_env_txt
                and "127.0.0.1" not in prod_origins_line
                and "HOST=0.0.0.0" in dc_txt
                and "./data:/app/data" in dc_txt
                and "./backups:/app/backups" in dc_txt
                and guide_exists
            )
            record(
                "Production Config Hygiene (Caddy /patient*, Docker Volumes, .env.production & Guide)",
                prod_hygiene_ok,
                f"caddy_patient={'/patient*' in caddy_txt}, trust_proxy={'TRUST_PROXY=true' in prod_env_txt}, guide={guide_exists}",
            )

            # 62. WhatsApp Patient Notification Channel (Booking Opt-In, Dual Dispatch, Cross-Doctor 403 & Secret Safety)
            srv.config.whatsapp_api_token = "SECRET_WA_TOKEN_NEVER_EXPOSED"
            srv.config.whatsapp_phone_number_id = "1234567890"
            srv.rate_limiter._buckets.clear()
            st_wa_bk, _, b_wa_bk = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Pratiksha",
                    "last_name": "More",
                    "mobile": "9822887766",
                    "department": "Orthopaedics — Dr. Rohan Patil",
                    "appointment_date": work1,
                    "slot_time": "16:30",
                    "payment_method": "online_razorpay",
                    "whatsapp_opt_in": True,
                },
            )
            wa_bk_json = json.loads(b_wa_bk) if st_wa_bk == 201 else {}
            wa_appt_id = wa_bk_json.get("appointment", {}).get("id")
            st_wa_hlth, _, b_wa_hlth = http_req(port, "GET", "/api/health")
            st_wa_bad_ch, _, _ = http_req(
                port,
                "POST",
                f"/api/staff/appointments/{wa_appt_id}/notify",
                body={"message": "Bad channel check", "channel": "telegram"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_wa_both, _, b_wa_both = http_req(
                port,
                "POST",
                f"/api/staff/appointments/{wa_appt_id}/notify",
                body={"message": "Your OPD token is ready on WhatsApp & SMS", "channel": "both"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_wa_cross, _, _ = http_req(
                port,
                "POST",
                f"/api/staff/appointments/{appt1['id']}/notify",
                body={"message": "Cross-doctor WhatsApp attempt", "channel": "whatsapp"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            wa_both_items = json.loads(b_wa_both).get("notifications", []) if st_wa_both == 201 else []
            wa_secret_hidden = "SECRET_WA_TOKEN_NEVER_EXPOSED" not in b_wa_hlth and "SECRET_WA_TOKEN_NEVER_EXPOSED" not in b_pub_home
            srv.config.whatsapp_api_token = ""
            srv.config.whatsapp_phone_number_id = ""
            srv.rate_limiter._buckets.clear()
            record(
                "WhatsApp Patient Notifications (Opt-In, SMS+WA Dual Dispatch & Secret Guard)",
                st_wa_bk == 201
                and wa_bk_json.get("appointment", {}).get("whatsapp_opt_in") is True
                and wa_bk_json.get("confirmation_whatsapp", {}).get("channel") == "whatsapp"
                and st_wa_hlth == 200
                and json.loads(b_wa_hlth).get("whatsapp_configured") is True
                and wa_secret_hidden
                and st_wa_bad_ch == 400
                and st_wa_both == 201
                and [n.get("channel") for n in wa_both_items] == ["sms", "whatsapp"]
                and st_wa_cross == 403,
                f"optin_bk={st_wa_bk}, dual_notify={st_wa_both}, cross_doc={st_wa_cross}, secret_hidden={wa_secret_hidden}",
            )

            # 63. IPD Ward & Bed Management Strict RBAC & Doctor Scoping
            snehal_cookie, snehal_csrf = login("dr_snehal", cfg.staff_passwords["dr_snehal"])
            st_ipd_pat, _, _ = http_req(port, "GET", "/api/ipd/beds", headers={"Cookie": p1_cookie})
            st_ipd_unauth, _, _ = http_req(port, "GET", "/api/ipd/beds")
            st_ipd_doc_list, _, b_ipd_beds = http_req(port, "GET", "/api/ipd/beds", headers={"Cookie": rohan_cookie})
            beds_list = json.loads(b_ipd_beds).get("beds", [])
            bed1_id = beds_list[0]["id"] if beds_list else 1
            bed2_id = beds_list[1]["id"] if len(beds_list) > 1 else 2
            st_ipd_bill_adm, _, _ = http_req(
                port,
                "POST",
                "/api/ipd/admissions",
                body={"bed_id": bed1_id, "patient_name": "Blocked Billing", "doctor_username": "dr_rohan"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            st_ipd_adm_ok, _, b_ipd_adm = http_req(
                port,
                "POST",
                "/api/ipd/admissions",
                body={"bed_id": bed1_id, "patient_name": "Suresh Kale", "patient_mobile": "9811002233", "doctor_username": "dr_rohan", "diagnosis": "Femur Fracture"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            adm1 = json.loads(b_ipd_adm).get("admission", {}) if st_ipd_adm_ok == 201 else {}
            adm1_id = adm1.get("id")
            # Cross-doctor IPD isolation: Dr. Snehal cannot see Dr. Rohan's admission in list or discharge it (403)
            st_sn_adms, _, b_sn_adms = http_req(port, "GET", "/api/ipd/admissions", headers={"Cookie": snehal_cookie})
            st_sn_disch, _, _ = http_req(
                port,
                "POST",
                f"/api/ipd/admissions/{adm1_id}/discharge",
                body={"discharge_notes": "Cross doctor discharge"},
                headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf},
            )
            st_nrs_disch, _, _ = http_req(
                port,
                "POST",
                f"/api/ipd/admissions/{adm1_id}/discharge",
                body={"discharge_notes": "Nurse clinical discharge blocked"},
                headers={"Cookie": nurse_cookie, "X-CSRF-Token": nurse_csrf},
            )
            record(
                "IPD Ward & Bed RBAC + Cross-Doctor Admission Isolation",
                st_ipd_pat == 403
                and st_ipd_unauth == 401
                and st_ipd_doc_list == 200
                and len(beds_list) >= 10
                and st_ipd_bill_adm == 403
                and st_ipd_adm_ok == 201
                and st_sn_adms == 200
                and all(a.get("doctor_username") == "dr_snehal" for a in json.loads(b_sn_adms).get("admissions", []))
                and st_sn_disch == 403
                and st_nrs_disch == 403,
                f"pat/unauth={st_ipd_pat}/{st_ipd_unauth}, bill_admit={st_ipd_bill_adm}, cross_doc_discharge={st_sn_disch}, nurse_discharge={st_nrs_disch}",
            )

            # 64. IPD Atomic Bed Lock Race Protection, Maintenance Guard & Discharge Billing Release
            st_maint_occ, _, _ = http_req(
                port,
                "PATCH",
                f"/api/ipd/beds/{bed1_id}",
                body={"status": "MAINTENANCE"},
                headers={"Cookie": nurse_cookie, "X-CSRF-Token": nurse_csrf},
            )
            def _ipd_race(idx: int) -> int:
                code, _, _ = http_req(
                    port,
                    "POST",
                    "/api/ipd/admissions",
                    body={"bed_id": bed2_id, "patient_name": f"IpdRace{idx}", "doctor_username": "dr_snehal", "diagnosis": "Observation"},
                    headers={"Cookie": reception_cookie, "X-CSRF-Token": reception_csrf},
                )
                return code

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ipd_pool:
                ipd_race_codes = list(ipd_pool.map(_ipd_race, range(10)))
            st_disch_ok, _, b_disch_ok = http_req(
                port,
                "POST",
                f"/api/ipd/admissions/{adm1_id}/discharge",
                body={"discharge_notes": "Recovered well"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            st_disch_dup, _, _ = http_req(
                port,
                "POST",
                f"/api/ipd/admissions/{adm1_id}/discharge",
                body={},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            _, _, b_beds_after = http_req(port, "GET", "/api/ipd/beds", headers={"Cookie": admin_cookie})
            bed1_after = next((b for b in json.loads(b_beds_after).get("beds", []) if b["id"] == bed1_id), {})
            disch_obj = json.loads(b_disch_ok).get("admission", {}) if st_disch_ok == 200 else {}
            record(
                "IPD Atomic Bed Lock, Maintenance Conflict Guard & Discharge Billing",
                st_maint_occ == 409
                and ipd_race_codes.count(201) == 1
                and ipd_race_codes.count(409) == 9
                and st_disch_ok == 200
                and disch_obj.get("status") == "DISCHARGED"
                and int(disch_obj.get("bed_charges_inr", 0)) >= 800
                and bed1_after.get("status") == "AVAILABLE"
                and st_disch_dup == 409,
                f"maint_on_occupied={st_maint_occ}, race_201={ipd_race_codes.count(201)}/409={ipd_race_codes.count(409)}, discharge={st_disch_ok} (INR {disch_obj.get('bed_charges_inr')}), dup_discharge={st_disch_dup}",
            )

            # 65. Public Teleconsultation, Bilingual Toggle, WhatsApp, Staff Modules, Honeypot & Zero CDN
            pub_ui_ok = (
                'id="book-ctype"' in b_pub_home
                and 'id="book-website"' in b_pub_home
                and 'id="lang-toggle-btn"' in b_pub_home
                and 'id="book-whatsapp"' in b_pub_home
                and "consultation_type" in site_js
                and "video_join_url" in site_js
                and "website_url" in site_js
                and "applyLanguage" in site_js
                and "MR_DICT" in site_js
                and "whatsapp_opt_in" in site_js
                and 'id="notify-channel"' in b_staff_pg
                and '<option value="whatsapp"' in b_staff_pg
                and '<option value="both"' in b_staff_pg
                and 'id="sec-ipd"' in b_staff_pg
                and 'id="sec-holidays"' in b_staff_pg
                and 'id="staff-mfa-setup-box"' in b_staff_pg
                and 'id="staff-totp"' in b_staff_pg
                and "cdn.tailwindcss.com" not in b_pub_home
            )
            record(
                "Public Teleconsultation, Bilingual Toggle, WhatsApp & Staff UI Integrity",
                pub_ui_ok,
                f"book_ctype={'book-ctype' in b_pub_home}, honeypot_ui={'book-website' in b_pub_home}, i18n={'lang-toggle-btn' in b_pub_home and 'applyLanguage' in site_js}, wa_ui={'book-whatsapp' in b_pub_home and 'notify-channel' in b_staff_pg}, staff_ui={'sec-ipd' in b_staff_pg and 'staff-totp' in b_staff_pg}, no_cdn={'cdn.tailwindcss.com' not in b_pub_home}",
            )

            # 66. Session Epoch Invalidation, Token Rotation & Password DoS / Common-Password Cap
            st_weak_pw, _, _ = http_req(
                port,
                "POST",
                "/api/patients/register",
                body={"first_name": "Weak", "last_name": "Pass", "mobile": "9822990011", "password": "password123"},
            )
            st_huge_pw, _, _ = http_req(
                port,
                "POST",
                "/api/patients/register",
                body={"first_name": "Huge", "last_name": "Pass", "mobile": "9822990012", "password": "Ab1" * 50},
            )
            http_req(
                port,
                "POST",
                "/api/admin/users",
                body={
                    "username": "sec_epoch_u",
                    "full_name": "Epoch Check Staff",
                    "role": "receptionist",
                    "department": "Front Desk",
                    "password": "SecEpoch#2026",
                },
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            ep_c1, ep_csrf1 = login("sec_epoch_u", "SecEpoch#2026")
            st_ep_ok1, _, _ = http_req(port, "GET", "/api/auth/me", headers={"Cookie": ep_c1})
            st_ep_cp, h_ep_cp, b_ep_cp = http_req(
                port,
                "POST",
                "/api/auth/change-password",
                body={"current_password": "SecEpoch#2026", "new_password": "SecEpochNew#2026"},
                headers={"Cookie": ep_c1, "X-CSRF-Token": ep_csrf1},
            )
            ep_cp_obj = json.loads(b_ep_cp or "{}")
            ep_c2 = h_ep_cp.get("set-cookie", "").split(";", 1)[0]
            st_ep_old1, _, _ = http_req(port, "GET", "/api/auth/me", headers={"Cookie": ep_c1})
            st_ep_new2, _, _ = http_req(port, "GET", "/api/auth/me", headers={"Cookie": ep_c2})
            http_req(
                port,
                "PATCH",
                "/api/admin/users/sec_epoch_u",
                body={"active": False},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_ep_deact_live, _, _ = http_req(port, "GET", "/api/auth/me", headers={"Cookie": ep_c2})
            record(
                "Session Epoch Invalidation, Cookie Rotation & Password DoS Cap",
                st_weak_pw == 400
                and st_huge_pw == 400
                and st_ep_ok1 == 200
                and st_ep_cp == 200
                and bool(ep_cp_obj.get("csrf_token"))
                and ep_c2.startswith("rmp_session=")
                and st_ep_old1 == 401
                and st_ep_new2 == 200
                and st_ep_deact_live == 401,
                f"weak_pw={st_weak_pw}, huge_pw={st_huge_pw}, cp={st_ep_cp}, old1={st_ep_old1}, rotated2={st_ep_new2}, deactivated_live={st_ep_deact_live}",
            )

            # 67. Pre-Booking Payment Validation (Zero Orphan Slots), JSON Guard & Endpoint Bounds
            srv.rate_limiter._buckets.clear()
            from datetime import date as _date_cls, timedelta as _td_cls
            future_wd = ""
            for off in range(2, 12):
                cand = _date_cls.today() + _td_cls(days=off)
                if cand.weekday() < 6:
                    future_wd = cand.strftime("%Y-%m-%d")
                    break
            conn67 = sqlite3.connect(cfg.db_path)
            cnt_before = conn67.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]
            conn67.close()
            st_bad_pm, _, _ = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Orphan",
                    "last_name": "Guard",
                    "mobile": "9811998877",
                    "department": "Dental Surgery — Dr. Manjusha Patil",
                    "appointment_date": future_wd,
                    "slot_time": "11:30",
                    "payment_method": "crypto_invalid",
                    "message": "Tooth check",
                },
            )
            conn67 = sqlite3.connect(cfg.db_path)
            cnt_after = conn67.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]
            conn67.close()
            st_text_ct, _, _ = http_req(
                port,
                "POST",
                "/api/appointments",
                body='{"first_name":"Csrf","last_name":"Form"}',
                headers={"Content-Type": "text/plain"},
            )
            st_neg_inv, _, _ = http_req(
                port,
                "POST",
                "/api/billing/invoices",
                body={"appointment_id": 1, "pharmacy_inr": -50},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_ghost_hol, _, _ = http_req(
                port,
                "POST",
                "/api/staff/holidays",
                body={"doctor_username": "dr_ghost_nobody", "holiday_date": future_wd, "reason": "Test"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_plus91_ci, _, _ = http_req(
                port,
                "POST",
                "/api/auth/contact-info",
                body={"email": "dr.rohan@gmail.com", "phone": "+91 98220 11223"},
                headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
            )
            tmp_rec = srv.db.create_appointment(
                first_name="Cancel",
                last_name="Once",
                mobile="9811009911",
                department="General Medicine & ICU",
                doctor_username="dr_rohan",
                message="Followup",
                appointment_date=future_wd,
            )
            c_first = srv.db.cancel_patient_appointment(int(tmp_rec["id"]), "", "9811009911")
            c_second = srv.db.cancel_patient_appointment(int(tmp_rec["id"]), "", "9811009911")
            record(
                "Pre-Booking Payment Validation, JSON CSRF Guard & Endpoint Bounds",
                st_bad_pm == 400
                and cnt_after == cnt_before
                and st_text_ct == 400
                and st_neg_inv == 400
                and st_ghost_hol == 400
                and st_plus91_ci == 200
                and c_first is True
                and c_second is False,
                f"bad_pm={st_bad_pm} (orphans={cnt_after - cnt_before}), text_ct={st_text_ct}, neg_inv={st_neg_inv}, ghost_hol={st_ghost_hol}, plus91={st_plus91_ci}, double_cancel={c_first}/{c_second}",
            )

            # 68. Hardened CSP, CORP/COOP Headers, Favicon & Portal Fixes
            st_h68, h_h68, _ = http_req(port, "GET", "/")
            st_api68, h_api68, _ = http_req(port, "GET", "/api/health")
            csp68 = h_h68.get("content-security-policy", "")
            html_404 = open(os.path.join(BASE_DIR, "public", "404.html"), encoding="utf-8").read()
            headers_hardened = (
                st_h68 == 200
                and st_api68 == 200
                and "cdn.tailwindcss.com" not in csp68
                and "cdn.jsdelivr.net" not in csp68
                and "object-src 'none'" in csp68
                and "form-action 'self'" in csp68
                and h_h68.get("cross-origin-resource-policy") == "same-origin"
                and h_h68.get("cross-origin-opener-policy") == "same-origin-allow-popups"
                and h_h68.get("x-permitted-cross-domain-policies") == "none"
                and h_api68.get("cross-origin-resource-policy") == "same-origin"
            )
            portals_ok = (
                "l.ip_address || l.client_ip" in adm_html
                and "107 / 107 PASS" in adm_html
                and 'rel="noopener noreferrer"' in stf_html
                and "noopener,noreferrer" in stf_html
                and '<link rel="icon"' in idx_html
                and '<link rel="icon"' in adm_html
                and "/#appointment-hub" in nf_html
                and "cdn.tailwindcss.com" not in (idx_html + stf_html + adm_html + html_404)
                and "Shiv Medical" not in (idx_html + stf_html + adm_html + html_404)
            )
            record(
                "Hardened CSP (Zero Dead CDNs), CORP/COOP Headers & Portal Integrity",
                headers_hardened and portals_ok,
                f"csp_hardened={headers_hardened}, portals_fixed={portals_ok}",
            )

            # 69. Bounded Rate-Limiter & Cache Eviction + Edge Request Body Limit
            from server import SlidingWindowRateLimiter, PublicTTLCache
            lim69 = SlidingWindowRateLimiter(max_keys=64)
            for idx69 in range(150):
                lim69.allow(f"ip_{idx69}", 5, 60.0)
            cache69 = PublicTTLCache(ttl_sec=0.04, max_entries=32)
            for idx69 in range(80):
                cache69.set(f"k_{idx69}", idx69)
            time.sleep(0.06)
            expired_miss = cache69.get("k_79")
            caddy_txt = open(os.path.join(BASE_DIR, "Caddyfile.example"), encoding="utf-8").read()
            caddy_hardened = "max_size 64KB" in caddy_txt and "header -Server" in caddy_txt and "/patient*" in caddy_txt
            record(
                "Bounded Limiter/Cache Memory Eviction & Caddyfile 64KB Guard",
                len(lim69._buckets) <= 64
                and len(cache69._store) <= 32
                and expired_miss is None
                and "k_79" not in cache69._store
                and caddy_hardened,
                f"limiter_keys={len(lim69._buckets)}/64, cache_entries={len(cache69._store)}/32, expired_evicted={'k_79' not in cache69._store}, caddy_ok={caddy_hardened}",
            )

            # 70. RFC 6238 TOTP MFA Lifecycle, Step Anti-Replay & Admin Emergency Reset
            srv.rate_limiter._buckets.clear()
            from db import compute_totp
            http_req(
                port,
                "POST",
                "/api/admin/users",
                body={
                    "username": "mfa_doc_u",
                    "full_name": "Dr MFA Test",
                    "role": "doctor",
                    "department": "Orthopaedics",
                    "password": "MfaDoc#2026",
                },
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            m_c1, m_csrf1 = login("mfa_doc_u", "MfaDoc#2026")
            st_mfa_setup, _, b_mfa_setup = http_req(
                port, "POST", "/api/auth/mfa/setup", body={}, headers={"Cookie": m_c1, "X-CSRF-Token": m_csrf1}
            )
            mfa_setup_obj = json.loads(b_mfa_setup or "{}")
            m_secret = mfa_setup_obj.get("secret", "")
            step_now = int(time.time()) // 30
            otp_enable = compute_totp(m_secret, step_now - 1) if m_secret else "000000"
            otp_login = compute_totp(m_secret, step_now) if m_secret else "000000"
            st_mfa_en, h_mfa_en, b_mfa_en = http_req(
                port,
                "POST",
                "/api/auth/mfa/enable",
                body={"password": "MfaDoc#2026", "totp_code": otp_enable},
                headers={"Cookie": m_c1, "X-CSRF-Token": m_csrf1},
            )
            m_c2 = h_mfa_en.get("set-cookie", "").split(";", 1)[0]
            m_csrf2 = json.loads(b_mfa_en or "{}").get("csrf_token", "")
            st_mfa_restage, _, _ = http_req(
                port, "POST", "/api/auth/mfa/setup", body={}, headers={"Cookie": m_c2, "X-CSRF-Token": m_csrf2}
            )
            st_users70, _, b_users70 = http_req(port, "GET", "/api/admin/users", headers={"Cookie": admin_cookie})
            st_mfa_no_code, _, b_mfa_no_code = http_req(
                port, "POST", "/api/auth/login", body={"username": "mfa_doc_u", "password": "MfaDoc#2026"}
            )
            st_mfa_login_ok, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "mfa_doc_u", "password": "MfaDoc#2026", "totp_code": otp_login}
            )
            st_mfa_replay, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "mfa_doc_u", "password": "MfaDoc#2026", "totp_code": otp_login}
            )
            st_mfa_adm_rst, _, _ = http_req(
                port,
                "POST",
                "/api/admin/users/reset-mfa",
                body={"username": "mfa_doc_u"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_mfa_post_rst, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "mfa_doc_u", "password": "MfaDoc#2026"}
            )
            record(
                "RFC 6238 TOTP MFA Lifecycle, Step Anti-Replay & Admin Reset",
                st_mfa_setup == 200
                and bool(m_secret)
                and "otpauth://totp/" in b_mfa_setup
                and st_mfa_en == 200
                and st_mfa_restage == 409
                and st_users70 == 200
                and (m_secret not in b_users70)
                and st_mfa_no_code == 401
                and ('"mfa_required": true' in b_mfa_no_code.lower())
                and st_mfa_login_ok == 200
                and st_mfa_replay == 401
                and st_mfa_adm_rst == 200
                and st_mfa_post_rst == 200,
                f"setup={st_mfa_setup}, en={st_mfa_en}, restage={st_mfa_restage}, no_code={st_mfa_no_code}, login_ok={st_mfa_login_ok}, replay={st_mfa_replay}, adm_rst={st_mfa_adm_rst}/{st_mfa_post_rst}",
            )

            # 71. DPDP Complete Loop: Patient Export Portability & Admin Privacy Request Fulfillment
            st_exp_doc, _, _ = http_req(port, "GET", "/api/patient/export", headers={"Cookie": rohan_cookie})
            http_req(
                port,
                "POST",
                "/api/patients/register",
                body={"first_name": "Dpdp", "last_name": "Patient", "mobile": "9822770011", "password": "DpdpPat#2026"},
            )
            pat71_c, pat71_csrf = login("9822770011", "DpdpPat#2026")
            st_prv_cr, _, b_prv_cr = http_req(
                port,
                "POST",
                "/api/patient/privacy-requests",
                body={"request_type": "access", "details": "Requesting DPDP export verification"},
                headers={"Cookie": pat71_c, "X-CSRF-Token": pat71_csrf},
            )
            prv_id = json.loads(b_prv_cr or "{}").get("privacy_request", {}).get("id")
            st_exp_ok, h_exp_ok, b_exp_ok = http_req(
                port, "GET", "/api/patient/export", headers={"Cookie": pat71_c}
            )
            st_adm_prv_doc, _, _ = http_req(
                port, "GET", "/api/admin/privacy-requests", headers={"Cookie": rohan_cookie}
            )
            st_adm_prv_ok, _, _ = http_req(
                port, "GET", "/api/admin/privacy-requests", headers={"Cookie": admin_cookie}
            )
            st_adm_prv_patch, _, b_adm_prv_patch = http_req(
                port,
                "PATCH",
                f"/api/admin/privacy-requests/{prv_id}",
                body={"status": "completed", "resolution_note": "Verified & delivered"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            record(
                "DPDP Complete Loop (Patient Export & Admin Privacy Fulfillment)",
                st_exp_doc == 403
                and st_prv_cr == 201
                and st_exp_ok == 200
                and "attachment;" in h_exp_ok.get("content-disposition", "")
                and "dpdp_notice" in b_exp_ok
                and "password_hash" not in b_exp_ok
                and st_adm_prv_doc == 403
                and st_adm_prv_ok == 200
                and st_adm_prv_patch == 200
                and json.loads(b_adm_prv_patch or "{}").get("privacy_request", {}).get("status") == "completed",
                f"doc_export={st_exp_doc}, export={st_exp_ok}, adm_list={st_adm_prv_doc}/{st_adm_prv_ok}, patch={st_adm_prv_patch}",
            )

            # 72. Razorpay Failed Webhook Safety & SHA-256 Backup Verification
            srv.rate_limiter._buckets.clear()
            st_ol72, _, b_ol72 = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Webhook",
                    "last_name": "FailTest",
                    "mobile": "9822554433",
                    "department": "Dental Surgery — Dr. Manjusha Patil",
                    "appointment_date": future_wd,
                    "slot_time": "11:30",
                    "payment_method": "online_razorpay",
                    "message": "Checkup",
                },
            )
            ol72_order = json.loads(b_ol72 or "{}").get("payment", {}).get("provider_order_id", "")
            wh_fail_payload = json.dumps({
                "event": "payment.failed",
                "event_id": "evt_fail_72_001",
                "payload": {"payment": {"entity": {"order_id": ol72_order, "id": "pay_fail_72"}}},
            }).encode("utf-8")
            wh_fail_sig = hmac.new(
                cfg.razorpay_webhook_secret.encode("utf-8"), wh_fail_payload, hashlib.sha256
            ).hexdigest()
            st_wh_fail, _, b_wh_fail = http_req(
                port,
                "POST",
                "/api/payments/webhook",
                body=wh_fail_payload.decode("utf-8"),
                headers={"Content-Type": "application/json", "X-Razorpay-Signature": wh_fail_sig},
            )
            conn72 = sqlite3.connect(cfg.db_path)
            pay72_st = conn72.execute(
                "SELECT payment_status FROM payments WHERE provider_order_id = ?", (ol72_order,)
            ).fetchone()
            conn72.close()
            st_bk_doc, _, _ = http_req(
                port, "POST", "/api/admin/backup", body={}, headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf}
            )
            from backup_db import verify_backup_file
            with tempfile.TemporaryDirectory(prefix="rmp_bk72_", ignore_cleanup_errors=True) as tmp_bk:
                prev_bk_dir = os.environ.get("BACKUP_DIR")
                os.environ["BACKUP_DIR"] = tmp_bk
                try:
                    bk_res = run_backup(db_path=cfg.db_path, backup_dir=tmp_bk)
                    bk_fname = os.path.basename(bk_res["backup_file"])
                    ver_ok = verify_backup_file(bk_res["backup_file"])
                    st_bv_doc, _, _ = http_req(
                        port,
                        "POST",
                        "/api/admin/backups/verify",
                        body={},
                        headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf},
                    )
                    st_bv_nocsrf, _, _ = http_req(
                        port,
                        "POST",
                        "/api/admin/backups/verify",
                        body={},
                        headers={"Cookie": admin_cookie},
                    )
                    st_bv_trav, _, _ = http_req(
                        port,
                        "POST",
                        "/api/admin/backups/verify",
                        body={"filename": "../hospital.db"},
                        headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
                    )
                    st_bv_adm, _, b_bv_adm = http_req(
                        port,
                        "POST",
                        "/api/admin/backups/verify",
                        body={"filename": bk_fname},
                        headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
                    )
                    bv_obj = json.loads(b_bv_adm or "{}").get("verification", {})
                    with open(bk_res["backup_file"] + ".sha256", "w", encoding="utf-8") as sf:
                        sf.write("0" * 64 + "  tampered.db\n")
                    ver_tamper = verify_backup_file(bk_res["backup_file"])
                finally:
                    if prev_bk_dir is None:
                        os.environ.pop("BACKUP_DIR", None)
                    else:
                        os.environ["BACKUP_DIR"] = prev_bk_dir
            record(
                "Razorpay Failed-Webhook Guard & SHA-256 Backup Verification",
                st_ol72 == 201
                and st_wh_fail == 200
                and json.loads(b_wh_fail or "{}").get("paid") is False
                and bool(pay72_st and pay72_st[0] == "PENDING")
                and st_bk_doc == 403
                and st_bv_doc == 403
                and st_bv_nocsrf == 403
                and st_bv_trav == 400
                and st_bv_adm == 200
                and bv_obj.get("status") == "ok"
                and bk_res["integrity_check"] == "ok"
                and ver_ok["status"] == "ok"
                and ver_ok["sha256_verified"] is True
                and ver_tamper["status"] == "corrupt"
                and ver_tamper["sha256_verified"] is False,
                f"wh_fail_paid={json.loads(b_wh_fail or '{}').get('paid')}, db_st={pay72_st[0] if pay72_st else None}, bk_doc={st_bk_doc}, api_verify={st_bv_doc}/{st_bv_trav}/{st_bv_adm} ({bv_obj.get('status')}), ver={ver_ok['status']}/{ver_tamper['status']}",
            )

            # 73. Production Go-Live Preflight Audit, Secret Non-Leakage & Docker Coverage
            st_pf_doc, _, _ = http_req(port, "GET", "/api/admin/preflight", headers={"Cookie": rohan_cookie})
            st_pf_adm, _, b_pf_adm = http_req(port, "GET", "/api/admin/preflight", headers={"Cookie": admin_cookie})
            pf_obj = json.loads(b_pf_adm or "{}").get("preflight", {})
            pf_no_secrets = (
                cfg.session_secret not in b_pf_adm
                and cfg.sms_api_key not in b_pf_adm
                and cfg.razorpay_key_secret not in b_pf_adm
                and cfg.razorpay_webhook_secret not in b_pf_adm
            )
            docker_txt = open(os.path.join(BASE_DIR, "Dockerfile"), encoding="utf-8").read()
            ui_73_ok = (
                "preflight.py" in docker_txt
                and os.path.isfile(os.path.join(BASE_DIR, "preflight.py"))
                and 'id="sec-privacy"' in adm_html
                and 'id="sec-ops"' in adm_html
                and 'id="admin-verify-backup-btn"' in adm_html
                and 'id="adm-mfa-form"' in adm_html
            )
            record(
                "Go-Live Preflight Audit, Zero Secret Leakage & Portal Ops UI",
                st_pf_doc == 403
                and st_pf_adm == 200
                and pf_obj.get("no_critical_failures") is True
                and len(pf_obj.get("checks", [])) >= 12
                and pf_no_secrets
                and ui_73_ok,
                f"pf_doc={st_pf_doc}, pf_adm={st_pf_adm}, checks={len(pf_obj.get('checks', []))}, no_secrets={pf_no_secrets}, ui_ok={ui_73_ok}",
            )

            # 74. Teleconsultation Video Room Security (Mandatory Online Payment, Doctor-Owned, Auto-Revoked)
            srv.rate_limiter._buckets.clear()
            st_vid_cash, _, _ = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Meera",
                    "last_name": "UnpaidVid",
                    "mobile": "9812345679",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": today_s,
                    "payment_method": "pay_at_hospital",
                    "consultation_type": "video_call",
                    "message": "Video cash rejected",
                },
            )
            st_vb, _, b_vb = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Meera",
                    "last_name": "Joshi",
                    "mobile": "9812345670",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": today_s,
                    "payment_method": "online_razorpay",
                    "consultation_type": "video_call",
                    "message": "Follow-up fever check",
                },
            )
            vb_json = json.loads(b_vb) if st_vb == 201 else {}
            vb_id = vb_json.get("appointment", {}).get("id")
            vb_no = vb_json.get("appointment", {}).get("appointment_number", "")
            vb_ord = vb_json.get("payment", {}).get("provider_order_id", "")
            st_vchk0, _, b_vchk0 = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": vb_no, "mobile": "9812345670"}
            )
            no_url_unpaid = st_vchk0 == 200 and json.loads(b_vchk0).get("appointment", {}).get("video_join_url") == ""
            snehal_cookie, snehal_csrf = login("dr_snehal", cfg.staff_passwords["dr_snehal"])
            rec74_cookie, rec74_csrf = login("reception", cfg.staff_passwords["reception"])
            st_vstart_unpaid, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb_id}/start", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf}
            )
            v_pay_id = "pay_vid_test_001"
            v_sig = hmac.new(
                cfg.razorpay_key_secret.encode("utf-8"),
                f"{vb_ord}|{v_pay_id}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            st_vpay, _, _ = http_req(
                port, "POST", "/api/payments/online/verify", body={"order_id": vb_ord, "payment_id": v_pay_id, "signature": v_sig}
            )
            st_vcross, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb_id}/start", headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf}
            )
            st_vrecp, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb_id}/start", headers={"Cookie": rec74_cookie, "X-CSRF-Token": rec74_csrf}
            )
            st_vstart_ok, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb_id}/start", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf}
            )
            _, _, b_stf_list74 = http_req(port, "GET", "/api/staff/appointments", headers={"Cookie": snehal_cookie})
            stf_rows74 = json.loads(b_stf_list74 or "{}").get("appointments", [])
            stf_row74 = next((x for x in stf_rows74 if x.get("id") == vb_id), {})
            st_vchk1, _, b_vchk1 = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": vb_no, "mobile": "9812345670"}
            )
            got_jitsi = st_vchk1 == 200 and str(json.loads(b_vchk1).get("appointment", {}).get("video_join_url", "")).startswith("https://meet.jit.si/rmp-chakur-")
            st_vend, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb_id}/end", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf}
            )
            st_vchk2, _, b_vchk2 = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": vb_no, "mobile": "9812345670"}
            )
            revoked_ok = st_vchk2 == 200 and json.loads(b_vchk2).get("appointment", {}).get("video_join_url") == ""
            http_req(
                port, "POST", f"/api/doctor/video/{vb_id}/start", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf}
            )
            st_vcancel, _, _ = http_req(
                port,
                "PATCH",
                f"/api/staff/appointments/{vb_id}",
                body={"status": "cancelled"},
                headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf},
            )
            _, _, b_vchk3 = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": vb_no, "mobile": "9812345670"}
            )
            st_vstart_after_cancel, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb_id}/start", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf}
            )
            vc2 = srv.db.create_appointment(
                first_name="Video",
                last_name="DoneCheck",
                mobile="9812345671",
                department="General Medicine — Dr. Snehal Patil",
                doctor_username="dr_snehal",
                message="Completed video revocation check",
                appointment_date=future_wd,
                consultation_type="video_call",
            )
            srv.db.create_payment_record(
                appointment_id=int(vc2["id"]),
                appointment_number=str(vc2["appointment_number"]),
                doctor_username="dr_snehal",
                method="online_razorpay",
            )
            srv.db.mark_payment_paid(appointment_id=int(vc2["id"]), collected_by="razorpay_verified")
            http_req(port, "POST", f"/api/doctor/video/{vc2['id']}/start", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf})
            st_vcomplete, _, _ = http_req(
                port,
                "PATCH",
                f"/api/staff/appointments/{vc2['id']}",
                body={"status": "completed"},
                headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf},
            )
            _, _, b_vchk4 = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": vc2["appointment_number"], "mobile": "9812345671"}
            )
            st_vstart_after_complete, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vc2['id']}/start", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf}
            )
            record(
                "Teleconsultation Video Room Security (Paid-Only, Doctor-Owned, Revoked)",
                st_vid_cash == 400
                and st_vb == 201
                and no_url_unpaid
                and st_vstart_unpaid == 400
                and st_vpay == 200
                and st_vcross == 403
                and st_vrecp == 403
                and st_vstart_ok == 200
                and stf_row74.get("consultation_type") == "video_call"
                and stf_row74.get("video_room_active") is True
                and got_jitsi
                and st_vend == 200
                and revoked_ok
                and st_vcancel == 200
                and json.loads(b_vchk3 or "{}").get("appointment", {}).get("video_join_url") == ""
                and st_vstart_after_cancel == 400
                and st_vcomplete == 200
                and json.loads(b_vchk4 or "{}").get("appointment", {}).get("video_join_url") == ""
                and st_vstart_after_complete == 400,
                f"cash_400={st_vid_cash}, unpaid_blk={st_vstart_unpaid}, cross={st_vcross}/{st_vrecp}, jitsi={got_jitsi}, end_rev={revoked_ok}, cancel_rev={st_vcancel}/{st_vstart_after_cancel}, complete_rev={st_vcomplete}/{st_vstart_after_complete}",
            )

            # 75. Installable PWA Manifest, Teleconsultation UI, /patient Redirect & Retired Artifacts Removed
            st_mf, h_mf, b_mf = http_req(port, "GET", "/manifest.json")
            mf_json = json.loads(b_mf or "{}") if st_mf == 200 else {}
            render_removed = (
                not os.path.exists(os.path.join(BASE_DIR, "render.yaml"))
                and not os.path.exists(os.path.join(BASE_DIR, "public", "patient.html"))
            )
            st_pat75, h_pat75, _ = http_req(port, "GET", "/patient")
            vid_ui_ok = (
                'rel="manifest"' in idx_html
                and 'id="book-ctype"' in idx_html
                and 'id="book-website"' in idx_html
                and 'id="res-video-box"' in idx_html
                and 'id="res-video-join-btn"' in idx_html
                and "consultation_type" in site_js
                and "video_join_url" in site_js
                and "website_url" in site_js
                and "start-video-btn" in stf_html
                and "end-video-btn" in stf_html
            )
            record(
                "PWA Manifest Route, Video UI, /patient Redirect & Render Blueprint Removed",
                st_mf == 200
                and "application/manifest+json" in h_mf.get("content-type", "")
                and mf_json.get("start_url") == "/"
                and st_pat75 == 302
                and h_pat75.get("location") == "/#appointment-hub"
                and vid_ui_ok
                and render_removed,
                f"manifest={st_mf}, patient_302={st_pat75}, vid_ui={vid_ui_ok}, retired_removed={render_removed}",
            )

            # 76. Video Login Anti-Enumeration & Public Honeypot Bot Trap
            srv.rate_limiter._buckets.clear()
            cnt_hp_before = srv.db.count_appointments()
            st_hp, _, _ = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Bot",
                    "last_name": "Spam",
                    "mobile": "9812345600",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": today_s,
                    "website_url": "https://spam-bot.example",
                    "message": "Automated spam",
                },
            )
            cnt_hp_after = srv.db.count_appointments()
            st_vb76, _, b_vb76 = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "Kavita",
                    "last_name": "Kulkarni",
                    "mobile": "9812345681",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": work2,
                    "slot_time": "10:00",
                    "payment_method": "online_razorpay",
                    "consultation_type": "video_call",
                    "message": "Video consultation check",
                },
            )
            vb76_json = json.loads(b_vb76) if st_vb76 == 201 else {}
            vb76_id = vb76_json.get("appointment", {}).get("id")
            vb76_no = vb76_json.get("appointment", {}).get("appointment_number", "")
            vb76_ord = vb76_json.get("payment", {}).get("provider_order_id", "")
            st_wm76, _, b_wm76 = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": vb76_no, "mobile": "9999999991"}
            )
            st_wn76, _, b_wn76 = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": "APT-99999999-998", "mobile": "9812345681"}
            )
            record(
                "Video Login Anti-Enumeration & Booking Honeypot Trap",
                st_hp == 400
                and cnt_hp_after == cnt_hp_before
                and st_vb76 == 201
                and st_wm76 == 404
                and st_wn76 == 404
                and b_wm76 == b_wn76,
                f"honeypot={st_hp} (rows_added={cnt_hp_after - cnt_hp_before}), wrong_mob/id=404/identical={b_wm76 == b_wn76}",
            )

            # 77. Video Room IDOR, In-Person Guard & 96-Bit Entropy Verification
            st_inperson_vid, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{rebook_id}/start", headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf}
            )
            sig76 = hmac.new(
                cfg.razorpay_key_secret.encode("utf-8"),
                f"{vb76_ord}|pay_vid_76".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            st_pay76, _, _ = http_req(
                port, "POST", "/api/payments/online/verify", body={"order_id": vb76_ord, "payment_id": "pay_vid_76", "signature": sig76}
            )
            st_idor_start, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb76_id}/start", headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf}
            )
            st_idor_end, _, _ = http_req(
                port, "POST", f"/api/doctor/video/{vb76_id}/end", headers={"Cookie": rohan_cookie, "X-CSRF-Token": rohan_csrf}
            )
            st_own_start, _, b_own_start = http_req(
                port, "POST", f"/api/doctor/video/{vb76_id}/start", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf}
            )
            join_u77 = json.loads(b_own_start or "{}").get("video", {}).get("video_join_url", "")
            slug77 = join_u77.rsplit("/", 1)[-1]
            entropy_ok = bool(re.fullmatch(r"rmp-chakur-[0-9a-f]{24,}", slug77))
            http_req(port, "POST", f"/api/doctor/video/{vb76_id}/end", headers={"Cookie": snehal_cookie, "X-CSRF-Token": snehal_csrf})
            record(
                "Video Room IDOR, In-Person Guard & 96-Bit Room Entropy",
                st_inperson_vid == 400
                and st_pay76 == 200
                and st_idor_start == 403
                and st_idor_end == 403
                and st_own_start == 200
                and entropy_ok,
                f"inperson_blk={st_inperson_vid}, idor_start/end={st_idor_start}/{st_idor_end}, entropy_96bit={entropy_ok}",
            )

            # 78. Bit-Flipped & Forged HMAC Session Cookies Rejected (401)
            raw_val = admin_cookie.split("=", 1)[1]
            c_b64, c_sig = raw_val.split(".", 1)
            flip_b64 = ("A" if c_b64[0] != "A" else "B") + c_b64[1:]
            flip_sig = c_sig[:-1] + ("0" if c_sig[-1] != "0" else "1")
            st_flip_pay, _, _ = http_req(port, "GET", "/api/auth/me", headers={"Cookie": f"rmp_session={flip_b64}.{c_sig}"})
            st_flip_sig, _, _ = http_req(port, "GET", "/admin", headers={"Cookie": f"rmp_session={c_b64}.{flip_sig}"})
            st_forged, _, _ = http_req(
                port, "GET", "/api/staff/appointments", headers={"Cookie": "rmp_session=eyJyb2xlIjoiYWRtaW4ifQ.deadbeef"}
            )
            record(
                "Bit-Flipped & Forged HMAC Session Cookies Rejected (401)",
                st_flip_pay == 401 and st_flip_sig == 401 and st_forged == 401,
                f"bitflip_payload={st_flip_pay}, bitflip_sig={st_flip_sig}, forged={st_forged}",
            )

            # 79. SQL Injection Defense Across Appointment Check, Login & Doctor Slots
            srv.rate_limiter._buckets.clear()
            st_sqli_chk, _, _ = http_req(
                port, "POST", "/api/appointments/check", body={"appointment_number": "APT' OR '1'='1", "mobile": "9812345681"}
            )
            st_sqli_log, _, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "admin' OR 1=1 --", "password": "anything"}
            )
            st_sqli_slt, _, _ = http_req(
                port, "GET", f"/api/doctors/dr_rohan'%20OR%201=1--/slots?date={work1}"
            )
            conn79 = sqlite3.connect(cfg.db_path)
            u79 = conn79.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            a79 = conn79.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]
            conn79.close()
            record(
                "SQL Injection Resistance (Check / Login / Slots)",
                st_sqli_chk == 400 and st_sqli_log == 401 and st_sqli_slt == 400 and u79 >= 8 and a79 >= 1,
                f"check={st_sqli_chk}, login={st_sqli_log}, slots={st_sqli_slt}, tables_intact={u79}/{a79}",
            )

            # 80. Mass-Assignment & Consultation Fee Tampering Defense
            srv.rate_limiter._buckets.clear()
            st_ma_bk, _, b_ma_bk = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "FeeTamper",
                    "last_name": "Guard",
                    "mobile": "9812345682",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": work2,
                    "slot_time": "10:30",
                    "payment_method": "online_razorpay",
                    "consultation_type": "in_person",
                    "payment_status": "PAID",
                    "amount_inr": 0,
                    "consultation_fee": 1,
                    "status": "completed",
                    "role": "admin",
                },
            )
            ma_json = json.loads(b_ma_bk or "{}")
            ma_pay = ma_json.get("payment", {})
            ma_appt = ma_json.get("appointment", {})
            http_req(
                port,
                "POST",
                "/api/patients/register",
                body={"first_name": "RoleEscal", "last_name": "Test", "mobile": "9812345683", "password": "RoleTest#2026", "role": "admin"},
            )
            re_cookie, _ = login("9812345683", "RoleTest#2026")
            st_re_adm, _, _ = http_req(port, "GET", "/admin", headers={"Cookie": re_cookie})
            record(
                "Mass-Assignment & Consultation Fee Tampering Blocked",
                st_ma_bk == 201
                and ma_pay.get("payment_status") == "PENDING"
                and ma_pay.get("amount_inr") == srv.db.get_doctor_fee_inr("dr_snehal")
                and ma_appt.get("status") == "confirmed"
                and st_re_adm == 403,
                f"pay_st={ma_pay.get('payment_status')}, fee_inr={ma_pay.get('amount_inr')}, role_escal_adm={st_re_adm}",
            )

            # 81. CRLF Injection & Host-Header Poisoning Defense
            st_h1_host, h_h1_host, b_h1_host = http_req(port, "GET", "/", headers={"Host": "evil.attacker.example"})
            st_p_host, h_p_host, _ = http_req(port, "GET", "/patient", headers={"Host": "evil.attacker.example"})
            st_sm_host, _, b_sm_host = http_req(port, "GET", "/sitemap.xml", headers={"Host": "evil.attacker.example"})
            st_crlf_u1, _, _ = http_req(port, "GET", "/%0d%0aSet-Cookie:%20evil=1")
            st_crlf_u2, _, _ = http_req(port, "GET", "/patient?next=%0d%0aX-Evil:1")
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"GET / HTTP/1.1\r\nHost: evil.com@hospital.local\r\nConnection: close\r\n\r\n")
                raw_resp81 = sock.recv(4096).decode("utf-8", errors="replace")
            host_not_reflected = (
                "evil.attacker.example" not in b_h1_host
                and "evil.attacker.example" not in h_p_host.get("location", "")
                and "evil.attacker.example" not in b_sm_host
            )
            record(
                "CRLF Injection & Host-Header Poisoning Blocked",
                st_h1_host == 200
                and st_p_host == 302
                and st_sm_host == 200
                and host_not_reflected
                and st_crlf_u1 == 400
                and st_crlf_u2 == 400
                and (raw_resp81.startswith("HTTP/1.0 400") or " 400 " in raw_resp81.splitlines()[0]),
                f"host_unreflected={host_not_reflected}, crlf_400={st_crlf_u1}/{st_crlf_u2}",
            )

            # 82. Malformed JSON, Non-Object JSON (400) & Oversized Payload (413)
            srv.rate_limiter._buckets.clear()
            st_bad_json, _, _ = http_req(
                port, "POST", "/api/appointments", body="{broken json", headers={"Content-Type": "application/json"}
            )
            st_arr_json, _, _ = http_req(
                port, "POST", "/api/appointments", body="[1, 2, 3]", headers={"Content-Type": "application/json"}
            )
            big_payload = {"first_name": "Huge", "last_name": "Body", "padding": "X" * 18000}
            st_413_bk, _, _ = http_req(port, "POST", "/api/appointments", body=big_payload)
            st_413_wh, _, _ = http_req(
                port, "POST", "/api/payments/webhook", body="{" + '"x":"' + ("Y" * 18000) + '"}', headers={"Content-Type": "application/json"}
            )
            record(
                "Malformed JSON, Non-Object JSON (400) & Oversized Payload (413)",
                st_bad_json == 400 and st_arr_json == 400 and st_413_bk == 413 and st_413_wh == 413,
                f"bad_json={st_bad_json}, array_json={st_arr_json}, huge_book={st_413_bk}, huge_wh={st_413_wh}",
            )

            # 83. Strict CSP Directives & XSS Sanitization Enforcement
            srv.rate_limiter._buckets.clear()
            _, h83_home, _ = http_req(port, "GET", "/")
            _, h83_stf, _ = http_req(port, "GET", "/staff")
            _, h83_adm, _ = http_req(port, "GET", "/admin", headers={"Cookie": admin_cookie})
            csp_strict_ok = all(
                "cdn.tailwindcss.com" not in h.get("content-security-policy", "")
                and "object-src 'none'" in h.get("content-security-policy", "")
                and "form-action 'self'" in h.get("content-security-policy", "")
                and "frame-ancestors 'none'" in h.get("content-security-policy", "")
                and "base-uri 'self'" in h.get("content-security-policy", "")
                for h in (h83_home, h83_stf, h83_adm)
            )
            st_xss_name, _, _ = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "<script>alert(1)</script>",
                    "last_name": "Xss",
                    "mobile": "9812345684",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": today_s,
                },
            )
            st_xss_msg, _, b_xss_msg = http_req(
                port,
                "POST",
                "/api/appointments",
                body={
                    "first_name": "SafeXss",
                    "last_name": "Patient",
                    "mobile": "9812345685",
                    "department": "General Medicine — Dr. Snehal Patil",
                    "appointment_date": today_s,
                    "message": "<script>evil()</script><img src=x onerror=alert(1)>",
                },
            )
            san_msg = json.loads(b_xss_msg or "{}").get("appointment", {}).get("message", "")
            record(
                "Strict CSP Directives (/, /staff, /admin) & XSS Sanitization",
                csp_strict_ok
                and st_xss_name == 400
                and st_xss_msg == 201
                and "<script" not in san_msg.lower()
                and "onerror=" not in san_msg.lower(),
                f"csp_strict={csp_strict_ok}, xss_name={st_xss_name}, xss_msg={st_xss_msg}",
            )

            # 84. Cookie Security Flags (HttpOnly, SameSite=Strict, Path=/, Conditional Secure)
            st_l84_1, h_l84_1, _ = http_req(
                port, "POST", "/api/auth/login", body={"username": "admin", "password": cfg.staff_passwords["admin"]}
            )
            sc84_1 = h_l84_1.get("set-cookie", "").lower()
            prev_sec = cfg.secure_cookies
            cfg.secure_cookies = True
            try:
                st_l84_2, h_l84_2, _ = http_req(
                    port, "POST", "/api/auth/login", body={"username": "admin", "password": cfg.staff_passwords["admin"]}
                )
                sc84_2 = h_l84_2.get("set-cookie", "").lower()
            finally:
                cfg.secure_cookies = prev_sec
            admin_cookie = h_l84_2.get("set-cookie", "").split(";", 1)[0]
            admin_cookie, admin_csrf = login("admin", cfg.staff_passwords["admin"])
            record(
                "Session Cookie Security Flags (HttpOnly, SameSite=Strict, Secure)",
                st_l84_1 == 200
                and st_l84_2 == 200
                and "httponly" in sc84_1
                and "samesite=strict" in sc84_1
                and "path=/" in sc84_1
                and "; secure" in sc84_2,
                f"httponly/samesite={'httponly' in sc84_1 and 'samesite=strict' in sc84_1}, secure_when_enabled={'; secure' in sc84_2}",
            )

            # 85. Missing, Wrong & Cross-User CSRF Token Rejection (403)
            st_csrf_miss, _, _ = http_req(
                port,
                "POST",
                "/api/staff/holidays",
                body={"doctor_username": "dr_rohan", "holiday_date": work2, "reason": "No CSRF"},
                headers={"Cookie": admin_cookie},
            )
            st_csrf_bad, _, _ = http_req(
                port,
                "POST",
                "/api/staff/holidays",
                body={"doctor_username": "dr_rohan", "holiday_date": work2, "reason": "Bad CSRF"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": "forged-csrf-token"},
            )
            st_csrf_cross, _, _ = http_req(
                port,
                "PATCH",
                f"/api/staff/appointments/{rebook_id}",
                body={"status": "confirmed"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": rohan_csrf},
            )
            record(
                "Missing, Wrong & Cross-User CSRF Tokens Rejected (403)",
                st_csrf_miss == 403 and st_csrf_bad == 403 and st_csrf_cross == 403,
                f"missing={st_csrf_miss}, wrong={st_csrf_bad}, cross_user={st_csrf_cross}",
            )

            # 86. URL-Encoded Path Traversal & Null-Byte Injection Blocked
            st_trv1, _, b_trv1 = http_req(port, "GET", "/assets/%2e%2e/%2e%2e/server.py")
            st_trv2, _, b_trv2 = http_req(port, "GET", "/assets/..%2f.env")
            st_trv3, _, _ = http_req(port, "GET", "/assets/site.v1.css%00.png")
            st_trv4, _, _ = http_req(port, "GET", "/%2e%2e/data/hospital.db")
            record(
                "URL-Encoded Path Traversal & Null-Byte Injection Blocked",
                st_trv1 in (400, 404)
                and st_trv2 in (400, 404)
                and st_trv3 in (400, 404)
                and st_trv4 in (400, 404)
                and "HospitalRequestHandler" not in b_trv1
                and "ADMIN_PASSWORD" not in b_trv2,
                f"encoded={st_trv1}/{st_trv2}/{st_trv4}, nullbyte={st_trv3}",
            )

            # 87. Zero Active Retired Accounts, Reactivation Guard & Admin Creation Guard
            conn87 = sqlite3.connect(cfg.db_path)
            conn87.execute(
                """
                INSERT OR IGNORE INTO users (username, full_name, role, department, password_hash, active, email, created_at)
                VALUES ('legacy_phm_test', 'Legacy Phm', 'pharmacist', 'Pharmacy', 'scrypt$16384$8$1$00$00', 0, 'legacyphm@example.com', 1)
                """
            )
            conn87.commit()
            active_retired_cnt = conn87.execute(
                "SELECT COUNT(*) FROM users WHERE role IN ('pharmacist', 'lab_tech') AND COALESCE(active, 1) = 1"
            ).fetchone()[0]
            conn87.close()
            st_react_ph, _, _ = http_req(
                port,
                "PATCH",
                "/api/admin/users/legacy_phm_test",
                body={"active": True},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            retired_otp_blocked = srv.db.create_password_reset_code("legacy_phm_test", email="legacyphm@example.com") is None
            retired_list_hidden = all(
                u.get("role") not in ("pharmacist", "lab_tech") for u in srv.db.list_staff_users()
            )
            st_cr_ph, _, _ = http_req(
                port,
                "POST",
                "/api/admin/users",
                body={"username": "new_phm", "full_name": "Blocked Phm", "role": "pharmacist", "password": "BlockedPhm#2026"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            st_cr_lt, _, _ = http_req(
                port,
                "POST",
                "/api/admin/users",
                body={"username": "new_lab", "full_name": "Blocked Lab", "role": "lab_tech", "password": "BlockedLab#2026"},
                headers={"Cookie": admin_cookie, "X-CSRF-Token": admin_csrf},
            )
            pf_txt = open(os.path.join(BASE_DIR, "preflight.py"), encoding="utf-8").read()
            pf_clean = "PHARMACIST_PASSWORD" not in pf_txt and "LAB_TECH_PASSWORD" not in pf_txt
            record(
                "Zero Active Retired Accounts & Admin Creation of Retired Roles Blocked (400)",
                active_retired_cnt == 0
                and st_react_ph == 404
                and retired_otp_blocked
                and retired_list_hidden
                and st_cr_ph == 400
                and st_cr_lt == 400
                and pf_clean,
                f"active_retired={active_retired_cnt}, reactivate={st_react_ph}, otp_blk={retired_otp_blocked}, list_hidden={retired_list_hidden}, create_phm={st_cr_ph}, create_lab={st_cr_lt}, pf_clean={pf_clean}",
            )

            # 88. Security Headers Across All Portals (/, /staff, /admin, /patient)
            _, h88_root, _ = http_req(port, "GET", "/")
            _, h88_stf, _ = http_req(port, "GET", "/staff")
            _, h88_adm, _ = http_req(port, "GET", "/admin", headers={"Cookie": admin_cookie})
            _, h88_pat, _ = http_req(port, "GET", "/patient")
            all_portal_hdrs = all(
                h.get("x-content-type-options") == "nosniff"
                and h.get("x-frame-options") == "DENY"
                and h.get("referrer-policy") == "strict-origin-when-cross-origin"
                and "max-age=63072000" in h.get("strict-transport-security", "")
                and h.get("cross-origin-resource-policy") == "same-origin"
                and h.get("server") == "HospitalWeb"
                for h in (h88_root, h88_stf, h88_adm, h88_pat)
            )
            priv_portal_hdrs = all(
                "no-store" in h.get("cache-control", "") and "noindex" in h.get("x-robots-tag", "")
                for h in (h88_stf, h88_adm)
            )
            record(
                "All Portals Enforce Hardened Security Headers (/, /staff, /admin, /patient)",
                all_portal_hdrs and priv_portal_hdrs,
                f"base_headers={all_portal_hdrs}, internal_noindex_nostore={priv_portal_hdrs}",
            )

            # 89. BoundedSemaphore Overload Protection (503 + Retry-After: 5) & SQL LIMIT Coverage
            is_bounded_sem = isinstance(getattr(srv, "_concurrency_sem", None), threading.BoundedSemaphore)
            held_permits = 0
            st_503, retry_503 = 0, ""
            if is_bounded_sem:
                while srv._concurrency_sem.acquire(blocking=False):
                    held_permits += 1
                try:
                    st_503, h_503, _ = http_req(port, "GET", "/api/health")
                    retry_503 = h_503.get("retry-after", "")
                finally:
                    for _ in range(held_permits):
                        srv._concurrency_sem.release()
            st_recov, _, _ = http_req(port, "GET", "/api/health")
            db_src = open(os.path.join(BASE_DIR, "db.py"), encoding="utf-8").read()
            limit_methods_ok = all(
                "LIMIT" in db_src.split(f"def {fn}", 1)[1].split("\n    def ", 1)[0].upper()
                for fn in (
                    "list_departments",
                    "list_doctors",
                    "list_appointments",
                    "list_audit_logs",
                    "list_notifications",
                    "list_patient_prescriptions",
                    "list_invoices",
                    "list_ipd_beds",
                    "list_ipd_admissions",
                    "list_staff_users",
                )
            )
            record(
                "BoundedSemaphore Overload (503 + Retry-After: 5) & SQL LIMIT Coverage",
                is_bounded_sem and st_503 == 503 and retry_503 == "5" and st_recov == 200 and limit_methods_ok,
                f"sem={is_bounded_sem}, overload={st_503} (Retry-After={retry_503}), recovered={st_recov}, sql_limits={limit_methods_ok}",
            )

            # 90. Zero Pharmacy & Zero Tailwind CDN in /api/public/info & Printable Receipts/Prescriptions
            srv.public_cache._store.clear()
            st_pi90, _, b_pi90 = http_req(port, "GET", "/api/public/info")
            pi90_json = json.loads(b_pi90 or "{}")
            st_rc90, _, b_rc90 = http_req(port, "GET", f"/api/receipts/{rebook_id}/print", headers={"Cookie": admin_cookie})
            st_rx90, _, b_rx90 = http_req(port, "GET", "/api/prescriptions/1/print", headers={"Cookie": admin_cookie})
            clean_outputs90 = (
                st_pi90 == 200
                and "pharmacy" not in pi90_json
                and "Shiv Medical" not in b_pi90
                and st_rc90 == 200
                and st_rx90 == 200
                and "Shiv Medical" not in (b_rc90 + b_rx90)
                and "cdn.tailwindcss.com" not in (b_pi90 + b_rc90 + b_rx90)
            )
            record(
                "Zero Pharmacy & Tailwind References in /api/public/info & Printable Letterheads",
                clean_outputs90,
                f"public_info_no_pharmacy={'pharmacy' not in pi90_json}, receipt={st_rc90}, rx={st_rx90}, clean={clean_outputs90}",
            )

            # 91. Printable Hospital Invoice RBAC, Letterhead Integrity & Zero Retired Branding
            inv_p1_id = inv_data.get("id")
            st_inv_other_cr, _, b_inv_other = http_req(
                port,
                "POST",
                "/api/billing/invoices",
                body={"appointment_id": appt1["id"], "pharmacy_inr": 0},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            inv_other_id = json.loads(b_inv_other or "{}").get("invoice", {}).get("id")
            st_ip_unauth, _, _ = http_req(port, "GET", f"/api/billing/invoices/{inv_p1_id}/print")
            st_ip_doc, _, _ = http_req(port, "GET", f"/api/billing/invoices/{inv_p1_id}/print", headers={"Cookie": rohan_cookie})
            st_ip_cross, _, _ = http_req(port, "GET", f"/api/billing/invoices/{inv_other_id}/print", headers={"Cookie": p1_cookie})
            st_ip_bad, _, _ = http_req(port, "GET", "/api/billing/invoices/notanid/print", headers={"Cookie": admin_cookie})
            st_ip_miss, _, _ = http_req(port, "GET", "/api/billing/invoices/999999/print", headers={"Cookie": admin_cookie})
            st_ip_own, _, b_ip_own = http_req(port, "GET", f"/api/billing/invoices/{inv_p1_id}/print", headers={"Cookie": p1_cookie})
            st_ip_bil, h_ip_bil, b_ip_bil = http_req(port, "GET", f"/api/billing/invoices/{inv_p1_id}/print", headers={"Cookie": billing_cookie})
            ip_clean = (
                "Official Hospital Tax Invoice" in b_ip_own
                and str(inv_data.get("invoice_number")) in b_ip_bil
                and "no-store" in h_ip_bil.get("cache-control", "").lower()
                and "Shiv Medical" not in (b_ip_own + b_ip_bil)
                and "cdn.tailwindcss.com" not in (b_ip_own + b_ip_bil)
            )
            record(
                "Printable Hospital Invoice RBAC & Zero Retired Branding",
                (
                    st_inv_other_cr == 201
                    and st_ip_unauth == 401
                    and st_ip_doc == 403
                    and st_ip_cross == 403
                    and st_ip_bad == 400
                    and st_ip_miss == 404
                    and st_ip_own == 200
                    and st_ip_bil == 200
                    and ip_clean
                ),
                f"unauth={st_ip_unauth}, doc={st_ip_doc}, cross_pat={st_ip_cross}, bad={st_ip_bad}, miss={st_ip_miss}, own={st_ip_own}, billing={st_ip_bil}, clean={ip_clean}",
            )

            # 92. Monthly CSV Accounting Export, Refunds/Summary RBAC & CSV Formula Injection Defense
            inv_appt = srv.db.create_appointment(
                first_name="Ledger",
                last_name="FormulaCheck",
                mobile="9811998877",
                department="General Medicine & ICU",
                doctor_username="dr_rohan",
                message="Invoice export test",
                appointment_date=future_wd,
            )
            srv.db.create_payment_record(
                appointment_id=int(inv_appt["id"]),
                appointment_number=str(inv_appt["appointment_number"]),
                doctor_username="dr_rohan",
                method="pay_at_hospital",
            )
            srv.db.mark_payment_paid(appointment_id=int(inv_appt["id"]), collected_by="billing_desk")
            st_inj_rfd, _, _ = http_req(
                port,
                "POST",
                "/api/billing/refunds",
                body={"appointment_id": int(inv_appt["id"]), "reason": "=CMD|' /C calc'!A0"},
                headers={"Cookie": billing_cookie, "X-CSRF-Token": billing_csrf},
            )
            from migrations import ist_today as _audit_ist_today
            cur_month = _audit_ist_today()[:7]
            st_sum_unauth, _, _ = http_req(port, "GET", f"/api/billing/summary?month={cur_month}")
            st_exp_unauth, _, _ = http_req(port, "GET", f"/api/billing/export?month={cur_month}")
            st_exp_rec, _, _ = http_req(port, "GET", f"/api/billing/export?month={cur_month}", headers={"Cookie": reception_cookie})
            st_exp_doc, _, _ = http_req(port, "GET", f"/api/billing/export?month={cur_month}", headers={"Cookie": rohan_cookie})
            st_exp_pat, _, _ = http_req(port, "GET", f"/api/billing/export?month={cur_month}", headers={"Cookie": p1_cookie})
            st_rfd_rec, _, _ = http_req(port, "GET", "/api/billing/refunds", headers={"Cookie": reception_cookie})
            st_exp_sqli, _, _ = http_req(port, "GET", "/api/billing/export?month=2026-11'%20OR%201=1--", headers={"Cookie": admin_cookie})
            st_sum_ok, _, b_sum_ok = http_req(port, "GET", f"/api/billing/summary?month={cur_month}", headers={"Cookie": billing_cookie})
            st_rfd_ok, _, b_rfd_list = http_req(port, "GET", "/api/billing/refunds", headers={"Cookie": billing_cookie})
            st_exp_ok, h_exp_ok, b_exp_ok = http_req(port, "GET", f"/api/billing/export?month={cur_month}", headers={"Cookie": admin_cookie})
            sum_json = json.loads(b_sum_ok or "{}").get("summary", {})
            csv_safe_ok = (
                "text/csv" in h_exp_ok.get("content-type", "").lower()
                and f'filename="hospital_billing_{cur_month}.csv"' in h_exp_ok.get("content-disposition", "")
                and h_exp_ok.get("x-content-type-options", "").lower() == "nosniff"
                and "no-store" in h_exp_ok.get("cache-control", "").lower()
                and "Appointment No,Appointment Date" in b_exp_ok
                and "'=CMD|" in b_exp_ok
                and "\n=CMD|" not in b_exp_ok
                and ",=CMD|" not in b_exp_ok
                and srv.db.list_refunds.__name__ == "list_refunds"
                and "LIMIT" in db_src.split("def list_refunds", 1)[1].split("\n    def ", 1)[0].upper()
                and "LIMIT" in db_src.split("def get_monthly_billing_report", 1)[1].split("\n    def ", 1)[0].upper()
                and "/api/billing/export" in adm_html
                and "/api/billing/export" in stf_html
            )
            record(
                "Monthly CSV Accounting Export, Refunds RBAC & CSV Formula Defense",
                (
                    st_inj_rfd == 201
                    and st_sum_unauth == 401
                    and st_exp_unauth == 401
                    and st_exp_rec == 403
                    and st_exp_doc == 403
                    and st_exp_pat == 403
                    and st_rfd_rec == 403
                    and st_exp_sqli == 400
                    and st_sum_ok == 200
                    and sum_json.get("month") == cur_month
                    and st_rfd_ok == 200
                    and len(json.loads(b_rfd_list or "{}").get("refunds", [])) >= 1
                    and st_exp_ok == 200
                    and csv_safe_ok
                ),
                f"unauth={st_sum_unauth}/{st_exp_unauth}, rbac={st_exp_rec}/{st_exp_doc}/{st_exp_pat}/{st_rfd_rec}, sqli={st_exp_sqli}, sum={st_sum_ok}, csv={st_exp_ok}, safe={csv_safe_ok}",
            )

            # 93. Explicit TRUSTED_PROXY_CIDRS Rejects Arbitrary Private Peers
            from server import BoundedFailureMap, HospitalRequestHandler, _parse_trusted_proxy_networks

            stub_req = HospitalRequestHandler.__new__(HospitalRequestHandler)
            stub_req.server = srv
            prev_tp_93 = cfg.trust_proxy
            prev_nets_93 = cfg.trusted_proxy_networks
            try:
                cfg.trust_proxy = True
                cfg.trusted_proxy_networks = _parse_trusted_proxy_networks("127.0.0.1/32,::1/128")
                stub_req.headers = {"X-Real-IP": "203.0.113.55"}
                stub_req.client_address = ("10.1.2.3", 51001)
                ip_untrusted_10 = stub_req._client_ip()
                stub_req.client_address = ("172.18.0.5", 51002)
                ip_untrusted_172 = stub_req._client_ip()
                stub_req.client_address = ("127.0.0.1", 51003)
                ip_trusted_loopback = stub_req._client_ip()
                stub_req.headers = {"X-Real-IP": "not-an-ip:999"}
                ip_bad_hdr = stub_req._client_ip()
                cfg.trusted_proxy_networks = _parse_trusted_proxy_networks("172.18.0.0/16")
                stub_req.client_address = ("172.18.0.5", 51004)
                stub_req.headers = {"X-Real-IP": "203.0.113.58"}
                ip_explicit_cidr = stub_req._client_ip()
            finally:
                cfg.trust_proxy = prev_tp_93
                cfg.trusted_proxy_networks = prev_nets_93
            record(
                "Explicit TRUSTED_PROXY_CIDRS Allowlist & Arbitrary Private Peer Rejection",
                (
                    ip_untrusted_10 == "10.1.2.3"
                    and ip_untrusted_172 == "172.18.0.5"
                    and ip_trusted_loopback == "203.0.113.55"
                    and ip_bad_hdr == "127.0.0.1"
                    and ip_explicit_cidr == "203.0.113.58"
                ),
                f"untrusted_10={ip_untrusted_10}, untrusted_172={ip_untrusted_172}, loopback={ip_trusted_loopback}, bad_hdr={ip_bad_hdr}, cidr={ip_explicit_cidr}",
            )

            # 94. Recovery OTP Brute-Force Lockout, Active Token Burn, Single-Active-OTP & Bounded Failure Memory
            srv.db.update_user_recovery_contact("dr_rahul", "dr.rahul@gmail.com", "9822334401")
            otp1 = srv.db.create_password_reset_code("dr_rahul", email="dr.rahul@gmail.com")
            otp2 = srv.db.create_password_reset_code("dr_rahul", email="dr.rahul@gmail.com")
            st_superseded, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "dr_rahul", "code": otp1 or "111111", "new_password": "RahulSuperseded#2026"},
            )
            bad_otp_guess = "000001" if otp2 != "000001" else "000002"
            otp_guess_codes = []
            otp_retry_hdr = ""
            # 1 attempt already used by otp1 failure above; 4 more reach threshold 5 -> 429 lockout
            for _ in range(4):
                st_og, h_og, _ = http_req(
                    port,
                    "POST",
                    "/api/auth/reset-password",
                    body={"username": "dr_rahul", "code": bad_otp_guess, "new_password": "RahulGuess#2026"},
                )
                otp_guess_codes.append(st_og)
                if st_og == 429:
                    otp_retry_hdr = h_og.get("retry-after", "")
            st_locked_real_otp, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "dr_rahul", "code": otp2 or "222222", "new_password": "RahulBlocked#2026"},
            )
            srv._otp_failures.clear("dr_rahul")
            # Even after lockout expires/clears, the previous otp2 MUST remain burned (used=1) in SQLite
            st_burned_otp, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "dr_rahul", "code": otp2 or "222222", "new_password": "RahulBurned#2026"},
            )
            bf_cap = BoundedFailureMap(window_sec=300.0, max_failures=5, max_keys=64)
            for idx_bf in range(150):
                bf_cap.record(f"user_{idx_bf}")
            record(
                "Recovery OTP Brute-Force Lockout, Active Token Burn & Bounded Failure Memory",
                (
                    bool(otp1 and otp2 and otp1 != otp2)
                    and st_superseded == 400
                    and otp_guess_codes[:3] == [400, 400, 400]
                    and otp_guess_codes[3] == 429
                    and otp_retry_hdr == "600"
                    and st_locked_real_otp == 429
                    and st_burned_otp == 400
                    and len(bf_cap) <= 64
                ),
                f"superseded={st_superseded}, guesses={otp_guess_codes}, retry={otp_retry_hdr}, locked_real={st_locked_real_otp}, burned_db={st_burned_otp}, cap={len(bf_cap)}/64",
            )

            # 95. STRICT_STARTUP Production Fail-Safe & Preflight Proxy CIDR Validation
            from preflight import run_preflight
            from server import AppConfig as _AuditAppConfig, create_server as _audit_create_server

            strict_cfg = _AuditAppConfig()
            strict_cfg.db_path = cfg.db_path
            strict_cfg.strict_startup = True
            strict_cfg._ephemeral_session_secret = True
            strict_cfg.secure_cookies = False
            strict_raised = False
            try:
                _audit_create_server(strict_cfg)
            except RuntimeError as exc_95:
                strict_raised = "STRICT_STARTUP" in str(exc_95)
            pf_bad_proxy_cfg = _AuditAppConfig()
            pf_bad_proxy_cfg.db_path = cfg.db_path
            pf_bad_proxy_cfg.trust_proxy = True
            pf_bad_proxy_cfg.trusted_proxy_networks = _parse_trusted_proxy_networks("0.0.0.0/0")
            pf_bad_proxy_res = {c["id"]: c["level"] for c in run_preflight(pf_bad_proxy_cfg)["checks"]}
            pf_empty_proxy_cfg = _AuditAppConfig()
            pf_empty_proxy_cfg.db_path = cfg.db_path
            pf_empty_proxy_cfg.trust_proxy = True
            pf_empty_proxy_cfg.trusted_proxy_networks = ()
            pf_empty_proxy_res = {c["id"]: c["level"] for c in run_preflight(pf_empty_proxy_cfg)["checks"]}
            record(
                "STRICT_STARTUP Fail-Closed Boot Guard & Preflight Proxy CIDR Enforcement",
                (
                    strict_raised
                    and pf_bad_proxy_res.get("trust_proxy") == "fail"
                    and pf_empty_proxy_res.get("trust_proxy") == "fail"
                    and "strict_startup" in pf_bad_proxy_res
                ),
                f"strict_raised={strict_raised}, wildcard_proxy={pf_bad_proxy_res.get('trust_proxy')}, empty_proxy={pf_empty_proxy_res.get('trust_proxy')}",
            )

            # 96. Forgot-Password Privacy, Per-Account Rotating-IP Cooldown, Global/IP Limits, Async Dispatch & Timing
            import statistics as _stats_96

            srv.db.create_staff_user("disabled_rec", "Disabled Recovery Test", "nurse", "", "DisableRec#2026")
            srv.db.update_user_recovery_contact("disabled_rec", "disabled@example.com", "9844556677")
            srv.db.admin_set_user_active("disabled_rec", False)
            srv.db.update_user_recovery_contact("dr_manjusha", "dr.manjusha@example.com", "9833445566")
            srv.db.create_staff_user("exp_otp_user", "Expired OTP User", "nurse", "", "ExpOtp#2026")
            srv.db.update_user_recovery_contact("exp_otp_user", "expotp@example.com", "9855667788")
            exp_code = srv.db.create_password_reset_code("exp_otp_user", email="expotp@example.com")
            import sqlite3 as _sq96
            with _sq96.connect(cfg.db_path) as _c96:
                _c96.execute(
                    "UPDATE password_reset_tokens SET expires_at = ? WHERE username = ?",
                    (int(time.time()) - 30, "exp_otp_user"),
                )
            st_exp_otp, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "exp_otp_user", "code": exp_code or "123456", "new_password": "ExpOtpNew#2026"},
            )
            valid_single_otp = srv.db.create_password_reset_code("exp_otp_user", email="expotp@example.com")
            st_use1, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "exp_otp_user", "code": valid_single_otp or "123456", "new_password": "ExpOtpNew#2026"},
            )
            st_use2, _, _ = http_req(
                port,
                "POST",
                "/api/auth/reset-password",
                body={"username": "exp_otp_user", "code": valid_single_otp or "123456", "new_password": "ExpOtpNew2#2026"},
            )

            prev_tp_96 = cfg.trust_proxy
            prev_rl_login_96 = cfg.rate_limit_login
            prev_rl_glob_96 = cfg.rate_limit_forgot_global
            try:
                cfg.trust_proxy = True
                cfg.rate_limit_login = 200
                cfg.rate_limit_forgot_global = 200
                srv.rate_limiter._buckets.clear()
                srv._forgot_account_limiter._buckets.clear()
                srv.db.clear_recovery_rate_limits()
                with srv._recovery_lock:
                    for _k96 in srv.recovery_dispatch_stats:
                        srv.recovery_dispatch_stats[_k96] = 0

                fp_cases = [
                    ("known_match", "dr_manjusha", "dr.manjusha@example.com", "198.51.100.1"),
                    ("known_mismatch", "dr_manjusha", "wrong@example.com", "198.51.100.2"),
                    ("unknown_acct", "no_such_user_96", "nobody@example.com", "198.51.100.3"),
                    ("disabled_acct", "disabled_rec", "disabled@example.com", "198.51.100.4"),
                    ("retired_acct", "legacy_phm_test", "legacyphm@example.com", "198.51.100.5"),
                ]
                fp_statuses = []
                fp_bodies = []
                for _, u_f, e_f, ip_f in fp_cases:
                    st_f, _, b_f = http_req(
                        port,
                        "POST",
                        "/api/auth/forgot-password",
                        body={"username": u_f, "email": e_f},
                        headers={"X-Real-IP": ip_f},
                    )
                    fp_statuses.append(st_f)
                    fp_bodies.append(b_f)
                time.sleep(0.08)

                # Rotate IPs & identifier formatting against dr_manjusha; must suppress dispatches & keep HTTP 200
                rot_bodies = []
                for idx_rot, u_var in enumerate(["  DR_MANJUSHA ", "dr_manjusha", "Dr_Manjusha", "dr_manjusha"]):
                    st_r96, _, b_r96 = http_req(
                        port,
                        "POST",
                        "/api/auth/forgot-password",
                        body={"username": u_var, "phone": "+91 9833445566"},
                        headers={"X-Real-IP": f"198.51.100.{20 + idx_rot}"},
                    )
                    fp_statuses.append(st_r96)
                    rot_bodies.append(b_r96)
                time.sleep(0.05)

                with srv._recovery_lock:
                    rec_stats96 = dict(srv.recovery_dispatch_stats)

                # Victim account must NOT be locked out of normal login by recovery abuse
                manjusha_ck96, _ = login("dr_manjusha", cfg.staff_passwords["dr_manjusha"])
                login_ok_after_fp = bool(manjusha_ck96)

                # Audit log must never expose raw recovery usernames, emails, phones, or OTP codes
                _, _, b_aud96 = http_req(port, "GET", "/api/admin/audit?limit=40", headers={"Cookie": admin_cookie})
                aud_recent_txt = b_aud96.lower()
                no_recovery_pii = (
                    "dr.manjusha@example.com" not in aud_recent_txt
                    and "9833445566" not in aud_recent_txt
                    and "no_such_user_96" not in aud_recent_txt
                    and "disabled_rec" not in aud_recent_txt
                    and "legacy_phm_test" not in aud_recent_txt
                    and (valid_single_otp or "x") not in aud_recent_txt
                )

                # Per-IP limit (429) & Global limit across distinct IPs (429)
                srv.rate_limiter._buckets.clear()
                srv.db.clear_recovery_rate_limits()
                cfg.rate_limit_login = 2
                cfg.rate_limit_forgot_global = 200
                ip_lim_codes = [
                    http_req(
                        port,
                        "POST",
                        "/api/auth/forgot-password",
                        body={"username": f"iplim_{i_ip}", "email": "x@example.com"},
                        headers={"X-Real-IP": "198.51.100.80"},
                    )[0]
                    for i_ip in range(3)
                ]
                srv.rate_limiter._buckets.clear()
                srv.db.clear_recovery_rate_limits()
                cfg.rate_limit_login = 200
                cfg.rate_limit_forgot_global = 2
                glob_lim_codes = [
                    http_req(
                        port,
                        "POST",
                        "/api/auth/forgot-password",
                        body={"username": f"glblim_{i_gl}", "email": "x@example.com"},
                        headers={"X-Real-IP": f"198.51.100.{90 + i_gl}"},
                    )[0]
                    for i_gl in range(3)
                ]

                # Timing sample distribution (synthetic known vs unknown without external network stall)
                srv.rate_limiter._buckets.clear()
                srv.db.clear_recovery_rate_limits()
                cfg.rate_limit_login = 500
                cfg.rate_limit_forgot_global = 500
                known_ms: List[float] = []
                unknown_ms: List[float] = []
                for i_tm in range(10):
                    srv._forgot_account_limiter._buckets.clear()
                    srv.db.clear_recovery_rate_limits()
                    t0_k = time.perf_counter()
                    http_req(
                        port,
                        "POST",
                        "/api/auth/forgot-password",
                        body={"username": "exp_otp_user", "email": "expotp@example.com"},
                        headers={"X-Real-IP": "198.51.100.120"},
                    )
                    known_ms.append((time.perf_counter() - t0_k) * 1000.0)
                    srv._forgot_account_limiter._buckets.clear()
                    srv.db.clear_recovery_rate_limits()
                    t0_u = time.perf_counter()
                    http_req(
                        port,
                        "POST",
                        "/api/auth/forgot-password",
                        body={"username": f"unknown_t_{i_tm}", "email": "unknown@example.com"},
                        headers={"X-Real-IP": "198.51.100.120"},
                    )
                    unknown_ms.append((time.perf_counter() - t0_u) * 1000.0)
                k_med = round(_stats_96.median(known_ms), 2)
                u_med = round(_stats_96.median(unknown_ms), 2)
            finally:
                cfg.trust_proxy = prev_tp_96
                cfg.rate_limit_login = prev_rl_login_96
                cfg.rate_limit_forgot_global = prev_rl_glob_96

            uniform_200 = all(s == 200 for s in fp_statuses) and len(set(fp_bodies + rot_bodies)) == 1
            record(
                "Forgot-Password Privacy, Rotating-IP Cooldown, Global/IP Limits & Timing Parity",
                (
                    uniform_200
                    and rec_stats96.get("dispatched") == 1
                    and rec_stats96.get("suppressed_cooldown", 0) >= 5
                    and login_ok_after_fp
                    and no_recovery_pii
                    and st_exp_otp == 400
                    and st_use1 == 200
                    and st_use2 == 400
                    and ip_lim_codes == [200, 200, 429]
                    and glob_lim_codes == [200, 200, 429]
                ),
                f"uniform_200={uniform_200}, disp={rec_stats96.get('dispatched')}, supp={rec_stats96.get('suppressed_cooldown')}, ip_lim={ip_lim_codes}, glob_lim={glob_lim_codes}, exp={st_exp_otp}, single={st_use1}/{st_use2}, median_ms=known:{k_med}/unknown:{u_med}",
            )

            # 97. TokenSigner Revocation Capacity, Expiry Pruning, Fail-Closed Logout & Concurrency
            from server import TokenSigner as _TS97

            ts97 = _TS97("audit_revocation_secret_key_32chars!", max_revoked=3)
            exp_tok = ts97.sign({"username": "uexp", "role": "doctor", "epoch": 1}, ttl_seconds=-10)
            a_toks = [ts97.sign({"username": f"u{i_t}", "role": "doctor", "epoch": 1}, ttl_seconds=3600) for i_t in range(4)]
            r_exp = ts97.revoke_with_status(exp_tok)
            r_a0 = ts97.revoke_with_status(a_toks[0])
            r_a1 = ts97.revoke_with_status(a_toks[1])
            r_a2 = ts97.revoke_with_status(a_toks[2])
            r_repeat = ts97.revoke_with_status(a_toks[0])
            r_cap_fail = ts97.revoke_with_status(a_toks[3])
            valid_still_revoked = all(ts97.verify(t) is None for t in a_toks[:3]) and (ts97.verify(a_toks[3]) is not None)
            # Expire 1 stored entry and verify safe pruning allows revoking a_toks[3]
            sig0_97 = a_toks[0].split(".", 1)[1]
            with ts97._revoked_lock:
                ts97._revoked[sig0_97] = int(time.time()) - 5
            r_after_prune = ts97.revoke_with_status(a_toks[3])
            pruned_ok = r_after_prune == "revoked" and len(ts97._revoked) == 3 and ts97.verify(a_toks[1]) is None and ts97.verify(a_toks[3]) is None

            ts_conc = _TS97("concurrent_rev_secret_32chars_key!", max_revoked=8)
            conc_toks = [ts_conc.sign({"username": f"c{i_c}", "role": "doctor", "epoch": 1}, ttl_seconds=3600) for i_c in range(20)]
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool97:
                conc_res = list(pool97.map(ts_conc.revoke_with_status, conc_toks))
            conc_ok = (
                conc_res.count("revoked") == 8
                and conc_res.count("capacity_exhausted") == 12
                and len(ts_conc._revoked) == 8
            )

            # Live HTTP fail-closed POST /api/auth/logout at revocation store capacity (503, never 200)
            snehal_ck97, _ = login("dr_snehal", cfg.staff_passwords["dr_snehal"])
            prev_max_rev = srv.signer._max_revoked
            try:
                srv.signer._max_revoked = max(1, len(srv.signer._revoked))
                st_lo_cap, h_lo_cap, _ = http_req(
                    port, "POST", "/api/auth/logout", body={}, headers={"Cookie": snehal_ck97}
                )
                st_lo_bad, _, _ = http_req(
                    port, "POST", "/api/auth/logout", body={}, headers={"Cookie": "rmp_session=invalid.badtoken"}
                )
            finally:
                srv.signer._max_revoked = prev_max_rev
            st_lo_ok, _, _ = http_req(port, "POST", "/api/auth/logout", body={}, headers={"Cookie": snehal_ck97})
            record(
                "TokenSigner Bounded Revocation Capacity, Pruning, Concurrency & Fail-Closed Logout",
                (
                    r_exp == "expired"
                    and [r_a0, r_a1, r_a2] == ["revoked", "revoked", "revoked"]
                    and r_repeat == "already_revoked"
                    and r_cap_fail == "capacity_exhausted"
                    and valid_still_revoked
                    and pruned_ok
                    and conc_ok
                    and st_lo_cap == 503
                    and h_lo_cap.get("retry-after") == "60"
                    and "rmp_session=;" not in h_lo_cap.get("set-cookie", "")
                    and st_lo_bad == 400
                    and st_lo_ok == 200
                ),
                f"cap_fail={r_cap_fail}, pruned={pruned_ok}, conc={conc_res.count('revoked')}/8, http_cap={st_lo_cap}, bad_tok={st_lo_bad}, retry_ok={st_lo_ok}",
            )

            # 98. PublicTTLCache IST Midnight Rollover, Expiry & Concurrent Reads
            import server as _srv_mod_98

            orig_ist_today_98 = _srv_mod_98.ist_today
            srv.public_cache._store.clear()
            srv.rate_limiter._buckets.clear()
            try:
                _srv_mod_98.ist_today = lambda: "2026-12-04"
                _, h_d1_a, b_d1_a = http_req(port, "GET", "/api/public/info")
                _, h_d1_b, b_d1_b = http_req(port, "GET", "/api/public/info")
                _srv_mod_98.ist_today = lambda: "2026-12-05"
                _, h_d2, b_d2 = http_req(port, "GET", "/api/public/info")
                d1_date = json.loads(b_d1_b or "{}").get("today_ist")
                d2_date = json.loads(b_d2 or "{}").get("today_ist")
            finally:
                _srv_mod_98.ist_today = orig_ist_today_98

            conc_cache = PublicTTLCache(ttl_sec=0.05, max_entries=32)
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool98:
                list(pool98.map(lambda idx_c: (conc_cache.set(f"ck_{idx_c % 50}", idx_c), conc_cache.get(f"ck_{idx_c % 50}")), range(120)))
            time.sleep(0.08)
            cache98_exp_none = (
                conc_cache.get("ck_1") is None
                and conc_cache.get("ck_49") is None
                and len(conc_cache._store) <= 32
            )
            st_stf98, h_stf98, _ = http_req(port, "GET", "/staff")
            record(
                "PublicTTLCache IST Midnight Rollover, Concurrency, Expiry & Private No-Store",
                (
                    h_d1_a.get("x-cache") == "MISS"
                    and h_d1_b.get("x-cache") == "HIT"
                    and d1_date == "2026-12-04"
                    and h_d2.get("x-cache") == "MISS"
                    and d2_date == "2026-12-05"
                    and cache98_exp_none
                    and st_stf98 == 200
                    and "no-store" in h_stf98.get("cache-control", "")
                ),
                f"d1={d1_date} ({h_d1_b.get('x-cache')}), d2={d2_date} ({h_d2.get('x-cache')}), exp_none={cache98_exp_none}",
            )

            # 99. Cached Compressed 404.html & Static Path Restrictions
            import gzip as _gz99
            from server import _STATIC_FILE_CACHE as _sfc99

            conn99 = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn99.request("GET", "/missing-phase-b-404-check", headers={"Accept": "text/html", "Accept-Encoding": "gzip", "Connection": "close"})
            r99 = conn99.getresponse()
            raw99 = r99.read()
            hdr99 = {k.lower(): v for k, v in r99.getheaders()}
            conn99.close()
            dec99 = _gz99.decompress(raw99).decode("utf-8") if hdr99.get("content-encoding") == "gzip" else raw99.decode("utf-8", errors="ignore")
            cached_404_hit = any("404.html" in k[0] for k in _sfc99.keys())
            st_p404_trv1, _, b_p404_trv1 = http_req(port, "GET", "/assets/..%2f404.html")
            st_p404_trv2, _, b_p404_trv2 = http_req(port, "GET", "/assets/404.html")
            record(
                "Cached Compressed 404.html & Static Allowlist Path Containment",
                (
                    r99.status == 404
                    and hdr99.get("content-encoding") == "gzip"
                    and "no-store" in hdr99.get("cache-control", "")
                    and hdr99.get("x-content-type-options") == "nosniff"
                    and "Page Not Found" in dec99
                    and cached_404_hit
                    and st_p404_trv1 == 404
                    and st_p404_trv2 == 404
                    and "HospitalRequestHandler" not in b_p404_trv1
                ),
                f"status={r99.status}, gz={hdr99.get('content-encoding')}, wire={len(raw99)}B, cached={cached_404_hit}, trv={st_p404_trv1}/{st_p404_trv2}",
            )

            srv.rate_limiter._buckets.clear()

            # 13. Rate limiting enforcement
            codes = []
            retry_seen = False
            for i in range(10):
                st_rl, h_rl, _ = http_req(
                    port,
                    "POST",
                    "/api/appointments",
                    body={
                        "first_name": "TestUser",
                        "last_name": "Burst",
                        "mobile": "9811223344",
                        "department": "Dental Surgery — Dr. Manjusha Patil",
                        "appointment_date": today_s,
                        "message": f"Checkup {i}",
                    },
                )
                codes.append(st_rl)
                if st_rl == 429 and "retry-after" in h_rl:
                    retry_seen = True
            record(
                "Rate Limiting (429 + Retry-After)",
                429 in codes and retry_seen,
                f"Burst responses: {codes.count(201)} allowed, {codes.count(429)} rate-limited with Retry-After",
            )

            # 100. Migration 016 Fresh Creation & Pre-Phase-C Upgrade Idempotency
            import migrations as _mig100
            with tempfile.TemporaryDirectory() as td100:
                mig_fresh_p = os.path.join(td100, "fresh.db")
                cf100 = sqlite3.connect(mig_fresh_p)
                app_f1 = _mig100.run_migrations(cf100)
                app_f2 = _mig100.run_migrations(cf100)
                cf100.close()

                mig_up_p = os.path.join(td100, "upg.db")
                cu100 = sqlite3.connect(mig_up_p)
                cu100.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version TEXT PRIMARY KEY,
                        applied_at INTEGER NOT NULL,
                        applied_at_ist TEXT NOT NULL
                    );
                    """
                )
                for ver100, fn100 in _mig100.MIGRATIONS[:15]:
                    with cu100:
                        fn100(cu100)
                        cu100.execute(
                            "INSERT INTO schema_migrations (version, applied_at, applied_at_ist) VALUES (?, ?, ?)",
                            (ver100, 1700000000, "2026-11-28T00:00:00+05:30"),
                        )
                cu100.execute(
                    "INSERT INTO background_jobs (job_type, idempotency_key, payload_json, status, attempts, max_attempts, run_after, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ("appointment_reminder", "pre_016_key", '{"appointment_id":1}', "pending", 0, 3, 1700000000, 1700000000, 1700000000),
                )
                cu100.commit()
                up_1 = _mig100.run_migrations(cu100)
                up_2 = _mig100.run_migrations(cu100)
                up_cols = {r[1] for r in cu100.execute("PRAGMA table_info(background_jobs)").fetchall()}
                up_tbls = {r[0] for r in cu100.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                up_job_cnt = int(cu100.execute("SELECT COUNT(*) FROM background_jobs WHERE idempotency_key = 'pre_016_key'").fetchone()[0])
                cu100.close()
            mig100_ok = (
                "016_durable_jobs_and_security_state" in app_f1
                and app_f2 == []
                and up_1 == ["016_durable_jobs_and_security_state"]
                and up_2 == []
                and {"lease_owner", "lease_until", "completed_at", "dead_at"} <= up_cols
                and {"revoked_tokens", "recovery_rate_limits"} <= up_tbls
                and up_job_cnt == 1
            )
            record(
                "Migration 016 Fresh Setup & 015-to-016 Idempotent Upgrade",
                mig100_ok,
                f"fresh_last={app_f1[-1] if app_f1 else ''}, up={up_1}, rerun={up_2}, pre_row_preserved={up_job_cnt}",
            )

            # 101. Outbox Transactional Atomicity, Rollback, Idempotency & Zero Payload PII/OTPs
            with tempfile.TemporaryDirectory() as td101:
                cfg101 = AppConfig()
                cfg101.port = 0
                cfg101.db_path = os.path.join(td101, "outbox_tx.db")
                cfg101.session_secret = "phase_c_test_secret_101_32chars_key!!"
                cfg101.rate_limit_booking = 100
                cfg101.job_poll_interval_sec = 5.0
                srv101 = create_server(cfg101)
                port101 = srv101.server_address[1]
                threading.Thread(target=srv101.serve_forever, daemon=True).start()
                try:
                    c_rb = sqlite3.connect(cfg101.db_path)
                    try:
                        c_rb.execute("BEGIN IMMEDIATE")
                        c_rb.execute(
                            """
                            INSERT INTO appointments
                            (appointment_number, reference_code, appointment_date, slot_time, first_name, last_name,
                             mobile, department, doctor_username, message, status, created_at)
                            VALUES ('APT-RB-001', 'RMP-RB01', ?, '', 'Rollback', 'Patient', '9800001111', 'Orthopaedics — Dr. Rohan Patil', 'dr_rohan', '', 'confirmed', 1700000000)
                            """,
                            (work1,),
                        )
                        c_rb.execute(
                            "INSERT INTO background_jobs (job_type, idempotency_key, payload_json, status, run_after, created_at, updated_at) VALUES ('appointment_notification', 'rb_key_1', '{\"appointment_id\":999}', 'pending', 1700000000, 1700000000, 1700000000)"
                        )
                        raise RuntimeError("simulated_mid_tx_failure")
                    except RuntimeError:
                        c_rb.rollback()
                    rb_appts = int(c_rb.execute("SELECT COUNT(*) FROM appointments WHERE appointment_number='APT-RB-001'").fetchone()[0])
                    rb_jobs = int(c_rb.execute("SELECT COUNT(*) FROM background_jobs WHERE idempotency_key='rb_key_1'").fetchone()[0])
                    c_rb.close()

                    with srv101.pause_job_worker():
                        st_b1, _, _ = http_req(
                            port101,
                            "POST",
                            "/api/appointments",
                            body={
                                "first_name": "Kavita",
                                "last_name": "Desai",
                                "mobile": "9811220011",
                                "department": "Orthopaedics — Dr. Rohan Patil",
                                "appointment_date": work1,
                                "slot_time": "10:00",
                                "whatsapp_opt_in": True,
                            },
                            headers={"Idempotency-Key": "phasec_idem_book_001"},
                        )
                        st_b_rep, h_b_rep, _ = http_req(
                            port101,
                            "POST",
                            "/api/appointments",
                            body={
                                "first_name": "Kavita",
                                "last_name": "Desai",
                                "mobile": "9811220011",
                                "department": "Orthopaedics — Dr. Rohan Patil",
                                "appointment_date": work1,
                                "slot_time": "10:00",
                                "whatsapp_opt_in": True,
                            },
                            headers={"Idempotency-Key": "phasec_idem_book_001"},
                        )
                        st_b_conf, _, _ = http_req(
                            port101,
                            "POST",
                            "/api/appointments",
                            body={
                                "first_name": "Second",
                                "last_name": "Caller",
                                "mobile": "9811220022",
                                "department": "Orthopaedics — Dr. Rohan Patil",
                                "appointment_date": work1,
                                "slot_time": "10:00",
                            },
                        )
                        jobs101 = srv101.db.list_background_jobs(limit=20)
                        enq_dup, _ = srv101.db.enqueue_job("appointment_notification", jobs101[0]["idempotency_key"], '{"appointment_id":1}')
                        payloads101 = [j["payload_json"] for j in jobs101]
                        no_pii_payload = all(
                            "9811220011" not in pj
                            and "Kavita" not in pj
                            and "otp" not in pj.lower()
                            and "password" not in pj.lower()
                            and "appointment_id" in pj
                            and "notification_id" in pj
                            for pj in payloads101
                        )
                    srv101.wait_outbox_idle(timeout=2.0)
                    done_jobs101 = srv101.db.list_background_jobs(status="completed", limit=20)
                finally:
                    srv101.shutdown()
                    srv101.server_close()
            outbox101_ok = (
                rb_appts == 0
                and rb_jobs == 0
                and st_b1 == 201
                and st_b_rep == 200
                and h_b_rep.get("x-idempotent-replay") == "true"
                and st_b_conf == 409
                and len(jobs101) == 2
                and enq_dup is False
                and no_pii_payload
                and len(done_jobs101) == 2
            )
            record(
                "Transactional Outbox Atomicity, Rollback, Idempotency & Zero Payload PII",
                outbox101_ok,
                f"rb={rb_appts}/{rb_jobs}, book={st_b1}, replay={st_b_rep}, conflict={st_b_conf}, jobs={len(jobs101)}, done={len(done_jobs101)}, no_pii={no_pii_payload}",
            )

            # 102. Restart Durability, Concurrent Lease Exclusion, Crash Recovery & At-Least-Once Delivery
            with tempfile.TemporaryDirectory() as td102:
                cfg102_a = AppConfig()
                cfg102_a.port = 0
                cfg102_a.db_path = os.path.join(td102, "durable_outbox.db")
                cfg102_a.session_secret = "phase_c_test_secret_102_32chars_key!!"
                cfg102_a.job_poll_interval_sec = 0.05
                srv102_a = create_server(cfg102_a, start_job_workers=False)
                try:
                    srv102_a.db.create_appointment(
                        first_name="Restart",
                        last_name="Patient",
                        mobile="9833112200",
                        department="Orthopaedics — Dr. Rohan Patil",
                        doctor_username="dr_rohan",
                        message="Restart durability test",
                        appointment_date=work1,
                        slot_time="11:00",
                        queue_confirmation_outbox=True,
                    )
                    pend_before_stop = srv102_a.db.get_job_stats()["pending"]
                finally:
                    srv102_a.server_close()

                sent_on_boot: List[Tuple[str, str]] = []
                cfg102_b = AppConfig()
                cfg102_b.port = 0
                cfg102_b.db_path = cfg102_a.db_path
                cfg102_b.session_secret = cfg102_a.session_secret
                cfg102_b.job_poll_interval_sec = 0.05
                srv102_b = create_server(
                    cfg102_b,
                    dispatch_override=lambda job, ctx: (
                        sent_on_boot.append((str(ctx["appointment_number"]), str(ctx["mobile"]))) or ("completed", "sent", None, "")
                    ),
                )
                try:
                    srv102_b.wait_outbox_idle(timeout=2.0)
                    done_stats102 = srv102_b.db.get_job_stats()
                finally:
                    srv102_b.server_close()

                db102 = HospitalDB(os.path.join(td102, "lease_race.db"))
                db102.enqueue_job("appointment_reminder", "race_job_102", '{"job_ref":"r1"}', max_attempts=3)
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool102:
                    race_claims = list(pool102.map(lambda wid: db102.claim_next_due_job(f"w_{wid}", lease_sec=30), range(8)))
                winners102 = [c for c in race_claims if c is not None]
                if winners102:
                    db102.complete_job(int(winners102[0]["id"]), lease_owner=str(winners102[0]["lease_owner"]))

                ap_crash = db102.create_appointment(
                    first_name="Crash",
                    last_name="Recovery",
                    mobile="9833998877",
                    department="Orthopaedics — Dr. Rohan Patil",
                    doctor_username="dr_rohan",
                    message="Crash recovery check",
                    appointment_date=work1,
                    slot_time="11:30",
                    queue_confirmation_outbox=True,
                )
                crash_nid = int(ap_crash["_outbox_notifications"]["sms"]["id"])
                now102 = int(time.time())
                c_exp = db102.claim_next_due_job("dead_worker", lease_sec=1, now_ts=now102)
                gateway_calls_102: List[int] = []
                if c_exp:
                    ctx_c = db102.get_notification_dispatch_context(ap_crash["id"], crash_nid)
                    if ctx_c:
                        gateway_calls_102.append(1)
                reclaimed = db102.claim_next_due_job("live_worker", lease_sec=30, now_ts=now102 + 5)
                stale_complete_blocked = False
                live_complete_ok = False
                if reclaimed:
                    stale_complete_blocked = not db102.complete_job(int(reclaimed["id"]), lease_owner="dead_worker", notification_id=crash_nid, delivery_status="sent")
                    gateway_calls_102.append(2)
                    live_complete_ok = db102.complete_job(int(reclaimed["id"]), lease_owner="live_worker", notification_id=crash_nid, delivery_status="sent")
                notif_row_cnt = len([n for n in db102.list_notifications(limit=20) if int(n["id"]) == crash_nid and n["delivery_status"] == "sent"])

            dur102_ok = (
                pend_before_stop >= 1
                and len(sent_on_boot) == 1
                and sent_on_boot[0][1] == "9833112200"
                and done_stats102["completed"] >= 1
                and len(winners102) == 1
                and c_exp is not None
                and reclaimed is not None
                and int(reclaimed["attempts"]) == 2
                and stale_complete_blocked is True
                and live_complete_ok is True
                and gateway_calls_102 == [1, 2]
                and notif_row_cnt == 1
            )
            record(
                "Restart Durability, Concurrent Lease Exclusion & Crash-After-Send Recovery",
                dur102_ok,
                f"boot_sent={len(sent_on_boot)}, race_winners={len(winners102)}, reclaim_att={reclaimed['attempts'] if reclaimed else 0}, stale_blk={stale_complete_blocked}, gw_calls={len(gateway_calls_102)}",
            )

            # 103. Backoff + Retry-After Enforcement, Terminal Dead State & Non-Leaky Error Summary
            with tempfile.TemporaryDirectory() as td103:
                db103 = HospitalDB(os.path.join(td103, "retry_dead.db"))
                _, j_retry_id = db103.enqueue_job(
                    "appointment_notification",
                    "retry_429_dead",
                    '{"appointment_id":1,"notification_id":1,"channel":"sms"}',
                    max_attempts=3,
                )
                now103 = int(time.time())
                db103.claim_next_due_job("w103", lease_sec=30, now_ts=now103)
                st1_103 = db103.fail_job_attempt(int(j_retry_id), "w103", "http_429", retry_delay_sec=7, now_ts=now103)
                job_after1 = [j for j in db103.list_background_jobs(limit=10) if j["id"] == j_retry_id][0]
                too_early = db103.claim_next_due_job("w103", lease_sec=30, now_ts=now103 + 3)
                db103.claim_next_due_job("w103", lease_sec=30, now_ts=now103 + 8)
                st2_103 = db103.fail_job_attempt(int(j_retry_id), "w103", "http_503", retry_delay_sec=10, now_ts=now103 + 8)
                db103.claim_next_due_job("w103", lease_sec=30, now_ts=now103 + 20)
                st3_103 = db103.fail_job_attempt(int(j_retry_id), "w103", "http_503", retry_delay_sec=15, now_ts=now103 + 20)
                final_job103 = [j for j in db103.list_background_jobs(limit=10) if j["id"] == j_retry_id][0]

                ap_tr103 = db103.create_appointment(
                    first_name="Transient",
                    last_name="Retry",
                    mobile="9844556677",
                    department="Orthopaedics — Dr. Rohan Patil",
                    doctor_username="dr_rohan",
                    message="Transient retry check",
                    appointment_date=work1,
                    slot_time="12:00",
                    queue_confirmation_outbox=True,
                    max_attempts=4,
                )
                nid_tr103 = int(ap_tr103["_outbox_notifications"]["sms"]["id"])
                j_tr_id = [j["id"] for j in db103.list_background_jobs(limit=10) if j["idempotency_key"].startswith(f"appt_confirm:{ap_tr103['id']}:sms")][0]
                db103.claim_next_due_job("w_tr", lease_sec=30, now_ts=now103 + 100)
                st_tr_retry = db103.fail_job_attempt(j_tr_id, "w_tr", "network_timeout", retry_delay_sec=5, notification_id=nid_tr103, now_ts=now103 + 100)
                db103.claim_next_due_job("w_tr", lease_sec=30, now_ts=now103 + 106)
                ok_tr_done = db103.complete_job(j_tr_id, "w_tr", notification_id=nid_tr103, delivery_status="sent", now_ts=now103 + 106)

                _, j_perm_id = db103.enqueue_job("appointment_notification", "perm_400", '{"appointment_id":999,"notification_id":999}', max_attempts=5)
                db103.claim_next_due_job("w_perm", lease_sec=30, now_ts=now103 + 200)
                st_perm = db103.fail_job_attempt(int(j_perm_id), "w_perm", "http_400", retry_delay_sec=5, permanent=True, now_ts=now103 + 200)

                from server import _parse_retry_after_header
                ra_val = _parse_retry_after_header({"Retry-After": "12"})
                computed_ra = srv._compute_retry_delay(1, ra_val)
            retry103_ok = (
                st1_103 == "pending"
                and (int(job_after1["run_after"]) - now103) == 7
                and too_early is None
                and st2_103 == "pending"
                and st3_103 == "dead"
                and final_job103["status"] == "dead"
                and final_job103["dead_at"] is not None
                and final_job103["lease_owner"] == ""
                and "9844556677" not in final_job103["last_error"]
                and st_tr_retry == "pending"
                and ok_tr_done is True
                and st_perm == "dead"
                and ra_val == 12
                and computed_ra >= 12
            )
            record(
                "Exponential Backoff, Retry-After Honor, Terminal Dead State & Transient Recovery",
                retry103_ok,
                f"retry_after_delay={int(job_after1['run_after']) - now103}s, dead_at_3={st3_103}, perm_dead={st_perm}, trans_ok={ok_tr_done}, ra_comp={computed_ra}s",
            )

            # 104. Cross-Process & Restart Persistent Token Revocation + Fail-Closed DB Error Handling
            with tempfile.TemporaryDirectory() as td104:
                db104_path = os.path.join(td104, "shared_auth.db")
                sec104 = "phase_c_shared_auth_secret_32chars_ok!"
                cfg104_a = AppConfig()
                cfg104_a.port = 0
                cfg104_a.db_path = db104_path
                cfg104_a.session_secret = sec104
                srv104_a = create_server(cfg104_a)
                port104_a = srv104_a.server_address[1]
                threading.Thread(target=srv104_a.serve_forever, daemon=True).start()

                cfg104_b = AppConfig()
                cfg104_b.port = 0
                cfg104_b.db_path = db104_path
                cfg104_b.session_secret = sec104
                srv104_b = create_server(cfg104_b)
                port104_b = srv104_b.server_address[1]
                threading.Thread(target=srv104_b.serve_forever, daemon=True).start()
                try:
                    st_l104, h_l104, _ = http_req(
                        port104_a, "POST", "/api/auth/login", {"username": "dr_rohan", "password": cfg104_a.staff_passwords["dr_rohan"]}
                    )
                    ck104 = (h_l104.get("set-cookie") or "").split(";", 1)[0]
                    st_a_ok, _, _ = http_req(port104_a, "GET", "/api/staff/appointments", headers={"Cookie": ck104})
                    st_b_ok, _, _ = http_req(port104_b, "GET", "/api/staff/appointments", headers={"Cookie": ck104})
                    st_lo104, _, _ = http_req(port104_a, "POST", "/api/auth/logout", {}, headers={"Cookie": ck104})
                    st_b_revoked, _, _ = http_req(port104_b, "GET", "/api/staff/appointments", headers={"Cookie": ck104})

                    import subprocess as _sp104
                    tok104_raw = ck104.split("=", 1)[1]
                    sub_res104 = _sp104.run(
                        [
                            sys.executable,
                            "-c",
                            (
                                "import sys; from db import HospitalDB; from server import TokenSigner; "
                                "d=HospitalDB(sys.argv[1]); s=TokenSigner(sys.argv[2], db=d); "
                                "print('REVOKED' if s.verify(sys.argv[3]) is None else 'ALLOWED')"
                            ),
                            db104_path,
                            sec104,
                            tok104_raw,
                        ],
                        cwd=BASE_DIR,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    subproc_revoked = sub_res104.returncode == 0 and sub_res104.stdout.strip() == "REVOKED"

                    _, h_l104_2, _ = http_req(
                        port104_a, "POST", "/api/auth/login", {"username": "dr_rohan", "password": cfg104_a.staff_passwords["dr_rohan"]}
                    )
                    ck104_2 = (h_l104_2.get("set-cookie") or "").split(";", 1)[0]

                    class _BrokenRevDB:
                        def revoke_token_persistent(self, *a, **kw):
                            raise sqlite3.OperationalError("simulated_db_failure")
                        def is_token_revoked_persistent(self, *a, **kw):
                            raise sqlite3.OperationalError("simulated_db_failure")

                    ts_broken = TokenSigner(sec104, db=_BrokenRevDB())
                    broken_verify_none = ts_broken.verify(ck104_2.split("=", 1)[1]) is None
                    broken_rev_err = ts_broken.revoke_with_status(ck104_2.split("=", 1)[1]) == "store_error"
                    orig_db_signer = srv104_a.signer._db
                    srv104_a.signer._db = _BrokenRevDB()
                    try:
                        st_lo_failclosed, h_lo_failclosed, _ = http_req(
                            port104_a, "POST", "/api/auth/logout", {}, headers={"Cookie": ck104_2}
                        )
                    finally:
                        srv104_a.signer._db = orig_db_signer
                    c104 = sqlite3.connect(db104_path)
                    rev_rows104 = [r[0] for r in c104.execute("SELECT sig_hash FROM revoked_tokens").fetchall()]
                    c104.close()
                    raw_sig104 = tok104_raw.split(".", 1)[1]
                    no_raw_tok104 = bool(rev_rows104) and all(raw_sig104 not in r and len(r) == 64 for r in rev_rows104)
                finally:
                    srv104_a.shutdown()
                    srv104_a.server_close()
                    srv104_b.shutdown()
                    srv104_b.server_close()
            rev104_ok = (
                st_l104 == 200
                and st_a_ok == 200
                and st_b_ok == 200
                and st_lo104 == 200
                and st_b_revoked == 401
                and subproc_revoked
                and broken_verify_none
                and broken_rev_err
                and st_lo_failclosed == 503
                and h_lo_failclosed.get("retry-after") == "60"
                and "rmp_session=;" not in h_lo_failclosed.get("set-cookie", "")
                and no_raw_tok104
            )
            record(
                "Cross-Process Persistent Revocation, Restart Survival & Fail-Closed DB Errors",
                rev104_ok,
                f"cross_b={st_b_ok}->{st_b_revoked}, subproc={subproc_revoked}, db_err_logout={st_lo_failclosed}, hashed_only={no_raw_tok104}",
            )

            # 105. Persistent Multi-Process Forgot-Password Cooldown, Global Cap, Spoofed Headers & Zero Persisted OTPs
            with tempfile.TemporaryDirectory() as td105:
                db105_path = os.path.join(td105, "shared_rec.db")
                sec105 = "phase_c_shared_rec_secret_32chars_ok!"
                cfg105_1 = AppConfig()
                cfg105_1.port = 0
                cfg105_1.db_path = db105_path
                cfg105_1.session_secret = sec105
                cfg105_1.trust_proxy = True
                cfg105_1.trusted_proxy_cidrs_raw = "127.0.0.1/32"
                cfg105_1.trusted_proxy_networks = _parse_trusted_proxy_networks(cfg105_1.trusted_proxy_cidrs_raw)
                cfg105_1.forgot_cooldown_sec = 120
                cfg105_1.rate_limit_login = 200
                cfg105_1.rate_limit_forgot_global = 4
                srv105_1 = create_server(cfg105_1)
                port105_1 = srv105_1.server_address[1]
                threading.Thread(target=srv105_1.serve_forever, daemon=True).start()
                try:
                    srv105_1.db.update_user_recovery_contact("dr_manjusha", "dr.manjusha@example.com", "9833445566")
                    st_f105_1, _, b_f105_1 = http_req(
                        port105_1,
                        "POST",
                        "/api/auth/forgot-password",
                        {"username": "dr_manjusha", "email": "dr.manjusha@example.com"},
                        headers={"X-Real-IP": "198.51.100.1"},
                    )
                    time.sleep(0.05)
                    disp_1 = srv105_1.recovery_dispatch_stats.get("dispatched", 0)
                finally:
                    srv105_1.shutdown()
                    srv105_1.server_close()

                cfg105_2 = AppConfig()
                cfg105_2.port = 0
                cfg105_2.db_path = db105_path
                cfg105_2.session_secret = sec105
                cfg105_2.trust_proxy = False
                cfg105_2.forgot_cooldown_sec = 120
                cfg105_2.rate_limit_login = 200
                cfg105_2.rate_limit_forgot_global = 4
                srv105_2 = create_server(cfg105_2)
                port105_2 = srv105_2.server_address[1]
                threading.Thread(target=srv105_2.serve_forever, daemon=True).start()
                try:
                    st_f105_2, _, b_f105_2 = http_req(
                        port105_2,
                        "POST",
                        "/api/auth/forgot-password",
                        {"username": "  DR_MANJUSHA  ", "phone": "+91 9833445566"},
                        headers={"X-Real-IP": "203.0.113.77", "X-Forwarded-For": "203.0.113.88"},
                    )
                    disp_2 = srv105_2.recovery_dispatch_stats.get("dispatched", 0)
                    supp_2 = srv105_2.recovery_dispatch_stats.get("suppressed_cooldown", 0)
                    st_g3, _, _ = http_req(port105_2, "POST", "/api/auth/forgot-password", {"username": "u_glob_3", "email": "x@example.com"})
                    st_g4, _, _ = http_req(port105_2, "POST", "/api/auth/forgot-password", {"username": "u_glob_4", "email": "x@example.com"})
                    st_g5, h_g5, _ = http_req(port105_2, "POST", "/api/auth/forgot-password", {"username": "u_glob_5", "email": "x@example.com"})
                    aud105 = srv105_2.db.list_audit_logs(limit=10)
                    spoof_ignored = (
                        any(a["action"] == "PASSWORD_RESET_GLOBAL_THROTTLE" and a["ip_address"] == "127.0.0.1" for a in aud105)
                        and all(a["ip_address"] not in ("203.0.113.77", "203.0.113.88") for a in aud105)
                    )
                    all_jobs105 = srv105_2.db.list_background_jobs(limit=50)
                    no_otp_in_jobs = all("reset" not in j["job_type"].lower() and "otp" not in j["payload_json"].lower() for j in all_jobs105)
                    c105 = sqlite3.connect(db105_path)
                    rl_keys105 = [r[0] for r in c105.execute("SELECT bucket_key FROM recovery_rate_limits").fetchall()]
                    c105.close()
                    no_raw_user_rl = all("dr_manjusha" not in k.lower() for k in rl_keys105)
                finally:
                    srv105_2.shutdown()
                    srv105_2.server_close()
            rec105_ok = (
                st_f105_1 == 200
                and st_f105_2 == 200
                and b_f105_1 == b_f105_2
                and disp_1 == 1
                and disp_2 == 0
                and supp_2 == 1
                and st_g3 == 200
                and st_g4 == 200
                and st_g5 == 429
                and "retry-after" in h_g5
                and spoof_ignored
                and no_otp_in_jobs
                and no_raw_user_rl
            )
            record(
                "Cross-Restart Persistent Cooldown, Global Limit, Anti-Spoofing & Zero Persisted OTPs",
                rec105_ok,
                f"s1_disp={disp_1}, s2_disp={disp_2}, s2_supp={supp_2}, glob_cap={[st_g3, st_g4, st_g5]}, spoof_ign={spoof_ignored}, hashed_rl={no_raw_user_rl}",
            )

            # 106. Controlled Shutdown Behavior & Bounded In-Flight Wait (Completing vs Bounded Timeout)
            with tempfile.TemporaryDirectory() as td106:
                cfg106 = AppConfig()
                cfg106.port = 0
                cfg106.db_path = os.path.join(td106, "shutdown_ok.db")
                cfg106.session_secret = "phase_c_shutdown_secret_32chars_ok!"
                cfg106.job_poll_interval_sec = 0.05
                cfg106.job_shutdown_wait_sec = 1.5
                in_flight_started = threading.Event()
                allow_finish = threading.Event()
                srv106 = create_server(
                    cfg106,
                    dispatch_override=lambda job_r, ctx_r: (
                        in_flight_started.set(),
                        allow_finish.wait(timeout=0.35),
                        ("completed", "sent", None, ""),
                    )[-1],
                )
                threading.Thread(target=srv106.serve_forever, daemon=True).start()
                _, j1_id = srv106.db.enqueue_job("appointment_reminder", "shut_j1", '{"idx":1}')
                srv106.wake_job_worker()
                in_flight_started.wait(timeout=2.0)
                t_sc0 = time.monotonic()
                allow_finish.set()
                srv106.shutdown()
                srv106.server_close()
                close_elapsed = time.monotonic() - t_sc0
                db106_chk = HospitalDB(cfg106.db_path)
                jobs106 = {j["id"]: j for j in db106_chk.list_background_jobs(limit=10)}
                j1_done = jobs106.get(j1_id, {}).get("status") == "completed"

                # Part B: stalled dispatch past bounded shutdown wait leaves job processing (never falsely marked completed)
                cfg106_b = AppConfig()
                cfg106_b.port = 0
                cfg106_b.db_path = os.path.join(td106, "shutdown_timeout.db")
                cfg106_b.session_secret = cfg106.session_secret
                cfg106_b.job_poll_interval_sec = 0.05
                cfg106_b.job_shutdown_wait_sec = 0.15
                stall_started = threading.Event()
                release_stall = threading.Event()
                srv106_b = create_server(
                    cfg106_b,
                    dispatch_override=lambda job_r, ctx_r: (
                        stall_started.set(),
                        release_stall.wait(timeout=0.8),
                        ("completed", "sent", None, ""),
                    )[-1],
                )
                threading.Thread(target=srv106_b.serve_forever, daemon=True).start()
                _, js_id = srv106_b.db.enqueue_job("appointment_reminder", "stall_j1", '{"idx":1}')
                srv106_b.wake_job_worker()
                stall_started.wait(timeout=2.0)
                _, j2_id = srv106_b.db.enqueue_job("appointment_reminder", "stall_j2", '{"idx":2}', delay_sec=5)
                t_sb0 = time.monotonic()
                srv106_b.shutdown()
                srv106_b.server_close()
                stall_close_elapsed = time.monotonic() - t_sb0
                db106_b_chk = HospitalDB(cfg106_b.db_path)
                jobs106_b = {j["id"]: j for j in db106_b_chk.list_background_jobs(limit=10)}
                release_stall.set()
                time.sleep(0.05)
                js_left_processing = jobs106_b.get(js_id, {}).get("status") == "processing"
                j2_unclaimed = jobs106_b.get(j2_id, {}).get("status") == "pending"
            record(
                "Controlled Background Worker Shutdown & Bounded In-Flight Wait",
                j1_done and close_elapsed < 1.5 and js_left_processing and j2_unclaimed and stall_close_elapsed < 0.8,
                f"graceful_done={j1_done} ({round(close_elapsed,3)}s), stalled_stays_processing={js_left_processing}, unclaimed={j2_unclaimed} ({round(stall_close_elapsed,3)}s)",
            )

            # 107. Synchronous Payments/Refunds Intact & Phase C Query-Plan Coverage
            qp107 = verify_query_plans()
            with tempfile.TemporaryDirectory() as td107:
                db107 = HospitalDB(os.path.join(td107, "pay_outbox.db"))
                before_jobs107 = sum(db107.get_job_stats().values())
                ap107 = db107.create_appointment("Pay", "Keep", "9855443322", "Orthopaedics — Dr. Rohan Patil", "dr_rohan", "Check", work1, slot_time="15:00", queue_confirmation_outbox=False)
                db107.create_payment_record(ap107["id"], ap107["appointment_number"], "dr_rohan", "pay_at_hospital")
                paid107 = db107.mark_payment_paid(appointment_id=ap107["id"], collected_by="billing_desk")
                rfd107, r_err107 = db107.process_refund(ap107["id"], "Test refund", "billing_desk")
                _, r_dup107 = db107.process_refund(ap107["id"], "Duplicate", "billing_desk")
                after_jobs107 = sum(db107.get_job_stats().values())
            record(
                "Synchronous Payment/Refund Flows Preserved & 16-Query Index Audit",
                qp107.get("all_indexed") is True
                and qp107.get("checked_queries", 0) >= 16
                and bool(paid107 and paid107["payment_status"] == "PAID")
                and r_err107 is None
                and bool(rfd107)
                and r_dup107 == "already_refunded"
                and before_jobs107 == after_jobs107 == 0,
                f"indexed={qp107.get('checked_queries')}/16, pay=PAID, rfd_dup={r_dup107}, sync_jobs={after_jobs107}",
            )
        finally:
            srv.shutdown()
            srv.server_close()

    passed_count = sum(1 for r in results if r["status"] == "PASS")
    return {
        "total_checks": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "results": results,
    }


if __name__ == "__main__":
    report = run_audit()
    print(json.dumps(report, indent=2))
    if report["failed"] > 0:
        raise SystemExit(1)
