"""
Database layer for Shri R.M. Patil Multi Speciality Hospital.
- SQLite with WAL mode for high-concurrency traffic handling
- Parameterized queries only (prevents SQL injection)
- Scrypt password hashing with random per-user salt
- Atomic sequential appointment numbers (APT-YYYYMMDD-NNN) per date
- Patient SMS/notification log scoped strictly by doctor ownership
- Daily & monthly appointment summaries scoped by doctor
"""

import base64
import contextlib
import hashlib
import hmac
import json
import os
import random
import secrets
import sqlite3
import struct
import threading
import time
from migrations import IST, ist_now_iso, ist_today, run_migrations
from typing import Any, Dict, List, Optional, Tuple

from datetime import datetime as _dt


class SlotConflictError(Exception):
    """Raised when a requested doctor time slot is already booked."""


class SlotUnavailableError(Exception):
    """Raised when a requested date/slot is in the past, on holiday, or outside working hours."""


def _hhmm_to_min(hhmm: str) -> int:
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def _min_to_hhmm(total: int) -> str:
    return f"{total // 60:02d}:{total % 60:02d}"


def generate_totp_secret() -> str:
    """Generate a random 160-bit Base32 TOTP secret (compatible with Google/Microsoft Authenticator)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp(secret_b32: str, step: int) -> str:
    """Compute 6-digit RFC 6238 HMAC-SHA1 TOTP code for a 30-second counter step."""
    cleaned = "".join((secret_b32 or "").strip().upper().split())
    pad = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad), casefold=True)
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    ) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(
    secret_b32: str,
    code: str,
    last_used_step: int = 0,
    now_ts: Optional[float] = None,
) -> Tuple[bool, int]:
    """Verify a 6-digit TOTP code across [-1, 0, +1] steps while blocking same-step replays."""
    cleaned_code = (code or "").strip()
    if not secret_b32 or not cleaned_code.isdigit() or len(cleaned_code) != 6:
        return False, 0
    cur_step = int(now_ts if now_ts is not None else time.time()) // 30
    min_allowed = int(last_used_step or 0)
    try:
        for offset in (-1, 0, 1):
            cand_step = cur_step + offset
            if cand_step <= min_allowed:
                continue
            if hmac.compare_digest(compute_totp(secret_b32, cand_step), cleaned_code):
                return True, cand_step
    except Exception:
        return False, 0
    return False, 0


SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a 16-byte cryptographically secure salt."""
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash using constant-time comparison."""
    try:
        scheme, n_s, r_s, p_s, salt_hex, hash_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


class HospitalDB:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._booking_lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._init_schema()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    @contextlib.contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=10000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            run_migrations(conn)

    def _run_with_busy_retry(self, fn: Any, max_retries: int = 6) -> Any:
        """Execute a short write transaction inside BEGIN IMMEDIATE with bounded SQLite BUSY/LOCKED retries."""
        delay = 0.01
        for attempt in range(max_retries + 1):
            conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute("PRAGMA foreign_keys=ON;")
                conn.execute("PRAGMA busy_timeout=10000;")
                conn.execute("BEGIN IMMEDIATE;")
                result = fn(conn)
                conn.commit()
                return result
            except sqlite3.OperationalError as exc:
                try:
                    conn.rollback()
                except Exception:
                    pass
                msg = str(exc).lower()
                if attempt < max_retries and ("locked" in msg or "busy" in msg):
                    time.sleep(delay + random.uniform(0.0, delay * 0.5))
                    delay = min(0.16, delay * 2.0)
                    continue
                raise
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    def list_departments(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, code, name, tag, description FROM departments WHERE active = 1 ORDER BY id ASC LIMIT 50"
            ).fetchall()
            return [dict(r) for r in rows]

    def list_doctors(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT d.id, d.username, d.full_name, d.department_code, dep.name AS department_name,
                       d.specialization, d.qualification, d.reg_no, d.consultation_fee_inr, d.slot_duration_min
                FROM doctors d
                JOIN departments dep ON dep.code = d.department_code
                WHERE d.active = 1
                ORDER BY d.id ASC
                LIMIT 100
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def seed_default_staff(self, staff_passwords: Dict[str, str]) -> None:
        """Seed default active hospital staff accounts using passwords from environment variables."""
        staff_records = [
            ("admin", "Hospital Administrator", "admin", "Administration"),
            ("dr_rohan", "Dr. Rohan Patil", "doctor", "Orthopaedics"),
            ("dr_rahul", "Dr. Rahul Patil", "doctor", "Obstetrics & Gynaecology"),
            ("dr_manjusha", "Dr. Manjusha Patil", "doctor", "Dental Surgery"),
            ("dr_snehal", "Dr. Snehal Patil", "doctor", "General Medicine"),
            ("reception", "Front Desk Reception", "receptionist", "Front Desk"),
            ("nurse", "Ward Nurse", "nurse", "Nursing"),
            ("billing_desk", "Hospital Billing Officer", "billing", "Billing & Accounts"),
        ]
        now = int(time.time())
        with self._connect() as conn:
            for username, full_name, role, department in staff_records:
                existing = conn.execute(
                    "SELECT id FROM users WHERE username = ?", (username,)
                ).fetchone()
                if not existing:
                    raw_pw = staff_passwords.get(username)
                    if not raw_pw:
                        continue
                    pw_hash = hash_password(raw_pw)
                    conn.execute(
                        """
                        INSERT INTO users (username, full_name, role, department, password_hash, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (username, full_name, role, department, pw_hash, now),
                    )

    def sync_staff_passwords(self, staff_passwords: Dict[str, str], skip_placeholders: bool = True) -> int:
        """Update salted scrypt password hashes in SQLite from .env values (skips change_me placeholders)."""
        updated = 0
        with self._connect() as conn:
            for username, raw_pw in staff_passwords.items():
                if not raw_pw:
                    continue
                if skip_placeholders and raw_pw.startswith("change_me_"):
                    continue
                row = conn.execute("SELECT id, password_hash FROM users WHERE username = ? AND role NOT IN ('pharmacist', 'lab_tech')", (username,)).fetchone()
                if not row:
                    continue
                if verify_password(raw_pw, row["password_hash"]):
                    continue
                conn.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (hash_password(raw_pw), row["id"]),
                )
                updated += 1
        return updated

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, username, full_name, role, department, password_hash,
                       COALESCE(active, 1) AS active,
                       COALESCE(session_epoch, 1) AS session_epoch,
                       COALESCE(totp_enabled, 0) AS totp_enabled,
                       COALESCE(totp_secret, '') AS totp_secret,
                       COALESCE(totp_last_step, 0) AS totp_last_step
                FROM users WHERE username = ?
                """,
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def get_user_auth_state(self, username: str) -> Optional[Dict[str, Any]]:
        """Lightweight lookup of active status, role, MFA flag, and session_epoch."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT role,
                       COALESCE(active, 1) AS active,
                       COALESCE(session_epoch, 1) AS session_epoch,
                       COALESCE(totp_enabled, 0) AS totp_enabled
                FROM users WHERE username = ?
                """,
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def doctor_exists_active(self, doctor_username: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM doctors WHERE username = ? AND active = 1",
                (doctor_username,),
            ).fetchone()
            return row is not None

    def _compute_working_slots(self, conn: sqlite3.Connection, doctor_username: str, target_date: str) -> Tuple[List[str], Optional[str]]:
        holiday = conn.execute(
            "SELECT reason FROM doctor_holidays WHERE doctor_username = ? AND holiday_date = ?",
            (doctor_username, target_date),
        ).fetchone()
        if holiday:
            return [], f"Doctor is on leave: {holiday['reason']}"
        dow = _dt.strptime(target_date, "%Y-%m-%d").weekday()
        sched = conn.execute(
            """
            SELECT start_time, end_time, break_start, break_end, slot_duration_min, is_working
            FROM doctor_schedules
            WHERE doctor_username = ? AND day_of_week = ?
            """,
            (doctor_username, dow),
        ).fetchone()
        if not sched or int(sched["is_working"]) == 0:
            return [], "Doctor is not scheduled to work on this day"
        start_m = _hhmm_to_min(sched["start_time"])
        end_m = _hhmm_to_min(sched["end_time"])
        dur = max(5, int(sched["slot_duration_min"]))
        b_start = _hhmm_to_min(sched["break_start"]) if sched["break_start"] else -1
        b_end = _hhmm_to_min(sched["break_end"]) if sched["break_end"] else -1
        slots: List[str] = []
        cur_m = start_m
        while cur_m + dur <= end_m:
            in_break = b_start >= 0 and b_end > b_start and (cur_m < b_end and (cur_m + dur) > b_start)
            if not in_break:
                slots.append(_min_to_hhmm(cur_m))
            cur_m += dur
        return slots, None

    def get_available_slots(self, doctor_username: str, target_date: str) -> Dict[str, Any]:
        if target_date < ist_today():
            raise SlotUnavailableError("Cannot view or book appointments on past dates.")
        with self._connect() as conn:
            doc = conn.execute(
                """
                SELECT d.username, d.full_name, d.specialization, d.qualification,
                       d.reg_no, d.consultation_fee_inr, d.slot_duration_min, dep.name AS department_name
                FROM doctors d
                JOIN departments dep ON dep.code = d.department_code
                WHERE d.username = ? AND d.active = 1
                """,
                (doctor_username,),
            ).fetchone()
            if not doc:
                raise SlotUnavailableError("Doctor not found.")
            all_slots, closed_reason = self._compute_working_slots(conn, doctor_username, target_date)
            if closed_reason:
                return {
                    "doctor": dict(doc),
                    "date": target_date,
                    "available": False,
                    "reason": closed_reason,
                    "available_slots": [],
                    "booked_slots": [],
                }
            booked = {
                r["slot_time"]
                for r in conn.execute(
                    """
                    SELECT slot_time FROM appointments
                    WHERE doctor_username = ? AND appointment_date = ?
                      AND slot_time != '' AND status != 'cancelled'
                    """,
                    (doctor_username, target_date),
                ).fetchall()
            }
            open_slots = [sl for sl in all_slots if sl not in booked]
            return {
                "doctor": dict(doc),
                "date": target_date,
                "available": len(open_slots) > 0,
                "reason": None if open_slots else "All slots are booked for this date",
                "available_slots": open_slots,
                "booked_slots": sorted(booked),
            }

    def add_doctor_holiday(self, doctor_username: str, holiday_date: str, reason: str) -> Dict[str, Any]:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO doctor_holidays (doctor_username, holiday_date, reason, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (doctor_username, holiday_date, reason, now),
            )
        return {"doctor_username": doctor_username, "holiday_date": holiday_date, "reason": reason}

    def list_doctor_holidays(self, doctor_username: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if doctor_username:
                rows = conn.execute(
                    """
                    SELECT h.id, h.doctor_username, COALESCE(d.full_name, h.doctor_username) AS doctor_name,
                           h.holiday_date, h.reason, h.created_at
                    FROM doctor_holidays h
                    LEFT JOIN doctors d ON d.username = h.doctor_username
                    WHERE h.doctor_username = ?
                    ORDER BY h.holiday_date ASC
                    LIMIT 100
                    """,
                    (doctor_username,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT h.id, h.doctor_username, COALESCE(d.full_name, h.doctor_username) AS doctor_name,
                           h.holiday_date, h.reason, h.created_at
                    FROM doctor_holidays h
                    LEFT JOIN doctors d ON d.username = h.doctor_username
                    ORDER BY h.holiday_date ASC
                    LIMIT 100
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    def create_appointment(
        self,
        first_name: str,
        last_name: str,
        mobile: str,
        department: str,
        doctor_username: str,
        message: str,
        appointment_date: Optional[str] = None,
        patient_code: Optional[str] = None,
        slot_time: str = "",
        whatsapp_opt_in: bool = False,
        consultation_type: str = "in_person",
        queue_confirmation_outbox: bool = False,
        max_attempts: int = 5,
    ) -> Dict[str, Any]:
        appt_date = appointment_date or ist_today()
        if appt_date < ist_today():
            raise SlotUnavailableError("Cannot book appointments on past dates.")
        date_compact = appt_date.replace("-", "")
        ref_code = f"RMP-{secrets.token_hex(3).upper()}"
        qr_token = f"QR-{secrets.token_hex(12).upper()}"
        ctype = "video_call" if str(consultation_type).strip().lower() == "video_call" else "in_person"
        video_room_id = f"rmp-chakur-{secrets.token_hex(12)}" if ctype == "video_call" else ""
        now = int(time.time())
        wa_flag = 1 if whatsapp_opt_in else 0

        # Serialize booking transaction so two patients can NEVER double-book the same slot
        with self._booking_lock:
            with self._connect() as conn:
                if slot_time:
                    working_slots, closed_reason = self._compute_working_slots(conn, doctor_username, appt_date)
                    if closed_reason:
                        raise SlotUnavailableError(closed_reason)
                    if slot_time not in working_slots:
                        raise SlotUnavailableError(f"Time slot {slot_time} is outside working hours or during break time.")
                    taken = conn.execute(
                        """
                        SELECT id FROM appointments
                        WHERE doctor_username = ? AND appointment_date = ? AND slot_time = ? AND status != 'cancelled'
                        """,
                        (doctor_username, appt_date, slot_time),
                    ).fetchone()
                    if taken:
                        raise SlotConflictError(f"Time slot {slot_time} on {appt_date} is already booked.")

                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM appointments WHERE appointment_date = ?",
                    (appt_date,),
                ).fetchone()
                next_seq = (int(row["cnt"]) if row else 0) + 1
                appointment_number = f"APT-{date_compact}-{next_seq:03d}"

                try:
                    cur = conn.execute(
                        """
                        INSERT INTO appointments
                        (appointment_number, reference_code, appointment_date, slot_time, first_name, last_name,
                         mobile, department, doctor_username, message, status, created_at, patient_code, qr_token,
                         whatsapp_opt_in, consultation_type, video_room_id, video_room_active)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'confirmed', ?, ?, ?, ?, ?, ?, 0)
                        """,
                        (
                            appointment_number,
                            ref_code,
                            appt_date,
                            slot_time,
                            first_name,
                            last_name,
                            mobile,
                            department,
                            doctor_username,
                            message,
                            now,
                            patient_code,
                            qr_token,
                            wa_flag,
                            ctype,
                            video_room_id,
                        ),
                    )
                except sqlite3.IntegrityError:
                    raise SlotConflictError(f"Time slot {slot_time} on {appt_date} was just booked by another patient.")

                appt_id = int(cur.lastrowid)
                outbox_notifications: Dict[str, Any] = {}
                if queue_confirmation_outbox:
                    sms_text = (
                        f"Shri R.M. Patil Hospital, Chakur: Dear {first_name} {last_name}, "
                        f"your appointment is booked! Appointment No: {appointment_number} | "
                        f"Date: {appt_date} | {department}. Helpline: 02381-299133."
                    )
                    sms_cur = conn.execute(
                        """
                        INSERT INTO notifications
                        (appointment_id, appointment_number, doctor_username, recipient_mobile,
                         channel, notification_type, body, delivery_status, sent_by, created_at)
                        VALUES (?, ?, ?, ?, 'sms', 'booking_confirmation', ?, 'queued', 'system', ?)
                        """,
                        (appt_id, appointment_number, doctor_username, mobile, sms_text, now),
                    )
                    sms_nid = int(sms_cur.lastrowid)
                    conn.execute(
                        """
                        INSERT INTO background_jobs
                        (job_type, idempotency_key, payload_json, status, attempts, max_attempts, run_after, created_at, updated_at)
                        VALUES ('appointment_notification', ?, ?, 'pending', 0, ?, ?, ?, ?)
                        """,
                        (
                            f"appt_confirm:{appt_id}:sms",
                            json.dumps({"appointment_id": appt_id, "notification_id": sms_nid, "channel": "sms"}, separators=(",", ":")),
                            max(1, int(max_attempts)),
                            now,
                            now,
                            now,
                        ),
                    )
                    outbox_notifications["sms"] = {
                        "id": sms_nid,
                        "appointment_id": appt_id,
                        "appointment_number": appointment_number,
                        "doctor_username": doctor_username,
                        "recipient_mobile": mobile,
                        "channel": "sms",
                        "notification_type": "booking_confirmation",
                        "body": sms_text,
                        "delivery_status": "queued",
                        "sent_by": "system",
                        "created_at": now,
                    }
                    if wa_flag:
                        wa_cur = conn.execute(
                            """
                            INSERT INTO notifications
                            (appointment_id, appointment_number, doctor_username, recipient_mobile,
                             channel, notification_type, body, delivery_status, sent_by, created_at)
                            VALUES (?, ?, ?, ?, 'whatsapp', 'booking_whatsapp', ?, 'queued', 'system', ?)
                            """,
                            (appt_id, appointment_number, doctor_username, mobile, sms_text, now),
                        )
                        wa_nid = int(wa_cur.lastrowid)
                        conn.execute(
                            """
                            INSERT INTO background_jobs
                            (job_type, idempotency_key, payload_json, status, attempts, max_attempts, run_after, created_at, updated_at)
                            VALUES ('appointment_notification', ?, ?, 'pending', 0, ?, ?, ?, ?)
                            """,
                            (
                                f"appt_confirm:{appt_id}:whatsapp",
                                json.dumps({"appointment_id": appt_id, "notification_id": wa_nid, "channel": "whatsapp"}, separators=(",", ":")),
                                max(1, int(max_attempts)),
                                now,
                                now,
                                now,
                            ),
                        )
                        outbox_notifications["whatsapp"] = {
                            "id": wa_nid,
                            "appointment_id": appt_id,
                            "appointment_number": appointment_number,
                            "doctor_username": doctor_username,
                            "recipient_mobile": mobile,
                            "channel": "whatsapp",
                            "notification_type": "booking_whatsapp",
                            "body": sms_text,
                            "delivery_status": "queued",
                            "sent_by": "system",
                            "created_at": now,
                        }

                res_record = {
                    "id": appt_id,
                    "appointment_number": appointment_number,
                    "reference_code": ref_code,
                    "appointment_date": appt_date,
                    "slot_time": slot_time,
                    "first_name": first_name,
                    "last_name": last_name,
                    "mobile": mobile,
                    "department": department,
                    "doctor_username": doctor_username,
                    "message": message,
                    "status": "confirmed",
                    "patient_code": patient_code,
                    "qr_token": qr_token,
                    "whatsapp_opt_in": bool(wa_flag),
                    "consultation_type": ctype,
                    "video_room_active": False,
                    "created_at": now,
                }
                if queue_confirmation_outbox:
                    res_record["_outbox_notifications"] = outbox_notifications
                return res_record

    def lookup_appointment_status(self, appointment_number: str, mobile: str) -> Optional[Dict[str, Any]]:
        """Privacy-safe patient self-service lookup requiring BOTH exact appointment_number and mobile.
        Returns only safe confirmation status fields — never clinical notes, prescriptions, or PII."""
        appt_no = appointment_number.strip().upper()
        mob = mobile.strip()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT a.appointment_number, a.appointment_date, a.slot_time,
                       a.first_name, a.last_name, a.mobile, a.department,
                       a.status, a.checked_in_at, a.queue_token,
                       a.consultation_type, a.video_room_id, a.video_room_active,
                       d.full_name AS doctor_name, d.qualification AS doctor_qualification,
                       d.consultation_fee_inr AS doc_fee,
                       p.amount_inr AS pay_amount, p.payment_status AS payment_status
                FROM appointments a
                LEFT JOIN doctors d ON d.username = a.doctor_username
                LEFT JOIN payments p ON p.appointment_id = a.id
                WHERE a.appointment_number = ?
                LIMIT 1
                """,
                (appt_no,),
            ).fetchone()
        if not row:
            return None
        stored_mob = str(row["mobile"] or "").strip()
        if not hmac.compare_digest(stored_mob, mob):
            return None
        ctype = row["consultation_type"] or "in_person"
        pay_st = str(row["payment_status"] or "PENDING").upper()
        room_active = bool(row["video_room_active"])
        room_id = str(row["video_room_id"] or "").strip()
        can_join_video = (
            ctype == "video_call"
            and pay_st == "PAID"
            and room_active
            and bool(room_id)
            and str(row["status"] or "").lower() not in ("cancelled", "completed")
        )
        return {
            "appointment_number": row["appointment_number"],
            "appointment_date": row["appointment_date"],
            "slot_time": row["slot_time"] or "",
            "patient_name": f"{row['first_name']} {row['last_name']}".strip(),
            "department": row["department"],
            "doctor_name": row["doctor_name"] or row["department"],
            "doctor_qualification": row["doctor_qualification"] or "",
            "consultation_type": ctype,
            "status": row["status"],
            "checked_in": bool(row["checked_in_at"]),
            "queue_token": row["queue_token"] or "",
            "consultation_fee": int(row["pay_amount"] or row["doc_fee"] or 0),
            "payment_status": pay_st,
            "video_room_active": room_active if ctype == "video_call" else False,
            "video_join_url": f"https://meet.jit.si/{room_id}" if can_join_video else "",
            "hospital_name": "Shri R.M. Patil Multi Speciality Hospital & Trauma Care",
            "hospital_address": "Manu-Madhav Plaza, SBI Bank Building, Near Old Bus Stand, Chakur, Dist. Latur, Maharashtra",
            "hospital_phones": ["02381-299133", "94217 62599"],
        }

    def set_video_room_active(
        self,
        appointment_id: int,
        active: bool,
        doctor_username: str,
        is_admin: bool = False,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Doctor or Admin atomically activates/ends an encrypted video room for a paid video_call appointment."""
        with self._booking_lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT a.id, a.appointment_number, a.doctor_username, a.status,
                           a.consultation_type, a.video_room_id, p.payment_status
                    FROM appointments a
                    LEFT JOIN payments p ON p.appointment_id = a.id
                    WHERE a.id = ?
                    """,
                    (appointment_id,),
                ).fetchone()
                if not row:
                    return None, "Appointment not found."
                if not is_admin and row["doctor_username"] != doctor_username:
                    return None, "FORBIDDEN"
                if row["consultation_type"] != "video_call":
                    return None, "This appointment is an In-Person OPD visit, not a Video Consultation."
                if str(row["status"] or "").lower() in ("cancelled", "completed"):
                    return None, "Cannot update video call for a cancelled or completed appointment."
                if active and str(row["payment_status"] or "").upper() != "PAID":
                    return None, "Online payment must be completed (PAID) before starting the video consultation."
                room_id = str(row["video_room_id"] or "").strip()
                if not room_id:
                    room_id = f"rmp-chakur-{secrets.token_hex(12)}"
                conn.execute(
                    "UPDATE appointments SET video_room_id = ?, video_room_active = ? WHERE id = ?",
                    (room_id, 1 if active else 0, appointment_id),
                )
                return {
                    "appointment_id": int(row["id"]),
                    "appointment_number": row["appointment_number"],
                    "video_room_active": bool(active),
                    "video_join_url": f"https://meet.jit.si/{room_id}" if active else "",
                }, None

    def get_appointment_by_id(
        self, appointment_id: int, doctor_username: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            if doctor_username:
                row = conn.execute(
                    """
                    SELECT id, appointment_number, reference_code, appointment_date, first_name,
                           last_name, mobile, department, doctor_username, message, status, created_at
                    FROM appointments
                    WHERE id = ? AND doctor_username = ?
                    """,
                    (appointment_id, doctor_username),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT id, appointment_number, reference_code, appointment_date, first_name,
                           last_name, mobile, department, doctor_username, message, status, created_at
                    FROM appointments
                    WHERE id = ?
                    """,
                    (appointment_id,),
                ).fetchone()
            return dict(row) if row else None

    def list_appointments(
        self,
        doctor_username: Optional[str] = None,
        appointment_date: Optional[str] = None,
        month_prefix: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if doctor_username:
            clauses.append("a.doctor_username = ?")
            params.append(doctor_username)
        if appointment_date:
            clauses.append("a.appointment_date = ?")
            params.append(appointment_date)
        elif month_prefix:
            clauses.append("a.appointment_date LIKE ?")
            params.append(f"{month_prefix}-%")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT a.id, a.appointment_number, a.reference_code, a.appointment_date, a.slot_time,
                       a.qr_token, a.queue_token, a.first_name, a.last_name, a.mobile, a.department,
                       a.doctor_username, a.message, a.status, a.created_at,
                       COALESCE(a.consultation_type, 'in_person') AS consultation_type,
                       COALESCE(a.video_room_active, 0) AS video_room_active,
                       COALESCE(p.payment_status, 'PENDING') AS payment_status,
                       COALESCE(p.amount_inr, 0) AS amount_inr,
                       COALESCE(p.receipt_number, '') AS receipt_number
                FROM appointments a
                LEFT JOIN payments p ON p.appointment_id = a.id
                {where_sql}
                ORDER BY a.appointment_date DESC, a.created_at DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["video_room_active"] = bool(d.get("video_room_active"))
                out.append(d)
            return out

    def get_appointment_summary(
        self,
        target_date: str,
        target_month: str,
        doctor_username: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return daily count, monthly count, and per-day breakdown strictly scoped to doctor if provided."""
        with self._connect() as conn:
            if doctor_username:
                daily_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM appointments WHERE doctor_username = ? AND appointment_date = ?",
                    (doctor_username, target_date),
                ).fetchone()
                monthly_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM appointments WHERE doctor_username = ? AND appointment_date LIKE ?",
                    (doctor_username, f"{target_month}-%"),
                ).fetchone()
                by_day_rows = conn.execute(
                    """
                    SELECT appointment_date, COUNT(*) AS cnt
                    FROM appointments
                    WHERE doctor_username = ? AND appointment_date LIKE ?
                    GROUP BY appointment_date
                    ORDER BY appointment_date ASC
                    """,
                    (doctor_username, f"{target_month}-%"),
                ).fetchall()
            else:
                daily_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM appointments WHERE appointment_date = ?",
                    (target_date,),
                ).fetchone()
                monthly_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM appointments WHERE appointment_date LIKE ?",
                    (f"{target_month}-%",),
                ).fetchone()
                by_day_rows = conn.execute(
                    """
                    SELECT appointment_date, COUNT(*) AS cnt
                    FROM appointments
                    WHERE appointment_date LIKE ?
                    GROUP BY appointment_date
                    ORDER BY appointment_date ASC
                    """,
                    (f"{target_month}-%",),
                ).fetchall()

            return {
                "date": target_date,
                "month": target_month,
                "daily_count": int(daily_row["cnt"]) if daily_row else 0,
                "monthly_count": int(monthly_row["cnt"]) if monthly_row else 0,
                "daily_breakdown": [
                    {"date": r["appointment_date"], "count": int(r["cnt"])} for r in by_day_rows
                ],
            }

    def update_appointment_status(
        self, appointment_id: int, new_status: str, doctor_username: Optional[str] = None
    ) -> bool:
        with self._booking_lock:
            with self._connect() as conn:
                if new_status in ("cancelled", "completed"):
                    sql = "UPDATE appointments SET status = ?, video_room_active = 0 WHERE id = ?"
                else:
                    sql = "UPDATE appointments SET status = ? WHERE id = ?"
                if doctor_username:
                    cur = conn.execute(sql + " AND doctor_username = ?", (new_status, appointment_id, doctor_username))
                else:
                    cur = conn.execute(sql, (new_status, appointment_id))
                return cur.rowcount > 0

    def create_notification(
        self,
        appointment_id: int,
        appointment_number: str,
        doctor_username: str,
        recipient_mobile: str,
        notification_type: str,
        body: str,
        delivery_status: str,
        sent_by: str,
        channel: str = "sms",
    ) -> Dict[str, Any]:
        ch = channel if channel in ("sms", "whatsapp") else "sms"
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO notifications
                (appointment_id, appointment_number, doctor_username, recipient_mobile,
                 channel, notification_type, body, delivery_status, sent_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    appointment_id,
                    appointment_number,
                    doctor_username,
                    recipient_mobile,
                    ch,
                    notification_type,
                    body,
                    delivery_status,
                    sent_by,
                    now,
                ),
            )
            return {
                "id": cur.lastrowid,
                "appointment_id": appointment_id,
                "appointment_number": appointment_number,
                "doctor_username": doctor_username,
                "recipient_mobile": recipient_mobile,
                "channel": ch,
                "notification_type": notification_type,
                "body": body,
                "delivery_status": delivery_status,
                "sent_by": sent_by,
                "created_at": now,
            }

    def list_notifications(
        self, doctor_username: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if doctor_username:
                rows = conn.execute(
                    """
                    SELECT id, appointment_id, appointment_number, doctor_username,
                           recipient_mobile, channel, notification_type, body,
                           delivery_status, sent_by, created_at
                    FROM notifications
                    WHERE doctor_username = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (doctor_username, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, appointment_id, appointment_number, doctor_username,
                           recipient_mobile, channel, notification_type, body,
                           delivery_status, sent_by, created_at
                    FROM notifications
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def log_audit(self, actor: str, action: str, ip_address: str, status_code: int) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (actor, action, ip_address, status_code, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (actor, action, ip_address, status_code, now),
            )

    def list_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, actor, action, ip_address, status_code, created_at
                FROM audit_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_appointments(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM appointments").fetchone()
            return int(row["cnt"]) if row else 0

    def register_patient(
        self,
        first_name: str,
        last_name: str,
        mobile: str,
        password: str,
        email: str = "",
        gender: str = "",
        blood_group: str = "",
        address: str = "",
        emergency_contact_name: str = "",
        emergency_contact_phone: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Atomically register a new patient account with unique PAT-YYYYMMDD-NNN code and salted scrypt hash."""
        username = mobile
        today_compact = ist_today().replace("-", "")
        now = int(time.time())
        pw_hash = hash_password(password)
        with self._booking_lock:
            with self._connect() as conn:
                exists = conn.execute(
                    "SELECT id FROM users WHERE username = ?", (username,)
                ).fetchone()
                if exists:
                    return None
                cnt_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM patients WHERE patient_code LIKE ?",
                    (f"PAT-{today_compact}-%",),
                ).fetchone()
                seq = (int(cnt_row["cnt"]) if cnt_row else 0) + 1
                patient_code = f"PAT-{today_compact}-{seq:03d}"
                conn.execute(
                    """
                    INSERT INTO users (username, full_name, role, department, password_hash, created_at)
                    VALUES (?, ?, 'patient', 'Patient', ?, ?)
                    """,
                    (username, f"{first_name} {last_name}", pw_hash, now),
                )
                conn.execute(
                    """
                    INSERT INTO patients
                    (patient_code, username, first_name, last_name, mobile, email, gender,
                     blood_group, address, emergency_contact_name, emergency_contact_phone, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        patient_code,
                        username,
                        first_name,
                        last_name,
                        mobile,
                        email,
                        gender,
                        blood_group,
                        address,
                        emergency_contact_name,
                        emergency_contact_phone,
                        now,
                    ),
                )
                return {
                    "patient_code": patient_code,
                    "username": username,
                    "first_name": first_name,
                    "last_name": last_name,
                    "mobile": mobile,
                    "email": email,
                    "gender": gender,
                    "blood_group": blood_group,
                    "address": address,
                    "emergency_contact_name": emergency_contact_name,
                    "emergency_contact_phone": emergency_contact_phone,
                    "created_at": now,
                }

    def get_patient_profile(self, username: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT patient_code, username, first_name, last_name, mobile, email,
                       gender, blood_group, address, emergency_contact_name,
                       emergency_contact_phone, created_at
                FROM patients
                WHERE username = ?
                """,
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def update_patient_profile(
        self,
        username: str,
        email: str,
        address: str,
        blood_group: str,
        emergency_contact_name: str,
        emergency_contact_phone: str,
    ) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE patients
                SET email = ?, address = ?, blood_group = ?,
                    emergency_contact_name = ?, emergency_contact_phone = ?
                WHERE username = ?
                """,
                (email, address, blood_group, emergency_contact_name, emergency_contact_phone, username),
            )
            return cur.rowcount > 0

    def list_patient_appointments(self, patient_code: str, mobile: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT a.id, a.appointment_number, a.reference_code, a.appointment_date, a.slot_time,
                       a.qr_token, a.queue_token, a.first_name, a.last_name, a.mobile, a.department,
                       a.doctor_username, a.message, a.status, a.patient_code, a.created_at,
                       COALESCE(a.consultation_type, 'in_person') AS consultation_type,
                       COALESCE(a.video_room_id, '') AS video_room_id,
                       COALESCE(a.video_room_active, 0) AS video_room_active,
                       COALESCE(p.payment_status, 'PENDING') AS payment_status
                FROM appointments a
                LEFT JOIN payments p ON p.appointment_id = a.id
                WHERE a.patient_code = ? OR a.mobile = ?
                ORDER BY a.appointment_date DESC, a.created_at DESC
                LIMIT 100
                """,
                (patient_code, mobile),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                can_join = (
                    d["consultation_type"] == "video_call"
                    and str(d["payment_status"]).upper() == "PAID"
                    and bool(d["video_room_active"])
                    and bool(d["video_room_id"])
                    and str(d["status"]).lower() != "cancelled"
                )
                d["video_join_url"] = f"https://meet.jit.si/{d['video_room_id']}" if can_join else ""
                d["video_room_active"] = bool(d["video_room_active"]) if d["consultation_type"] == "video_call" else False
                d.pop("video_room_id", None)
                out.append(d)
            return out

    def get_patient_appointment_by_id(
        self, appointment_id: int, patient_code: str, mobile: str
    ) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, appointment_number, reference_code, appointment_date, first_name,
                       last_name, mobile, department, doctor_username, message, status,
                       patient_code, created_at
                FROM appointments
                WHERE id = ? AND (patient_code = ? OR mobile = ?)
                """,
                (appointment_id, patient_code, mobile),
            ).fetchone()
            return dict(row) if row else None

    def get_doctor_fee_inr(self, doctor_username: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT consultation_fee_inr FROM doctors WHERE username = ?",
                (doctor_username,),
            ).fetchone()
            return int(row["consultation_fee_inr"]) if row else 500

    def create_payment_record(
        self,
        appointment_id: int,
        appointment_number: str,
        doctor_username: str,
        method: str,
        provider_order_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = int(time.time())
        order_id = provider_order_id if (method == "online_razorpay" and provider_order_id) else (
            f"order_test_{secrets.token_hex(8)}" if method == "online_razorpay" else None
        )
        with self._connect() as conn:
            fee_row = conn.execute(
                "SELECT consultation_fee_inr FROM doctors WHERE username = ?",
                (doctor_username,),
            ).fetchone()
            amount_inr = int(fee_row["consultation_fee_inr"]) if fee_row else 500
            cur = conn.execute(
                """
                INSERT INTO payments
                (appointment_id, appointment_number, amount_inr, method, payment_status, provider_order_id, created_at)
                VALUES (?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (appointment_id, appointment_number, amount_inr, method, order_id, now),
            )
            return {
                "id": cur.lastrowid,
                "appointment_id": appointment_id,
                "appointment_number": appointment_number,
                "amount_inr": amount_inr,
                "amount_paise": amount_inr * 100,
                "currency": "INR",
                "method": method,
                "payment_status": "PENDING",
                "provider_order_id": order_id,
                "receipt_number": None,
            }

    def mark_payment_paid(
        self,
        appointment_id: Optional[int] = None,
        provider_order_id: Optional[str] = None,
        provider_payment_id: Optional[str] = None,
        collected_by: str = "razorpay_verified",
    ) -> Optional[Dict[str, Any]]:
        """Atomically mark a payment PAID and issue a unique receipt number (RCP-YYYYMMDD-NNN)."""
        today_compact = ist_today().replace("-", "")
        now = int(time.time())
        with self._booking_lock:
            with self._connect() as conn:
                if provider_order_id:
                    row = conn.execute(
                        "SELECT * FROM payments WHERE provider_order_id = ?",
                        (provider_order_id,),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT * FROM payments WHERE appointment_id = ?",
                        (appointment_id,),
                    ).fetchone()
                if not row:
                    return None
                if row["payment_status"] == "PAID":
                    return dict(row)
                cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM payments WHERE receipt_number LIKE ?",
                    (f"RCP-{today_compact}-%",),
                ).fetchone()
                seq = (int(cnt["cnt"]) if cnt else 0) + 1
                receipt_no = f"RCP-{today_compact}-{seq:03d}"
                conn.execute(
                    """
                    UPDATE payments
                    SET payment_status = 'PAID',
                        receipt_number = ?,
                        provider_payment_id = COALESCE(?, provider_payment_id),
                        collected_by = ?,
                        paid_at = ?
                    WHERE id = ?
                    """,
                    (receipt_no, provider_payment_id, collected_by, now, row["id"]),
                )
                conn.execute(
                    "UPDATE invoices SET status = 'PAID' WHERE appointment_id = ? AND status = 'UNPAID'",
                    (row["appointment_id"],),
                )
                updated = conn.execute("SELECT * FROM payments WHERE id = ?", (row["id"],)).fetchone()
                return dict(updated) if updated else None

    def record_webhook_event(self, event_id: str, provider_order_id: str) -> bool:
        """Returns True if event is new, False if duplicate webhook replay."""
        now = int(time.time())
        with self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO payment_webhooks (event_id, provider_order_id, received_at) VALUES (?, ?, ?)",
                    (event_id, provider_order_id, now),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def checkin_by_qr_token(self, qr_token: str) -> Optional[Dict[str, Any]]:
        """Verify opaque QR token on backend, mark checked in, and assign sequential daily queue token."""
        now = int(time.time())
        with self._booking_lock:
            with self._connect() as conn:
                appt = conn.execute(
                    """
                    SELECT a.id, a.appointment_number, a.appointment_date, a.slot_time,
                           a.department, a.doctor_username, a.status, a.checked_in_at, a.queue_token,
                           p.payment_status, p.method AS payment_method, p.amount_inr, p.receipt_number
                    FROM appointments a
                    LEFT JOIN payments p ON p.appointment_id = a.id
                    WHERE a.qr_token = ? AND a.qr_token != '' AND a.status != 'cancelled'
                    """,
                    (qr_token,),
                ).fetchone()
                if not appt:
                    return None
                if appt["checked_in_at"]:
                    return dict(appt)
                cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM appointments WHERE appointment_date = ? AND queue_token != ''",
                    (appt["appointment_date"],),
                ).fetchone()
                seq = (int(cnt["cnt"]) if cnt else 0) + 1
                queue_token = f"Q-{seq:03d}"
                conn.execute(
                    "UPDATE appointments SET checked_in_at = ?, queue_token = ? WHERE id = ?",
                    (now, queue_token, appt["id"]),
                )
                res = dict(appt)
                res["checked_in_at"] = now
                res["queue_token"] = queue_token
                return res

    def cancel_patient_appointment(self, appointment_id: int, patient_code: str, mobile: str) -> bool:
        with self._booking_lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE appointments
                    SET status = 'cancelled', video_room_active = 0
                    WHERE id = ? AND (patient_code = ? OR mobile = ?) AND status NOT IN ('completed', 'cancelled')
                    """,
                    (appointment_id, patient_code, mobile),
                )
                return cur.rowcount > 0

    def reschedule_patient_appointment(
        self, appointment_id: int, patient_code: str, mobile: str, new_date: str, new_slot: str
    ) -> Optional[Dict[str, Any]]:
        if new_date < ist_today():
            raise SlotUnavailableError("Cannot reschedule to a past date.")
        with self._booking_lock:
            with self._connect() as conn:
                appt = conn.execute(
                    """
                    SELECT * FROM appointments
                    WHERE id = ? AND (patient_code = ? OR mobile = ?) AND status NOT IN ('completed', 'cancelled')
                    """,
                    (appointment_id, patient_code, mobile),
                ).fetchone()
                if not appt:
                    return None
                working_slots, closed_reason = self._compute_working_slots(conn, appt["doctor_username"], new_date)
                if closed_reason:
                    raise SlotUnavailableError(closed_reason)
                if new_slot not in working_slots:
                    raise SlotUnavailableError(f"Time slot {new_slot} is not available.")
                taken = conn.execute(
                    """
                    SELECT id FROM appointments
                    WHERE doctor_username = ? AND appointment_date = ? AND slot_time = ?
                      AND status != 'cancelled' AND id != ?
                    """,
                    (appt["doctor_username"], new_date, new_slot, appointment_id),
                ).fetchone()
                if taken:
                    raise SlotConflictError(f"Time slot {new_slot} on {new_date} is already booked.")
                conn.execute(
                    "UPDATE appointments SET appointment_date = ?, slot_time = ? WHERE id = ?",
                    (new_date, new_slot, appointment_id),
                )
                updated = conn.execute("SELECT * FROM appointments WHERE id = ?", (appointment_id,)).fetchone()
                return dict(updated) if updated else None

    def create_prescription(
        self,
        appointment_id: int,
        doctor_username: str,
        diagnosis: str,
        medicines_text: str,
        advice: str = "",
        follow_up_date: str = "",
    ) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self._connect() as conn:
            appt = conn.execute(
                "SELECT id, patient_code, doctor_username FROM appointments WHERE id = ? AND doctor_username = ?",
                (appointment_id, doctor_username),
            ).fetchone()
            if not appt:
                return None
            cur = conn.execute(
                """
                INSERT INTO prescriptions
                (appointment_id, patient_code, doctor_username, diagnosis, medicines_text, advice, follow_up_date, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    appointment_id,
                    appt["patient_code"] or "",
                    doctor_username,
                    diagnosis,
                    medicines_text,
                    advice,
                    follow_up_date,
                    now,
                ),
            )
            return {
                "id": cur.lastrowid,
                "appointment_id": appointment_id,
                "patient_code": appt["patient_code"] or "",
                "doctor_username": doctor_username,
                "diagnosis": diagnosis,
                "medicines_text": medicines_text,
                "advice": advice,
                "follow_up_date": follow_up_date,
                "created_at": now,
            }

    def list_patient_prescriptions(self, patient_code: str, mobile: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT p.id, p.appointment_id, a.appointment_number, p.doctor_username,
                       p.diagnosis, p.medicines_text, p.advice, p.follow_up_date, p.created_at
                FROM prescriptions p
                JOIN appointments a ON a.id = p.appointment_id
                WHERE p.patient_code = ? OR a.mobile = ?
                ORDER BY p.id DESC
                LIMIT 100
                """,
                (patient_code, mobile),
            ).fetchall()
            return [dict(r) for r in rows]

    def generate_unified_invoice(self, appointment_id: int, pharmacy_inr: int = 0) -> Optional[Dict[str, Any]]:
        today_compact = ist_today().replace("-", "")
        now = int(time.time())
        with self._booking_lock:
            with self._connect() as conn:
                appt = conn.execute(
                    "SELECT id, patient_code, doctor_username FROM appointments WHERE id = ?",
                    (appointment_id,),
                ).fetchone()
                if not appt:
                    return None
                consult_fee = self.get_doctor_fee_inr(appt["doctor_username"])
                lab_row = conn.execute(
                    "SELECT COALESCE(SUM(price_inr), 0) AS total FROM lab_tests WHERE appointment_id = ?",
                    (appointment_id,),
                ).fetchone()
                lab_inr = int(lab_row["total"]) if lab_row else 0
                pay_row = conn.execute(
                    "SELECT payment_status FROM payments WHERE appointment_id = ?",
                    (appointment_id,),
                ).fetchone()
                pay_st = str(pay_row["payment_status"]).upper() if pay_row else "PENDING"
                extra_charges = lab_inr + max(0, pharmacy_inr)
                inv_status = (
                    "REFUNDED"
                    if pay_st == "REFUNDED"
                    else ("PAID" if pay_st == "PAID" and extra_charges == 0 else "UNPAID")
                )
                total_inr = consult_fee + extra_charges
                cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM invoices WHERE invoice_number LIKE ?",
                    (f"INV-{today_compact}-%",),
                ).fetchone()
                seq = (int(cnt["cnt"]) if cnt else 0) + 1
                inv_no = f"INV-{today_compact}-{seq:03d}"
                cur = conn.execute(
                    """
                    INSERT INTO invoices
                    (invoice_number, appointment_id, patient_code, consultation_inr, lab_inr, pharmacy_inr, total_inr, status, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (inv_no, appointment_id, appt["patient_code"] or "", consult_fee, lab_inr, max(0, pharmacy_inr), total_inr, inv_status, now),
                )
                return {
                    "id": cur.lastrowid,
                    "invoice_number": inv_no,
                    "appointment_id": appointment_id,
                    "consultation_inr": consult_fee,
                    "lab_inr": lab_inr,
                    "pharmacy_inr": max(0, pharmacy_inr),
                    "total_inr": total_inr,
                    "status": inv_status,
                }

    def list_invoices(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT i.id, i.invoice_number, i.appointment_id, a.appointment_number,
                       a.appointment_date, a.first_name, a.last_name, a.department,
                       i.consultation_inr, i.lab_inr, i.pharmacy_inr, i.total_inr, i.status, i.created_at,
                       COALESCE(p.payment_status, 'PENDING') AS payment_status,
                       COALESCE(p.receipt_number, '') AS receipt_number,
                       COALESCE(p.method, '') AS payment_method,
                       COALESCE(r.refund_code, '') AS refund_code
                FROM invoices i
                JOIN appointments a ON a.id = i.appointment_id
                LEFT JOIN payments p ON p.appointment_id = a.id
                LEFT JOIN refunds r ON r.appointment_id = a.id
                ORDER BY i.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_invoice_detail(self, invoice_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT i.id, i.invoice_number, i.appointment_id, i.patient_code,
                       i.consultation_inr, i.lab_inr, i.pharmacy_inr, i.total_inr,
                       i.status, i.created_at,
                       a.appointment_number, a.appointment_date, a.slot_time, a.consultation_type,
                       a.first_name, a.last_name, a.mobile, a.department, a.doctor_username,
                       a.status AS appointment_status,
                       COALESCE(d.full_name, '') AS doctor_name,
                       COALESCE(d.reg_no, '') AS doctor_reg_no,
                       COALESCE(p.receipt_number, '') AS receipt_number,
                       COALESCE(p.payment_status, 'PENDING') AS payment_status,
                       COALESCE(p.method, '') AS payment_method,
                       COALESCE(p.amount_inr, i.consultation_inr) AS payment_amount_inr,
                       COALESCE(p.collected_by, '') AS collected_by,
                       p.paid_at,
                       COALESCE(r.refund_code, '') AS refund_code,
                       COALESCE(r.amount_inr, 0) AS refund_amount_inr,
                       COALESCE(r.reason, '') AS refund_reason,
                       COALESCE(r.processed_by, '') AS refunded_by
                FROM invoices i
                JOIN appointments a ON a.id = i.appointment_id
                LEFT JOIN doctors d ON d.username = a.doctor_username
                LEFT JOIN payments p ON p.appointment_id = a.id
                LEFT JOIN refunds r ON r.appointment_id = a.id
                WHERE i.id = ?
                """,
                (invoice_id,),
            ).fetchone()
            if not row:
                return None
            out = dict(row)
            out["created_at_ist"] = _dt.fromtimestamp(int(out["created_at"]), IST).strftime("%Y-%m-%d %H:%M IST")
            out["paid_at_ist"] = (
                _dt.fromtimestamp(int(out["paid_at"]), IST).strftime("%Y-%m-%d %H:%M IST")
                if out.get("paid_at")
                else ""
            )
            return out

    def list_refunds(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT r.id, r.refund_code, r.payment_id, r.appointment_id, r.amount_inr,
                       r.reason, r.status, r.processed_by, r.created_at,
                       a.appointment_number, a.first_name, a.last_name, a.department
                FROM refunds r
                JOIN appointments a ON a.id = r.appointment_id
                ORDER BY r.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_monthly_billing_report(self, month: str, limit: int = 2000) -> Dict[str, Any]:
        """Compute monthly IST billing totals and accounting ledger rows (capped by LIMIT)."""
        year, mon = map(int, month.split("-"))
        start_dt = _dt(year, mon, 1, 0, 0, 0, tzinfo=IST)
        end_dt = (
            _dt(year + 1, 1, 1, 0, 0, 0, tzinfo=IST)
            if mon == 12
            else _dt(year, mon + 1, 1, 0, 0, 0, tzinfo=IST)
        )
        start_ts = int(start_dt.timestamp())
        end_ts = int(end_dt.timestamp())
        with self._connect() as conn:
            appts_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM appointments WHERE created_at >= ? AND created_at < ?",
                    (start_ts, end_ts),
                ).fetchone()[0]
            )
            collected_row = conn.execute(
                """
                SELECT COALESCE(SUM(amount_inr), 0) AS total_paid,
                       COALESCE(SUM(CASE WHEN method = 'online_razorpay' THEN amount_inr ELSE 0 END), 0) AS online_paid,
                       COALESCE(SUM(CASE WHEN method = 'pay_at_hospital' THEN amount_inr ELSE 0 END), 0) AS cash_paid
                FROM payments
                WHERE payment_status = 'PAID'
                  AND COALESCE(paid_at, created_at) >= ?
                  AND COALESCE(paid_at, created_at) < ?
                """,
                (start_ts, end_ts),
            ).fetchone()
            pending_inr = int(
                conn.execute(
                    """
                    SELECT COALESCE(SUM(p.amount_inr), 0)
                    FROM payments p
                    JOIN appointments a ON a.id = p.appointment_id
                    WHERE p.payment_status = 'PENDING'
                      AND a.status != 'cancelled'
                      AND p.created_at >= ?
                      AND p.created_at < ?
                    """,
                    (start_ts, end_ts),
                ).fetchone()[0]
            )
            rfd_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(SUM(amount_inr), 0) AS total_rfd
                FROM refunds
                WHERE created_at >= ? AND created_at < ?
                """,
                (start_ts, end_ts),
            ).fetchone()
            inv_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(SUM(total_inr), 0) AS total_inv
                FROM invoices
                WHERE created_at >= ? AND created_at < ?
                """,
                (start_ts, end_ts),
            ).fetchone()
            collected_inr = int(collected_row["total_paid"]) if collected_row else 0
            online_inr = int(collected_row["online_paid"]) if collected_row else 0
            cash_inr = int(collected_row["cash_paid"]) if collected_row else 0
            refunds_cnt = int(rfd_row["cnt"]) if rfd_row else 0
            refunded_inr = int(rfd_row["total_rfd"]) if rfd_row else 0
            invoices_cnt = int(inv_row["cnt"]) if inv_row else 0
            invoices_total_inr = int(inv_row["total_inv"]) if inv_row else 0

            raw_rows = conn.execute(
                """
                SELECT a.id AS appointment_id, a.appointment_number, a.appointment_date,
                       COALESCE(a.slot_time, '') AS slot_time,
                       COALESCE(a.consultation_type, 'in_person') AS consultation_type,
                       a.first_name, a.last_name, a.mobile, a.department, a.doctor_username,
                       a.status AS appointment_status, a.created_at AS booked_at,
                       COALESCE(d.full_name, a.doctor_username) AS doctor_name,
                       COALESCE(p.receipt_number, '') AS receipt_number,
                       COALESCE(p.amount_inr, 0) AS fee_inr,
                       COALESCE(p.method, '') AS payment_method,
                       COALESCE(p.payment_status, 'PENDING') AS payment_status,
                       COALESCE(p.collected_by, '') AS collected_by,
                       p.paid_at,
                       COALESCE((SELECT i.invoice_number FROM invoices i WHERE i.appointment_id = a.id ORDER BY i.id DESC LIMIT 1), '') AS invoice_number,
                       COALESCE((SELECT i.total_inr FROM invoices i WHERE i.appointment_id = a.id ORDER BY i.id DESC LIMIT 1), 0) AS invoice_total_inr,
                       COALESCE((SELECT i.status FROM invoices i WHERE i.appointment_id = a.id ORDER BY i.id DESC LIMIT 1), '') AS invoice_status,
                       COALESCE(r.refund_code, '') AS refund_code,
                       COALESCE(r.amount_inr, 0) AS refund_amount_inr,
                       COALESCE(r.reason, '') AS refund_reason,
                       COALESCE(r.processed_by, '') AS refunded_by,
                       r.created_at AS refunded_at
                FROM appointments a
                LEFT JOIN doctors d ON d.username = a.doctor_username
                LEFT JOIN payments p ON p.appointment_id = a.id
                LEFT JOIN refunds r ON r.appointment_id = a.id
                WHERE (a.created_at >= ? AND a.created_at < ?)
                   OR (p.paid_at >= ? AND p.paid_at < ?)
                   OR (r.created_at >= ? AND r.created_at < ?)
                   OR EXISTS (
                       SELECT 1 FROM invoices i2
                       WHERE i2.appointment_id = a.id AND i2.created_at >= ? AND i2.created_at < ?
                   )
                ORDER BY a.id ASC
                LIMIT ?
                """,
                (start_ts, end_ts, start_ts, end_ts, start_ts, end_ts, start_ts, end_ts, limit),
            ).fetchall()

            ledger_rows: List[Dict[str, Any]] = []
            for row in raw_rows:
                rec = dict(row)
                rec["booked_at_ist"] = _dt.fromtimestamp(int(rec["booked_at"]), IST).strftime("%Y-%m-%d %H:%M IST")
                rec["paid_at_ist"] = (
                    _dt.fromtimestamp(int(rec["paid_at"]), IST).strftime("%Y-%m-%d %H:%M IST")
                    if rec.get("paid_at")
                    else ""
                )
                rec["refunded_at_ist"] = (
                    _dt.fromtimestamp(int(rec["refunded_at"]), IST).strftime("%Y-%m-%d %H:%M IST")
                    if rec.get("refunded_at")
                    else ""
                )
                ledger_rows.append(rec)

            return {
                "summary": {
                    "month": month,
                    "appointments_count": appts_cnt,
                    "invoices_count": invoices_cnt,
                    "invoices_total_inr": invoices_total_inr,
                    "refunds_count": refunds_cnt,
                    "collected_inr": collected_inr,
                    "online_collected_inr": online_inr,
                    "cash_collected_inr": cash_inr,
                    "pending_inr": pending_inr,
                    "refunded_inr": refunded_inr,
                    "net_collected_inr": collected_inr - refunded_inr,
                },
                "rows": ledger_rows,
            }

    def get_admin_overview(self) -> Dict[str, Any]:
        today = ist_today()
        with self._connect() as conn:
            total_appts = int(conn.execute("SELECT COUNT(*) FROM appointments").fetchone()[0])
            today_appts = int(conn.execute("SELECT COUNT(*) FROM appointments WHERE appointment_date = ?", (today,)).fetchone()[0])
            total_patients = int(conn.execute("SELECT COUNT(*) FROM patients").fetchone()[0])
            total_doctors = int(conn.execute("SELECT COUNT(*) FROM doctors WHERE active = 1").fetchone()[0])
            paid_rev = int(conn.execute("SELECT COALESCE(SUM(amount_inr), 0) FROM payments WHERE payment_status = 'PAID'").fetchone()[0])
            pending_rev = int(conn.execute("SELECT COALESCE(SUM(amount_inr), 0) FROM payments WHERE payment_status = 'PENDING'").fetchone()[0])
            dept_rows = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT d.name AS department,
                           COUNT(a.id) AS appointments,
                           COALESCE(SUM(CASE WHEN p.payment_status = 'PAID' THEN p.amount_inr ELSE 0 END), 0) AS paid_inr,
                           COALESCE(SUM(CASE WHEN p.payment_status = 'PENDING' THEN p.amount_inr ELSE 0 END), 0) AS pending_inr
                    FROM departments d
                    LEFT JOIN doctors doc ON doc.department_code = d.code
                    LEFT JOIN appointments a ON a.doctor_username = doc.username
                    LEFT JOIN payments p ON p.appointment_id = a.id
                    GROUP BY d.code, d.name
                    ORDER BY d.id ASC
                    """
                ).fetchall()
            ]
            return {
                "date_ist": today,
                "total_appointments": total_appts,
                "today_appointments": today_appts,
                "total_patients": total_patients,
                "total_doctors": total_doctors,
                "paid_revenue_inr": paid_rev,
                "pending_revenue_inr": pending_rev,
                "department_breakdown": dept_rows,
            }

    def get_receipt_detail(self, appointment_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT a.id AS appointment_id, a.appointment_number, a.appointment_date, a.slot_time,
                       a.first_name, a.last_name, a.mobile, a.department, a.doctor_username, a.patient_code,
                       p.receipt_number, p.amount_inr, p.method, p.payment_status, p.collected_by
                FROM appointments a
                LEFT JOIN payments p ON p.appointment_id = a.id
                WHERE a.id = ?
                """,
                (appointment_id,),
            ).fetchone()
            return dict(row) if row else None

    def get_prescription_detail(self, prescription_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT pr.id, pr.appointment_id, pr.patient_code, pr.doctor_username,
                       pr.diagnosis, pr.medicines_text, pr.advice, pr.follow_up_date,
                       a.appointment_number, a.appointment_date, a.first_name, a.last_name,
                       a.mobile, a.department
                FROM prescriptions pr
                JOIN appointments a ON a.id = pr.appointment_id
                WHERE pr.id = ?
                """,
                (prescription_id,),
            ).fetchone()
            return dict(row) if row else None

    def set_patient_consent(self, patient_code: str, purpose: str, granted: bool, version: str = "v1.0") -> Dict[str, Any]:
        now = int(time.time())
        g_int = 1 if granted else 0
        w_at = None if granted else now
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO patient_consents (patient_code, purpose, consent_version, granted, granted_at, withdrawn_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(patient_code, purpose) DO UPDATE SET
                    consent_version = excluded.consent_version,
                    granted = excluded.granted,
                    granted_at = CASE WHEN excluded.granted = 1 THEN excluded.granted_at ELSE patient_consents.granted_at END,
                    withdrawn_at = excluded.withdrawn_at
                """,
                (patient_code, purpose, version, g_int, now, w_at),
            )
            return {
                "patient_code": patient_code,
                "purpose": purpose,
                "consent_version": version,
                "granted": granted,
                "withdrawn_at": w_at,
            }

    def create_privacy_request(self, patient_code: str, request_type: str, details: str) -> Dict[str, Any]:
        today_compact = ist_today().replace("-", "")
        now = int(time.time())
        with self._booking_lock:
            with self._connect() as conn:
                cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM privacy_requests WHERE request_code LIKE ?",
                    (f"PRV-{today_compact}-%",),
                ).fetchone()
                seq = (int(cnt["cnt"]) if cnt else 0) + 1
                req_code = f"PRV-{today_compact}-{seq:03d}"
                cur = conn.execute(
                    """
                    INSERT INTO privacy_requests (request_code, patient_code, request_type, details, status, created_at)
                    VALUES (?, ?, ?, ?, 'submitted', ?)
                    """,
                    (req_code, patient_code, request_type, details, now),
                )
                return {
                    "id": cur.lastrowid,
                    "request_code": req_code,
                    "patient_code": patient_code,
                    "request_type": request_type,
                    "details": details,
                    "status": "submitted",
                    "created_at": now,
                }

    def update_privacy_request(
        self, request_id: int, status: str, resolved_by: str, resolution_note: str = ""
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if status not in ("submitted", "in_review", "completed", "retained_legal"):
            return None, "invalid_status"
        now = int(time.time())
        res_ts = now if status in ("completed", "retained_legal") else None
        with self._booking_lock:
            with self._connect() as conn:
                existing = conn.execute(
                    "SELECT * FROM privacy_requests WHERE id = ?", (request_id,)
                ).fetchone()
                if not existing:
                    return None, "not_found"
                conn.execute(
                    """
                    UPDATE privacy_requests
                    SET status = ?, resolved_at = ?, resolved_by = ?, resolution_note = ?
                    WHERE id = ?
                    """,
                    (status, res_ts, resolved_by, resolution_note, request_id),
                )
                updated = conn.execute(
                    "SELECT * FROM privacy_requests WHERE id = ?", (request_id,)
                ).fetchone()
                return (dict(updated) if updated else None), None

    def export_patient_dpdp_bundle(self, username: str) -> Optional[Dict[str, Any]]:
        """Assemble a machine-readable DPDP Act 2023 personal data export strictly for the owning patient."""
        prof = self.get_patient_profile(username)
        if not prof:
            return None
        p_code = prof["patient_code"]
        p_mob = prof["mobile"]
        with self._connect() as conn:
            consents = [
                dict(r)
                for r in conn.execute(
                    "SELECT purpose, consent_version, granted, granted_at, withdrawn_at FROM patient_consents WHERE patient_code = ? ORDER BY id ASC",
                    (p_code,),
                ).fetchall()
            ]
            invoices = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT i.invoice_number, a.appointment_number, i.consultation_inr, i.lab_inr,
                           i.pharmacy_inr, i.total_inr, i.status, i.created_at
                    FROM invoices i
                    JOIN appointments a ON a.id = i.appointment_id
                    WHERE a.patient_code = ? OR a.mobile = ?
                    ORDER BY i.id DESC
                    """,
                    (p_code, p_mob),
                ).fetchall()
            ]
        return {
            "dpdp_notice": "Patient Data Portability Export under DPDP Act 2023",
            "exported_at_ist": ist_now_iso(),
            "hospital": "Shri R.M. Patil Multi Speciality Hospital & Trauma Care, Chakur",
            "patient_profile": prof,
            "consents": consents,
            "privacy_requests": self.list_privacy_requests(patient_code=p_code),
            "appointments": self.list_patient_appointments(p_code, p_mob),
            "prescriptions": self.list_patient_prescriptions(p_code, p_mob),
            "invoices": invoices,
        }

    def list_privacy_requests(self, patient_code: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if patient_code:
                rows = conn.execute(
                    "SELECT * FROM privacy_requests WHERE patient_code = ? ORDER BY id DESC LIMIT 50",
                    (patient_code,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM privacy_requests ORDER BY id DESC LIMIT 100"
                ).fetchall()
            return [dict(r) for r in rows]

    def process_refund(self, appointment_id: int, reason: str, processed_by: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Refund a PAID payment atomically. Prevents double-refunds (409)."""
        today_compact = ist_today().replace("-", "")
        now = int(time.time())
        with self._booking_lock:
            with self._connect() as conn:
                pay = conn.execute(
                    "SELECT * FROM payments WHERE appointment_id = ?", (appointment_id,)
                ).fetchone()
                if not pay:
                    return None, "not_found"
                if pay["payment_status"] == "REFUNDED":
                    return None, "already_refunded"
                if pay["payment_status"] != "PAID":
                    return None, "not_paid"
                cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM refunds WHERE refund_code LIKE ?",
                    (f"RFD-{today_compact}-%",),
                ).fetchone()
                seq = (int(cnt["cnt"]) if cnt else 0) + 1
                rfd_code = f"RFD-{today_compact}-{seq:03d}"
                conn.execute(
                    "UPDATE payments SET payment_status = 'REFUNDED' WHERE id = ?",
                    (pay["id"],),
                )
                conn.execute(
                    "UPDATE invoices SET status = 'REFUNDED' WHERE appointment_id = ?",
                    (appointment_id,),
                )
                cur = conn.execute(
                    """
                    INSERT INTO refunds (refund_code, payment_id, appointment_id, amount_inr, reason, status, processed_by, created_at)
                    VALUES (?, ?, ?, ?, ?, 'PROCESSED', ?, ?)
                    """,
                    (rfd_code, pay["id"], appointment_id, pay["amount_inr"], reason, processed_by, now),
                )
                return {
                    "id": cur.lastrowid,
                    "refund_code": rfd_code,
                    "payment_id": pay["id"],
                    "appointment_id": appointment_id,
                    "amount_inr": pay["amount_inr"],
                    "reason": reason,
                    "status": "PROCESSED",
                    "processed_by": processed_by,
                }, None

    def enqueue_staff_notification_outbox(
        self,
        appointment_id: int,
        appointment_number: str,
        doctor_username: str,
        recipient_mobile: str,
        notification_type: str,
        body: str,
        sent_by: str,
        channels: Tuple[str, ...],
        max_attempts: int = 5,
        idempotency_prefix: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Atomically persist notification rows and matching outbox jobs in one SQLite transaction."""
        now = int(time.time())
        prefix = idempotency_prefix or f"staff_notify:{appointment_id}:{now}:{secrets.token_hex(6)}"

        def _tx(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            saved: List[Dict[str, Any]] = []
            for raw_ch in channels:
                ch = raw_ch if raw_ch in ("sms", "whatsapp") else "sms"
                cur = conn.execute(
                    """
                    INSERT INTO notifications
                    (appointment_id, appointment_number, doctor_username, recipient_mobile,
                     channel, notification_type, body, delivery_status, sent_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)
                    """,
                    (appointment_id, appointment_number, doctor_username, recipient_mobile, ch, notification_type, body, sent_by, now),
                )
                nid = int(cur.lastrowid)
                conn.execute(
                    """
                    INSERT INTO background_jobs
                    (job_type, idempotency_key, payload_json, status, attempts, max_attempts, run_after, created_at, updated_at)
                    VALUES ('appointment_notification', ?, ?, 'pending', 0, ?, ?, ?, ?)
                    """,
                    (
                        f"{prefix}:{ch}",
                        json.dumps({"appointment_id": appointment_id, "notification_id": nid, "channel": ch}, separators=(",", ":")),
                        max(1, int(max_attempts)),
                        now,
                        now,
                        now,
                    ),
                )
                saved.append(
                    {
                        "id": nid,
                        "appointment_id": appointment_id,
                        "appointment_number": appointment_number,
                        "doctor_username": doctor_username,
                        "recipient_mobile": recipient_mobile,
                        "channel": ch,
                        "notification_type": notification_type,
                        "body": body,
                        "delivery_status": "queued",
                        "sent_by": sent_by,
                        "created_at": now,
                    }
                )
            return saved

        return self._run_with_busy_retry(_tx)

    def enqueue_job(
        self,
        job_type: str,
        idempotency_key: str,
        payload_json: str,
        delay_sec: int = 0,
        max_attempts: int = 5,
    ) -> Tuple[bool, Optional[int]]:
        """Enqueue a durable background job. Returns (False, None) if duplicate idempotency_key."""
        now = int(time.time())

        def _tx(conn: sqlite3.Connection) -> Tuple[bool, Optional[int]]:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO background_jobs
                    (job_type, idempotency_key, payload_json, status, attempts, max_attempts, run_after, created_at, updated_at)
                    VALUES (?, ?, ?, 'pending', 0, ?, ?, ?, ?)
                    """,
                    (job_type, idempotency_key, payload_json, max(1, int(max_attempts)), now + max(0, delay_sec), now, now),
                )
                return True, cur.lastrowid
            except sqlite3.IntegrityError:
                return False, None

        return self._run_with_busy_retry(_tx)

    def claim_next_due_job(
        self,
        worker_id: str,
        lease_sec: int = 60,
        now_ts: Optional[int] = None,
        job_types: Optional[Tuple[str, ...]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Atomically claim the next due pending job or recover an expired processing lease via BEGIN IMMEDIATE."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        lease_until = now + max(1, int(lease_sec))

        def _tx(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
            # Sweep expired processing leases that have already exhausted max_attempts into terminal 'dead'
            conn.execute(
                """
                UPDATE background_jobs
                SET status = 'dead',
                    dead_at = ?,
                    lease_owner = '',
                    lease_until = 0,
                    last_error = CASE WHEN last_error != '' THEN last_error ELSE 'lease_expired_max_attempts' END,
                    updated_at = ?
                WHERE status = 'processing' AND lease_until <= ? AND attempts >= max_attempts
                """,
                (now, now, now),
            )
            type_clause = ""
            extra_params: Tuple[Any, ...] = ()
            if job_types:
                placeholders = ",".join("?" for _ in job_types)
                type_clause = f" AND job_type IN ({placeholders})"
                extra_params = tuple(job_types)

            due_pending = conn.execute(
                f"""
                SELECT id, run_after AS due_ts
                FROM background_jobs
                WHERE status = 'pending' AND run_after <= ?{type_clause}
                ORDER BY run_after ASC, id ASC
                LIMIT 1
                """,
                (now, *extra_params),
            ).fetchone()
            due_expired = conn.execute(
                f"""
                SELECT id, lease_until AS due_ts
                FROM background_jobs
                WHERE status = 'processing' AND lease_until <= ? AND attempts < max_attempts{type_clause}
                ORDER BY lease_until ASC, id ASC
                LIMIT 1
                """,
                (now, *extra_params),
            ).fetchone()

            cand_id: Optional[int] = None
            if due_pending and due_expired:
                cand_id = int(due_pending["id"]) if int(due_pending["due_ts"]) <= int(due_expired["due_ts"]) else int(due_expired["id"])
            elif due_pending:
                cand_id = int(due_pending["id"])
            elif due_expired:
                cand_id = int(due_expired["id"])

            if cand_id is None:
                return None

            cur = conn.execute(
                """
                UPDATE background_jobs
                SET status = 'processing',
                    attempts = attempts + 1,
                    lease_owner = ?,
                    lease_until = ?,
                    updated_at = ?
                WHERE id = ?
                  AND ((status = 'pending' AND run_after <= ?) OR (status = 'processing' AND lease_until <= ? AND attempts < max_attempts))
                """,
                (worker_id, lease_until, now, cand_id, now, now),
            )
            if cur.rowcount != 1:
                return None
            row = conn.execute("SELECT * FROM background_jobs WHERE id = ?", (cand_id,)).fetchone()
            return dict(row) if row else None

        return self._run_with_busy_retry(_tx)

    def get_notification_dispatch_context(self, appointment_id: int, notification_id: int) -> Optional[Dict[str, Any]]:
        """Fetch minimal delivery target data at dispatch time so background_jobs payloads avoid storing PII."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT n.id AS notification_id, n.appointment_id, n.appointment_number,
                       n.channel, n.notification_type, n.body, n.delivery_status,
                       a.mobile, a.status AS appointment_status
                FROM notifications n
                JOIN appointments a ON a.id = n.appointment_id
                WHERE n.id = ? AND n.appointment_id = ?
                """,
                (notification_id, appointment_id),
            ).fetchone()
            return dict(row) if row else None

    def complete_job(
        self,
        job_id: int,
        lease_owner: str,
        notification_id: Optional[int] = None,
        delivery_status: str = "sent",
        now_ts: Optional[int] = None,
    ) -> bool:
        """Mark a leased processing job completed only if caller still holds the active lease."""
        now = int(time.time()) if now_ts is None else int(now_ts)

        def _tx(conn: sqlite3.Connection) -> bool:
            cur = conn.execute(
                """
                UPDATE background_jobs
                SET status = 'completed',
                    completed_at = ?,
                    lease_owner = '',
                    lease_until = 0,
                    last_error = '',
                    updated_at = ?
                WHERE id = ? AND status = 'processing' AND lease_owner = ?
                """,
                (now, now, job_id, lease_owner),
            )
            if cur.rowcount != 1:
                return False
            if notification_id is not None:
                conn.execute(
                    "UPDATE notifications SET delivery_status = ? WHERE id = ?",
                    (delivery_status, notification_id),
                )
            return True

        return self._run_with_busy_retry(_tx)

    def fail_job_attempt(
        self,
        job_id: int,
        lease_owner: str,
        error_summary: str,
        retry_delay_sec: int,
        permanent: bool = False,
        notification_id: Optional[int] = None,
        now_ts: Optional[int] = None,
    ) -> Optional[str]:
        """Transition a failed leased attempt to retry pending backoff or terminal dead state."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        safe_err = str(error_summary or "dispatch_error")[:160]

        def _tx(conn: sqlite3.Connection) -> Optional[str]:
            row = conn.execute(
                "SELECT attempts, max_attempts, status, lease_owner FROM background_jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
            if not row or row["status"] != "processing" or row["lease_owner"] != lease_owner:
                return None
            is_dead = bool(permanent) or int(row["attempts"]) >= int(row["max_attempts"])
            if is_dead:
                cur = conn.execute(
                    """
                    UPDATE background_jobs
                    SET status = 'dead',
                        dead_at = ?,
                        lease_owner = '',
                        lease_until = 0,
                        last_error = ?,
                        updated_at = ?
                    WHERE id = ? AND status = 'processing' AND lease_owner = ?
                    """,
                    (now, safe_err, now, job_id, lease_owner),
                )
                if cur.rowcount != 1:
                    return None
                if notification_id is not None:
                    conn.execute(
                        "UPDATE notifications SET delivery_status = 'failed' WHERE id = ?",
                        (notification_id,),
                    )
                return "dead"

            next_run = now + max(1, int(retry_delay_sec))
            cur = conn.execute(
                """
                UPDATE background_jobs
                SET status = 'pending',
                    run_after = ?,
                    lease_owner = '',
                    lease_until = 0,
                    last_error = ?,
                    updated_at = ?
                WHERE id = ? AND status = 'processing' AND lease_owner = ?
                """,
                (next_run, safe_err, now, job_id, lease_owner),
            )
            if cur.rowcount != 1:
                return None
            if notification_id is not None:
                conn.execute(
                    "UPDATE notifications SET delivery_status = 'retrying' WHERE id = ?",
                    (notification_id,),
                )
            return "pending"

        return self._run_with_busy_retry(_tx)

    def next_pending_job_eta(self) -> Optional[int]:
        """Return earliest scheduled UNIX timestamp among pending jobs, or None if queue empty."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT run_after FROM background_jobs WHERE status = 'pending' ORDER BY run_after ASC LIMIT 1"
            ).fetchone()
            return int(row["run_after"]) if row else None

    def process_pending_jobs(self, limit: int = 20, dispatcher: Optional[Any] = None, worker_id: str = "sync-runner") -> Dict[str, int]:
        """Claim and process due background jobs using durable lease transactions."""
        processed = 0
        failed = 0
        for _ in range(max(1, int(limit))):
            job = self.claim_next_due_job(worker_id=worker_id, lease_sec=60)
            if not job:
                break
            try:
                if dispatcher is not None:
                    dispatcher(job)
                elif job["job_type"] == "appointment_notification":
                    payload = json.loads(job.get("payload_json") or "{}")
                    self.fail_job_attempt(
                        int(job["id"]),
                        worker_id,
                        "no_dispatcher_configured",
                        retry_delay_sec=5,
                        notification_id=payload.get("notification_id"),
                    )
                    failed += 1
                    continue
                self.complete_job(int(job["id"]), lease_owner=worker_id)
                processed += 1
            except Exception as exc:
                self.fail_job_attempt(
                    int(job["id"]),
                    worker_id,
                    str(exc)[:160],
                    retry_delay_sec=5,
                )
                failed += 1
        return {"processed": processed, "failed": failed}

    def get_job_stats(self) -> Dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM background_jobs GROUP BY status").fetchall()
            counts = {"pending": 0, "processing": 0, "completed": 0, "dead": 0, "failed": 0}
            for r in rows:
                counts[r["status"]] = int(r["cnt"])
            return counts

    def list_background_jobs(self, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM background_jobs WHERE status = ? ORDER BY id DESC LIMIT ?",
                    (status, max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM background_jobs ORDER BY id DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
            return [dict(r) for r in rows]

    def revoke_token_persistent(
        self, sig_hash: str, expires_at: int, max_revoked: int, now_ts: Optional[int] = None
    ) -> str:
        """Persistently revoke a hashed session token signature without evicting valid revocations."""
        now = int(time.time()) if now_ts is None else int(now_ts)
        cap = max(1, int(max_revoked))

        def _tx(conn: sqlite3.Connection) -> str:
            conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (now,))
            if expires_at < now:
                return "expired"
            existing = conn.execute("SELECT 1 FROM revoked_tokens WHERE sig_hash = ?", (sig_hash,)).fetchone()
            if existing:
                return "already_revoked"
            cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM revoked_tokens").fetchone()
            if int(cnt_row["cnt"] if cnt_row else 0) >= cap:
                return "capacity_exhausted"
            conn.execute(
                "INSERT INTO revoked_tokens (sig_hash, expires_at, created_at) VALUES (?, ?, ?)",
                (sig_hash, int(expires_at), now),
            )
            return "revoked"

        return self._run_with_busy_retry(_tx)

    def is_token_revoked_persistent(self, sig_hash: str) -> bool:
        """Check SQLite revocation table; raises on DB error so caller fails closed."""
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM revoked_tokens WHERE sig_hash = ? LIMIT 1", (sig_hash,)).fetchone()
            return row is not None

    def count_active_revoked_tokens(self, now_ts: Optional[int] = None) -> int:
        now = int(time.time()) if now_ts is None else int(now_ts)
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM revoked_tokens WHERE expires_at >= ?", (now,)).fetchone()
            return int(row["cnt"] if row else 0)

    def consume_recovery_rate_limit(
        self,
        bucket_key: str,
        limit: int,
        window_sec: float,
        max_rows: int = 16384,
        now_ms: Optional[int] = None,
    ) -> Tuple[bool, int]:
        """Atomically evaluate and record a keyed password-recovery limit across processes/restarts."""
        now_val = int(time.time() * 1000) if now_ms is None else int(now_ms)
        win_ms = max(1000, int(round(float(window_sec) * 1000)))
        cutoff_ms = now_val - win_ms
        cap = max(1, int(max_rows))

        def _tx(conn: sqlite3.Connection) -> Tuple[bool, int]:
            conn.execute("DELETE FROM recovery_rate_limits WHERE expires_at_ms <= ?", (now_val,))
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt, MIN(created_at_ms) AS oldest
                FROM recovery_rate_limits
                WHERE bucket_key = ? AND created_at_ms > ?
                """,
                (bucket_key, cutoff_ms),
            ).fetchone()
            cnt = int(row["cnt"] if row else 0)
            if cnt >= max(1, int(limit)):
                oldest = int(row["oldest"] if row and row["oldest"] is not None else now_val)
                retry_sec = max(1, int(((oldest + win_ms - now_val) + 999) // 1000))
                return False, retry_sec
            tot_row = conn.execute("SELECT COUNT(*) AS cnt FROM recovery_rate_limits").fetchone()
            if int(tot_row["cnt"] if tot_row else 0) >= cap:
                return False, max(1, int(round(win_ms / 1000.0)))
            conn.execute(
                "INSERT INTO recovery_rate_limits (bucket_key, created_at_ms, expires_at_ms) VALUES (?, ?, ?)",
                (bucket_key, now_val, now_val + win_ms),
            )
            return True, 0

        return self._run_with_busy_retry(_tx)

    def clear_recovery_rate_limits(self, bucket_key: Optional[str] = None) -> None:
        def _tx(conn: sqlite3.Connection) -> None:
            if bucket_key:
                conn.execute("DELETE FROM recovery_rate_limits WHERE bucket_key = ?", (bucket_key,))
            else:
                conn.execute("DELETE FROM recovery_rate_limits")

        self._run_with_busy_retry(_tx)

    def update_user_recovery_contact(self, username: str, email: str, phone: str) -> bool:
        """Persist a user's recovery email and phone for self-service password reset."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE users SET email = ?, phone = ? WHERE username = ?",
                (email, phone, username),
            )
            return cur.rowcount > 0

    def create_password_reset_code(
        self,
        username: str,
        email: str = "",
        phone: str = "",
        audit_ip: Optional[str] = None,
    ) -> Optional[str]:
        """Verify username matches registered Gmail or phone, store SHA-256 hash of 6-digit OTP (10-min TTL)."""
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT username, email, phone FROM users
                WHERE username = ? AND COALESCE(active, 1) = 1 AND role NOT IN ('pharmacist', 'lab_tech')
                """,
                (username,),
            ).fetchone()
            # Perform symmetric constant-time comparison and digest work before returning on ineligible/mismatched lookups
            cand_email = str(row["email"] or "").lower() if row else ""
            cand_phone = str(row["phone"] or "") if row else ""
            email_ok = bool(email and row and cand_email) and hmac.compare_digest(cand_email, email.lower())
            phone_ok = bool(phone and row and cand_phone) and hmac.compare_digest(cand_phone, phone)
            code = f"{secrets.randbelow(900000) + 100000}"
            tok_hash = hashlib.sha256(f"{username}:{code}".encode("utf-8")).hexdigest()
            matched = bool(row and (email_ok or phone_ok))
            if matched:
                # Keep at most one active recovery OTP per account to shrink guessing surface
                conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE username = ? AND used = 0", (username,))
                conn.execute(
                    "INSERT INTO password_reset_tokens (username, token_hash, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?)",
                    (username, tok_hash, now + 600, now),
                )
            if audit_ip is not None:
                # Single-transaction anonymized audit write avoids double WAL commit timing skew between known and unknown lookups
                conn.execute(
                    "INSERT INTO audit_logs (actor, action, ip_address, status_code, created_at) VALUES (?, ?, ?, ?, ?)",
                    ("recovery", "PASSWORD_RESET_REQUESTED", audit_ip, 200, now),
                )
            return code if matched else None

    def invalidate_password_reset_tokens(self, username: str) -> int:
        """Burn all active unused reset OTPs for an account (e.g., after repeated invalid OTP attempts)."""
        with self._booking_lock:
            with self._connect() as conn:
                cur = conn.execute(
                    "UPDATE password_reset_tokens SET used = 1 WHERE username = ? AND used = 0",
                    (username,),
                )
                return int(cur.rowcount or 0)

    def reset_password_with_code(self, username: str, code: str, new_password: str) -> bool:
        """Consume a valid single-use reset OTP and rotate the user's scrypt password hash."""
        now = int(time.time())
        tok_hash = hashlib.sha256(f"{username}:{code}".encode("utf-8")).hexdigest()
        new_hash = hash_password(new_password)
        with self._booking_lock:
            with self._connect() as conn:
                acct = conn.execute(
                    "SELECT id FROM users WHERE username = ? AND COALESCE(active, 1) = 1 AND role NOT IN ('pharmacist', 'lab_tech')",
                    (username,),
                ).fetchone()
                if not acct:
                    return False
                row = conn.execute(
                    """
                    SELECT id FROM password_reset_tokens
                    WHERE username = ? AND token_hash = ? AND used = 0 AND expires_at >= ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (username, tok_hash, now),
                ).fetchone()
                if not row:
                    return False
                conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE username = ? AND used = 0", (username,))
                conn.execute(
                    "UPDATE users SET password_hash = ?, session_epoch = COALESCE(session_epoch, 1) + 1 WHERE id = ?",
                    (new_hash, acct["id"]),
                )
                return True

    def list_nurse_roster_and_alerts(self) -> Dict[str, Any]:
        """Return today's active OPD queue roster and recent ward alerts for nurse/doctor/admin."""
        today = ist_today()
        with self._connect() as conn:
            roster = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT appointment_number, slot_time, first_name, last_name,
                           department, doctor_username, status, queue_token
                    FROM appointments
                    WHERE appointment_date = ? AND status != 'cancelled'
                    ORDER BY slot_time ASC, id ASC
                    """,
                    (today,),
                ).fetchall()
            ]
            alerts = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, appointment_number, title, message, priority, created_by, acknowledged, created_at FROM nurse_notifications ORDER BY id DESC LIMIT 50"
                ).fetchall()
            ]
            return {"date_ist": today, "today_roster": roster, "notifications": alerts}

    def create_nurse_notification(
        self, title: str, message: str, created_by: str, appointment_number: str = "", priority: str = "normal"
    ) -> Dict[str, Any]:
        """Insert a ward notification scoped strictly to shift alerts."""
        now = int(time.time())
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO nurse_notifications (appointment_number, title, message, priority, created_by, acknowledged, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (appointment_number, title, message, priority, created_by, now),
            )
            return {
                "id": cur.lastrowid,
                "appointment_number": appointment_number,
                "title": title,
                "message": message,
                "priority": priority,
                "created_by": created_by,
                "acknowledged": 0,
                "created_at": now,
            }

    def change_user_password(self, username: str, current_password: str, new_password: str) -> Tuple[bool, str]:
        """Verify current scrypt password and rotate password hash for the authenticated user."""
        new_hash = hash_password(new_password)
        with self._booking_lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT id, password_hash, COALESCE(active, 1) AS active FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
                if not row or int(row["active"]) == 0:
                    return False, "not_found"
                if not verify_password(current_password, row["password_hash"]):
                    return False, "wrong_current"
                conn.execute(
                    "UPDATE users SET password_hash = ?, session_epoch = COALESCE(session_epoch, 1) + 1 WHERE id = ?",
                    (new_hash, row["id"]),
                )
                conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE username = ? AND used = 0", (username,))
                return True, "ok"

    def list_staff_users(self) -> List[Dict[str, Any]]:
        """Return non-patient staff accounts (zero password hashes or TOTP secrets exposed)."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, username, full_name, role, COALESCE(department, '') AS department,
                       COALESCE(active, 1) AS active,
                       COALESCE(totp_enabled, 0) AS totp_enabled,
                       CASE WHEN COALESCE(email, '') != '' OR COALESCE(phone, '') != '' THEN 1 ELSE 0 END AS has_recovery_contact,
                       created_at
                FROM users
                WHERE role NOT IN ('patient', 'pharmacist', 'lab_tech')
                ORDER BY id ASC
                LIMIT 200
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def begin_totp_setup(self, username: str) -> Optional[str]:
        """Generate and stage an unactivated TOTP secret for an active non-patient staff account."""
        secret_b32 = generate_totp_secret()
        with self._booking_lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE users
                    SET totp_secret = ?, totp_enabled = 0, totp_last_step = 0
                    WHERE username = ? AND role NOT IN ('patient', 'pharmacist', 'lab_tech') AND COALESCE(active, 1) = 1
                    """,
                    (secret_b32, username),
                )
                return secret_b32 if cur.rowcount > 0 else None

    def enable_totp(self, username: str, password: str, code: str) -> Tuple[bool, str]:
        """Verify password + live 6-digit TOTP code, activate MFA, and rotate session_epoch."""
        with self._booking_lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT id, password_hash, COALESCE(active, 1) AS active,
                           COALESCE(totp_secret, '') AS totp_secret
                    FROM users WHERE username = ? AND role != 'patient'
                    """,
                    (username,),
                ).fetchone()
                if not row or int(row["active"]) == 0:
                    return False, "not_found"
                if not verify_password(password, row["password_hash"]):
                    return False, "wrong_password"
                if not row["totp_secret"]:
                    return False, "no_setup"
                ok, step = verify_totp_code(row["totp_secret"], code, last_used_step=0)
                if not ok:
                    return False, "invalid_code"
                conn.execute(
                    """
                    UPDATE users
                    SET totp_enabled = 1, totp_last_step = ?, session_epoch = COALESCE(session_epoch, 1) + 1
                    WHERE id = ?
                    """,
                    (step, row["id"]),
                )
                return True, "ok"

    def disable_totp(self, username: str, password: str, code: str) -> Tuple[bool, str]:
        """Verify current password + live TOTP code, disable MFA, and rotate session_epoch."""
        with self._booking_lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT id, password_hash, COALESCE(active, 1) AS active,
                           COALESCE(totp_enabled, 0) AS totp_enabled,
                           COALESCE(totp_secret, '') AS totp_secret,
                           COALESCE(totp_last_step, 0) AS totp_last_step
                    FROM users WHERE username = ? AND role != 'patient'
                    """,
                    (username,),
                ).fetchone()
                if not row or int(row["active"]) == 0:
                    return False, "not_found"
                if not verify_password(password, row["password_hash"]):
                    return False, "wrong_password"
                if int(row["totp_enabled"]) == 1:
                    ok, _ = verify_totp_code(row["totp_secret"], code, last_used_step=int(row["totp_last_step"]))
                    if not ok:
                        return False, "invalid_code"
                conn.execute(
                    """
                    UPDATE users
                    SET totp_enabled = 0, totp_secret = '', totp_last_step = 0,
                        session_epoch = COALESCE(session_epoch, 1) + 1
                    WHERE id = ?
                    """,
                    (row["id"],),
                )
                return True, "ok"

    def consume_totp_login_step(self, username: str, code: str) -> bool:
        """Atomically verify and consume one 30-second TOTP step during staff login (prevents OTP replay)."""
        with self._booking_lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT id, COALESCE(totp_enabled, 0) AS totp_enabled,
                           COALESCE(totp_secret, '') AS totp_secret,
                           COALESCE(totp_last_step, 0) AS totp_last_step
                    FROM users WHERE username = ?
                    """,
                    (username,),
                ).fetchone()
                if not row or int(row["totp_enabled"]) != 1:
                    return False
                ok, matched_step = verify_totp_code(
                    row["totp_secret"], code, last_used_step=int(row["totp_last_step"])
                )
                if not ok:
                    return False
                conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (matched_step, row["id"]))
                return True

    def admin_reset_user_mfa(self, username: str) -> bool:
        """Emergency Admin MFA reset: clears TOTP and invalidates prior sessions."""
        with self._booking_lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE users
                    SET totp_enabled = 0, totp_secret = '', totp_last_step = 0,
                        session_epoch = COALESCE(session_epoch, 1) + 1
                    WHERE username = ? AND role NOT IN ('patient', 'pharmacist', 'lab_tech')
                    """,
                    (username,),
                )
                return cur.rowcount > 0

    def create_staff_user(
        self, username: str, full_name: str, role: str, department: str, password: str
    ) -> Optional[Dict[str, Any]]:
        """Create an individual staff login account with its own scrypt password hash."""
        if role in ("pharmacist", "lab_tech"):
            return None
        now = int(time.time())
        pw_hash = hash_password(password)
        with self._connect() as conn:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO users (username, full_name, role, department, password_hash, active, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (username, full_name, role, department, pw_hash, now),
                )
                return {
                    "id": cur.lastrowid,
                    "username": username,
                    "full_name": full_name,
                    "role": role,
                    "department": department,
                    "active": 1,
                    "has_recovery_contact": 0,
                    "created_at": now,
                }
            except sqlite3.IntegrityError:
                return None

    def admin_reset_user_password(self, username: str, new_password: str) -> bool:
        """Assign/reset a specific staff account's login password in SQLite."""
        new_hash = hash_password(new_password)
        with self._booking_lock:
            with self._connect() as conn:
                cur = conn.execute(
                    "UPDATE users SET password_hash = ?, session_epoch = COALESCE(session_epoch, 1) + 1 WHERE username = ? AND role NOT IN ('patient', 'pharmacist', 'lab_tech')",
                    (new_hash, username),
                )
                if cur.rowcount <= 0:
                    return False
                conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE username = ? AND used = 0", (username,))
                return True

    def admin_set_user_active(self, username: str, active: bool) -> bool:
        """Enable or disable an individual staff user login and revoke active sessions immediately."""
        val = 1 if active else 0
        with self._booking_lock:
            with self._connect() as conn:
                cur = conn.execute(
                    "UPDATE users SET active = ?, session_epoch = COALESCE(session_epoch, 1) + 1 WHERE username = ? AND role NOT IN ('patient', 'pharmacist', 'lab_tech')",
                    (val, username),
                )
                if cur.rowcount <= 0:
                    return False
                if not active:
                    conn.execute("UPDATE password_reset_tokens SET used = 1 WHERE username = ? AND used = 0", (username,))
                return True

    def list_ipd_beds(self, doctor_scope: Optional[str] = None) -> Dict[str, Any]:
        """Return IPD beds with ward occupancy summary (cross-doctor patient PII masked when doctor-scoped)."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT b.id, b.bed_code, b.ward_name, b.bed_number, b.daily_rate_inr, b.status,
                       a.id AS admission_id, a.admission_number, a.patient_name, a.patient_mobile,
                       a.doctor_username, a.diagnosis, a.admitted_at,
                       COALESCE(d.full_name, a.doctor_username) AS doctor_name
                FROM ipd_beds b
                LEFT JOIN ipd_admissions a ON a.bed_id = b.id AND a.status = 'ADMITTED'
                LEFT JOIN doctors d ON d.username = a.doctor_username
                WHERE b.active = 1
                ORDER BY b.id ASC
                LIMIT 200
                """
            ).fetchall()
            beds: List[Dict[str, Any]] = []
            counts = {"total": 0, "available": 0, "occupied": 0, "maintenance": 0}
            for raw in rows:
                item = dict(raw)
                counts["total"] += 1
                st = str(item["status"]).lower()
                if st in counts:
                    counts[st] += 1
                if doctor_scope and item.get("admission_id") and item.get("doctor_username") != doctor_scope:
                    item["patient_name"] = "Occupied (Other Dept)"
                    item["patient_mobile"] = ""
                    item["diagnosis"] = ""
                    item["admission_number"] = ""
                    item["admission_id"] = None
                beds.append(item)
            return {"beds": beds, "summary": counts}

    def set_ipd_bed_status(self, bed_id: int, new_status: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Toggle an unoccupied IPD bed between AVAILABLE and MAINTENANCE."""
        if new_status not in ("AVAILABLE", "MAINTENANCE"):
            return None, "invalid_status"
        with self._booking_lock:
            with self._connect() as conn:
                bed = conn.execute(
                    "SELECT id, bed_code, ward_name, bed_number, daily_rate_inr, status FROM ipd_beds WHERE id = ? AND active = 1",
                    (bed_id,),
                ).fetchone()
                if not bed:
                    return None, "not_found"
                if bed["status"] == "OCCUPIED":
                    return None, "occupied"
                conn.execute("UPDATE ipd_beds SET status = ? WHERE id = ?", (new_status, bed_id))
                out = dict(bed)
                out["status"] = new_status
                return out, None

    def admit_ipd_patient(
        self,
        bed_id: int,
        patient_name: str,
        patient_mobile: str,
        doctor_username: str,
        diagnosis: str,
        admitted_by: str,
        patient_code: str = "",
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Atomically admit an IPD patient onto an AVAILABLE bed (blocks concurrent race with 409)."""
        today_compact = ist_today().replace("-", "")
        now = int(time.time())
        with self._booking_lock:
            with self._connect() as conn:
                doc = conn.execute(
                    "SELECT username, full_name FROM doctors WHERE username = ? AND active = 1",
                    (doctor_username,),
                ).fetchone()
                if not doc:
                    return None, "invalid_doctor"
                bed = conn.execute(
                    "SELECT id, bed_code, ward_name, bed_number, daily_rate_inr, status FROM ipd_beds WHERE id = ? AND active = 1",
                    (bed_id,),
                ).fetchone()
                if not bed:
                    return None, "bed_not_found"
                if bed["status"] != "AVAILABLE":
                    return None, "bed_unavailable"
                cnt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM ipd_admissions WHERE admission_number LIKE ?",
                    (f"IPD-{today_compact}-%",),
                ).fetchone()
                seq = (int(cnt["cnt"]) if cnt else 0) + 1
                adm_no = f"IPD-{today_compact}-{seq:03d}"
                conn.execute("UPDATE ipd_beds SET status = 'OCCUPIED' WHERE id = ?", (bed_id,))
                cur = conn.execute(
                    """
                    INSERT INTO ipd_admissions
                    (admission_number, bed_id, bed_code, patient_name, patient_mobile, patient_code,
                     doctor_username, diagnosis, daily_rate_inr, admitted_at, total_days, bed_charges_inr, status, admitted_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'ADMITTED', ?)
                    """,
                    (
                        adm_no,
                        bed_id,
                        bed["bed_code"],
                        patient_name,
                        patient_mobile,
                        patient_code,
                        doctor_username,
                        diagnosis,
                        int(bed["daily_rate_inr"]),
                        now,
                        int(bed["daily_rate_inr"]),
                        admitted_by,
                    ),
                )
                return {
                    "id": cur.lastrowid,
                    "admission_number": adm_no,
                    "bed_id": bed_id,
                    "bed_code": bed["bed_code"],
                    "ward_name": bed["ward_name"],
                    "patient_name": patient_name,
                    "patient_mobile": patient_mobile,
                    "doctor_username": doctor_username,
                    "doctor_name": doc["full_name"],
                    "diagnosis": diagnosis,
                    "daily_rate_inr": int(bed["daily_rate_inr"]),
                    "admitted_at": now,
                    "status": "ADMITTED",
                    "admitted_by": admitted_by,
                }, None

    def list_ipd_admissions(
        self, doctor_username: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """List IPD admissions (strictly filtered to own patients when doctor-scoped)."""
        with self._connect() as conn:
            if doctor_username:
                rows = conn.execute(
                    """
                    SELECT a.*, b.ward_name, COALESCE(d.full_name, a.doctor_username) AS doctor_name
                    FROM ipd_admissions a
                    JOIN ipd_beds b ON b.id = a.bed_id
                    LEFT JOIN doctors d ON d.username = a.doctor_username
                    WHERE a.doctor_username = ?
                    ORDER BY a.id DESC
                    LIMIT ?
                    """,
                    (doctor_username, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT a.*, b.ward_name, COALESCE(d.full_name, a.doctor_username) AS doctor_name
                    FROM ipd_admissions a
                    JOIN ipd_beds b ON b.id = a.bed_id
                    LEFT JOIN doctors d ON d.username = a.doctor_username
                    ORDER BY a.id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def discharge_ipd_patient(
        self,
        admission_id: int,
        discharged_by: str,
        doctor_scope: Optional[str] = None,
        discharge_notes: str = "",
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Atomically discharge an IPD patient, compute bed charges, and release the bed."""
        now = int(time.time())
        with self._booking_lock:
            with self._connect() as conn:
                adm = conn.execute(
                    "SELECT * FROM ipd_admissions WHERE id = ?",
                    (admission_id,),
                ).fetchone()
                if not adm:
                    return None, "not_found"
                if doctor_scope and adm["doctor_username"] != doctor_scope:
                    return None, "forbidden"
                if adm["status"] != "ADMITTED":
                    return None, "already_discharged"
                elapsed = max(0, now - int(adm["admitted_at"]))
                days = max(1, (elapsed + 86399) // 86400)
                charges = days * int(adm["daily_rate_inr"])
                conn.execute(
                    """
                    UPDATE ipd_admissions
                    SET status = 'DISCHARGED', discharged_at = ?, total_days = ?, bed_charges_inr = ?,
                        discharged_by = ?, discharge_notes = ?
                    WHERE id = ?
                    """,
                    (now, days, charges, discharged_by, discharge_notes, admission_id),
                )
                conn.execute("UPDATE ipd_beds SET status = 'AVAILABLE' WHERE id = ?", (adm["bed_id"],))
                out = dict(adm)
                out.update(
                    {
                        "status": "DISCHARGED",
                        "discharged_at": now,
                        "total_days": days,
                        "bed_charges_inr": charges,
                        "discharged_by": discharged_by,
                        "discharge_notes": discharge_notes,
                    }
                )
                return out, None


if __name__ == "__main__":
    import argparse
    import json
    from server import AppConfig

    parser = argparse.ArgumentParser(description="Hospital DB Maintenance")
    parser.add_argument("--sync-passwords", action="store_true", help="Sync non-placeholder .env staff passwords to SQLite")
    args = parser.parse_args()
    if args.sync_passwords:
        cfg = AppConfig()
        db = HospitalDB(cfg.db_path)
        db.seed_default_staff(cfg.staff_passwords)
        changed = db.sync_staff_passwords(cfg.staff_passwords, skip_placeholders=True)
        print(json.dumps({"status": "ok", "passwords_updated": changed}))
