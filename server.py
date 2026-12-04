"""
Production-hardened HTTP/API server for Shri R.M. Patil Multi Speciality Hospital.
Zero external third-party dependencies (Python 3.11 stdlib only).

Features & Security Controls:
- Secrets loaded strictly from environment variables (never hardcoded or sent to client)
- Debug mode disabled by default (no stack trace leaks)
- Signed HMAC-SHA256 HttpOnly/SameSite=Strict session cookies + CSRF token verification
- Strict Role-Based Access Control (admin, doctor, receptionist)
- Sequential Appointment Number (APT-YYYYMMDD-NNN) + automatic confirmation SMS on booking
- Doctor-scoped patient notifications (POST /api/staff/appointments/<id>/notify) with ownership check
- Doctor-scoped Daily & Monthly appointment summaries (GET /api/staff/appointments/summary)
- Input validation + HTML/XSS sanitization
- Thread-safe sliding-window rate limiting per IP & endpoint group (including SMS anti-abuse)
- High-concurrency TCP backlog (request_queue_size=512) + SQLite WAL mode
- Strict CORS allowlist, 7 security headers, static file allowlist + path traversal protection
"""

import base64
import collections
import concurrent.futures
import contextlib
import csv
import gzip
import hashlib
import hmac
import html
import io
import ipaddress
import json
import os
import random
import re
import secrets
import smtplib
import ssl
import threading
import time
from datetime import datetime
from email.message import EmailMessage
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple, Union
from urllib import error as urllib_error, request as urllib_request
from urllib.parse import parse_qs, quote, urlparse

from backup_db import list_backups_status, run_backup, verify_backup_file
from db import HospitalDB, SlotConflictError, SlotUnavailableError, verify_password
from migrations import ist_now_iso, ist_today
from preflight import run_preflight

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, "public")
MAX_BODY_BYTES = 16 * 1024  # 16 KB max JSON payload
PAYLOAD_TOO_LARGE_ERR = "Payload exceeds 16 KB limit"

DEPARTMENT_TO_DOCTOR = {
    "Orthopaedics — Dr. Rohan Patil": "dr_rohan",
    "Obstetrics & Gynaecology — Dr. Rahul Patil": "dr_rahul",
    "Dental Surgery — Dr. Manjusha Patil": "dr_manjusha",
    "General Medicine — Dr. Snehal Patil": "dr_snehal",
}

ALLOWED_STATUSES = {"pending", "confirmed", "completed", "cancelled"}
STATIC_ALLOWLIST = {"index.html", "admin.html", "staff.html"}
ASSET_ALLOWLIST = {
    "site.v1.css": ("text/css; charset=utf-8", True),
    "site.v1.js": ("application/javascript; charset=utf-8", True),
    "hospital-atrium-480.webp": ("image/webp", False),
    "hospital-atrium-800.webp": ("image/webp", False),
    "hospital-atrium-1200.webp": ("image/webp", False),
    "hospital-atrium-800.jpg": ("image/jpeg", False),
}

NAME_RE = re.compile(r"^[A-Za-z\s.'-]{2,60}$")
MOBILE_RE = re.compile(r"^[6-9]\d{9}$")


def normalize_indian_mobile(raw: str) -> str:
    """Normalize Indian mobile numbers (+91 / 91 / leading 0 / spaces / dashes) to 10 digits."""
    digits = re.sub(r"[\s\-()+]", "", str(raw or "").strip())
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MONTH_RE = re.compile(r"^\d{4}-\d{2}$")
TIME_RE = re.compile(r"^\d{2}:\d{2}$")
SCRIPT_TAG_RE = re.compile(r"<\s*script[^>]*>.*?<\s*/\s*script\s*>", re.IGNORECASE | re.DOTALL)
EVENT_HANDLER_RE = re.compile(r"\bon\w+\s*=", re.IGNORECASE)


def load_dotenv_file(path: str) -> None:
    """Minimal .env parser (never overrides already-set environment variables)."""
    if not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val



def render_letterhead_html(title: str, body_html: str) -> bytes:
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{html.escape(title)} — Shri R.M. Patil Hospital</title>
<style>
  body {{ font-family: Georgia, serif; color: #0f172a; margin: 0; padding: 24px; background: #f8fafc; }}
  .sheet {{ max-width: 780px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; overflow: hidden; }}
  .hdr {{ background: #071324; color: #fff; padding: 20px 28px; border-bottom: 4px solid #d8b54c; }}
  .hdr h1 {{ margin: 0; font-size: 22px; }}
  .hdr .sub {{ color: #d8b54c; font-size: 13px; margin-top: 4px; }}
  .hdr .motto {{ color: #94a3b8; font-size: 12px; font-style: italic; margin-top: 4px; }}
  .docs {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; background: #0d1c31; color: #e2e8f0; padding: 10px 20px; font-family: sans-serif; font-size: 11px; }}
  .content {{ padding: 24px 28px; font-family: sans-serif; font-size: 14px; line-height: 1.6; }}
  .ftr {{ background: #f1f5f9; border-top: 2px solid #0d9488; padding: 12px 24px; font-family: sans-serif; font-size: 12px; color: #334155; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }}
  .print-btn {{ margin-top: 16px; padding: 8px 16px; background: #0d9488; color: #fff; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .sheet {{ border: none; }} .print-btn {{ display: none; }} }}
</style>
</head>
<body>
  <div class="sheet">
    <div class="hdr">
      <h1>श्री आर.एम. पाटील मल्टिस्पेशालिटी हॉस्पिटल अँड ट्रॉमा केअर</h1>
      <div class="sub">Shri R.M. Patil Multi Speciality Hospital &amp; Trauma Care · प्रसूतीगृह व ॲक्सिडेंट हॉस्पिटल</div>
      <div class="motto">ॐ सर्वे भवन्तु सुखिनः सर्वे सन्तु निरामयाः</div>
    </div>
    <div class="docs">
      <div><strong>Dr. Rohan Patil</strong><br/>Ortho · 2008/10/3539</div>
      <div><strong>Dr. Rahul Patil</strong><br/>Obgy · 2022/12/9582</div>
      <div><strong>Dr. Manjusha Patil</strong><br/>Dental · A-29811</div>
      <div><strong>Dr. Snehal Patil</strong><br/>Physician · A-2018/03/0645</div>
    </div>
    <div class="content">
      {body_html}
      <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    </div>
    <div class="ftr">
      <span>Manu-Madhav Plaza, SBI Bank Bldg, Chakur, Dist. Latur · 02381-299133 | 94217 62599</span>
      <span>24&times;7 Emergency &amp; Trauma Care</span>
    </div>
  </div>
</body>
</html>"""
    return doc.encode("utf-8")

def sanitize_text(value: str, max_len: int = 300) -> str:
    """Strip dangerous script tags/event handlers and HTML-escape untrusted input."""
    cleaned = SCRIPT_TAG_RE.sub("", value or "")
    cleaned = EVENT_HANDLER_RE.sub("", cleaned)
    cleaned = cleaned.strip()[:max_len]
    return html.escape(cleaned, quote=True)


def csv_safe_cell(value: Any) -> str:
    """Strip CR/LF and guard non-numeric strings against spreadsheet CSV formula injection."""
    raw = str(value if value is not None else "").replace("\r", " ").replace("\n", " ").strip()
    if not raw:
        return ""
    if re.fullmatch(r"-?\d+(?:\.\d+)?", raw):
        return raw
    stripped = raw.lstrip()
    if stripped and stripped[0] in ("=", "+", "-", "@", "\t"):
        return "'" + raw
    return raw


def validate_date_str(date_str: str) -> Optional[str]:
    if not DATE_RE.match(date_str):
        return None
    try:
        datetime.strptime(date_str, "%Y-%m-%d")
        return date_str
    except ValueError:
        return None


def validate_month_str(month_str: str) -> Optional[str]:
    if not MONTH_RE.match(month_str):
        return None
    try:
        datetime.strptime(month_str, "%Y-%m")
        return month_str
    except ValueError:
        return None


WEAK_PASSWORDS = frozenset({
    "password", "password1", "password12", "password123", "password1234",
    "12345678", "123456789", "1234567890", "qwerty123", "qwerty1234",
    "admin123", "admin1234", "welcome1", "welcome123", "letmein1", "letmein123",
    "abc12345", "iloveyou1",
})


def _validate_password_strength(password: str, field_name: str = "Password") -> Optional[str]:
    """Enforce consistent password complexity, common-password blocklist, and DoS length cap."""
    if not isinstance(password, str) or len(password) < 8:
        return f"{field_name} must be at least 8 characters and include a letter and a number."
    if len(password) > 128:
        return f"{field_name} must not exceed 128 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return f"{field_name} must be at least 8 characters and include a letter and a number."
    if password.strip().lower() in WEAK_PASSWORDS:
        return f"{field_name} is too common; choose a stronger password."
    return None


class SlidingWindowRateLimiter:
    """Thread-safe bounded per-key sliding-window rate limiter."""

    def __init__(self, max_keys: int = 4096) -> None:
        self._lock = threading.Lock()
        self._max_keys = max(64, max_keys)
        self._buckets: Dict[str, Deque[float]] = collections.defaultdict(collections.deque)
        self._key_windows: Dict[str, float] = {}
        self._last_sweep: float = time.monotonic()

    def _sweep_expired(self, now: float) -> None:
        stale = [
            k for k, dq in list(self._buckets.items())
            if not dq or dq[-1] <= now - self._key_windows.get(k, 60.0)
        ]
        for k in stale:
            self._buckets.pop(k, None)
            self._key_windows.pop(k, None)
        while len(self._buckets) >= self._max_keys:
            oldest = next(iter(self._buckets))
            self._buckets.pop(oldest, None)
            self._key_windows.pop(oldest, None)
        self._last_sweep = now

    def allow(self, key: str, limit: int, window_sec: float) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            if (now - self._last_sweep >= 60.0) or (len(self._buckets) >= self._max_keys and key not in self._buckets):
                self._sweep_expired(now)
            self._key_windows[key] = max(self._key_windows.get(key, window_sec), window_sec)
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_sec - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0


class TokenSigner:
    """HMAC-SHA256 signed session tokens with expiration and bounded persistent revocation."""

    def __init__(self, secret_key: str, max_revoked: int = 8192, db: Optional[HospitalDB] = None) -> None:
        self._key = secret_key.encode("utf-8")
        self._revoked_lock = threading.Lock()
        self._max_revoked = max(1, int(max_revoked))
        self._revoked: Dict[str, int] = {}
        self._db = db

    @staticmethod
    def _revocation_fingerprint(sig: str) -> str:
        """Hash HMAC token signature before persisting so raw signature tags are never stored."""
        return hashlib.sha256(f"rmp_rev:{sig}".encode("ascii")).hexdigest()

    def sign(self, payload: Dict[str, Any], ttl_seconds: int = 3600) -> str:
        body = dict(payload)
        body["exp"] = int(time.time()) + ttl_seconds
        body["csrf"] = secrets.token_hex(16)
        raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def _decode_signed(self, token: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Verify HMAC signature and decode payload without checking revocation store."""
        try:
            b64, sig = token.split(".", 1)
            expected = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            padded = b64 + "=" * (-len(b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            if not isinstance(data, dict):
                return None
            return sig, data
        except Exception:
            return None

    def anonymize_identifier(self, value: str) -> str:
        """Compute non-reversible keyed short identifier safe for security logs."""
        return hmac.new(self._key, f"audit:{value}".encode("utf-8"), hashlib.sha256).hexdigest()[:12]

    def revoke_with_status(self, token: str) -> str:
        """
        Revoke a signed session token safely without evicting still-valid entries.
        Returns: 'revoked', 'already_revoked', 'expired', 'invalid', 'capacity_exhausted', or 'store_error'.
        """
        parsed = self._decode_signed(token)
        if not parsed:
            return "invalid"
        sig, data = parsed
        now = int(time.time())
        exp = int(data.get("exp", 0))
        if self._db is not None:
            try:
                status = self._db.revoke_token_persistent(
                    self._revocation_fingerprint(sig), exp, self._max_revoked, now_ts=now
                )
            except Exception:
                return "store_error"
            with self._revoked_lock:
                for k in [k for k, t_exp in list(self._revoked.items()) if t_exp < now]:
                    del self._revoked[k]
                if status == "revoked":
                    self._revoked[sig] = exp
            return status

        with self._revoked_lock:
            expired_sigs = [k for k, t_exp in list(self._revoked.items()) if t_exp < now]
            for k in expired_sigs:
                del self._revoked[k]
            if exp < now:
                return "expired"
            if sig in self._revoked:
                return "already_revoked"
            if len(self._revoked) >= self._max_revoked:
                # Fail closed: never evict valid active revocations to free space
                return "capacity_exhausted"
            self._revoked[sig] = exp
            return "revoked"

    def revoke(self, token: str) -> bool:
        return self.revoke_with_status(token) in ("revoked", "already_revoked", "expired")

    def verify(self, token: str) -> Optional[Dict[str, Any]]:
        parsed = self._decode_signed(token)
        if not parsed:
            return None
        sig, data = parsed
        now = int(time.time())
        if int(data.get("exp", 0)) < now:
            return None
        if self._db is not None:
            try:
                if self._db.is_token_revoked_persistent(self._revocation_fingerprint(sig)):
                    return None
            except Exception:
                # Fail closed if persistent revocation store check errors
                return None
            return data
        with self._revoked_lock:
            if sig in self._revoked:
                return None
        return data


def _is_placeholder_secret(raw_value: str, min_len: int = 32) -> bool:
    """Return True when a secret is missing, too short, or still contains template placeholders."""
    val = (raw_value or "").strip()
    lower = val.lower()
    return len(val) < min_len or any(tok in lower for tok in ("replace_with", "change_me", "placeholder", "replace_me"))


def _safe_server_secret(raw_value: str, min_len: int = 32) -> str:
    """Reject empty, short, or placeholder secrets and generate an ephemeral cryptographic key."""
    val = (raw_value or "").strip()
    if _is_placeholder_secret(val, min_len=min_len):
        return secrets.token_hex(32)
    return val


def _parse_trusted_proxy_networks(
    raw_cidrs: str,
) -> Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...]:
    """Parse explicit proxy IPs/CIDRs allowed to supply X-Real-IP when TRUST_PROXY=true."""
    nets: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
    for item in (raw_cidrs or "").split(","):
        tok = item.strip()
        if not tok:
            continue
        try:
            nets.append(ipaddress.ip_network(tok, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid TRUSTED_PROXY_CIDRS entry: {tok!r}") from exc
    return tuple(nets)


class BoundedFailureMap:
    """Thread-safe bounded per-account sliding-window failure tracker."""

    def __init__(self, window_sec: float = 300.0, max_failures: int = 5, max_keys: int = 4096) -> None:
        self._lock = threading.RLock()
        self._window_sec = window_sec
        self._max_failures = max_failures
        self._max_keys = max(64, max_keys)
        self._buckets: Dict[str, Deque[float]] = collections.defaultdict(collections.deque)

    def _evict_if_full(self, now_m: float) -> None:
        cutoff = now_m - self._window_sec
        stale = [k for k, dq in list(self._buckets.items()) if not dq or dq[-1] <= cutoff]
        for k in stale:
            self._buckets.pop(k, None)
        while len(self._buckets) >= self._max_keys:
            oldest = next(iter(self._buckets))
            self._buckets.pop(oldest, None)

    def is_locked(self, key: str, now_m: Optional[float] = None) -> bool:
        now_val = time.monotonic() if now_m is None else now_m
        cutoff = now_val - self._window_sec
        with self._lock:
            dq = self._buckets.get(key)
            if not dq:
                return False
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._buckets.pop(key, None)
                return False
            return len(dq) >= self._max_failures

    def record(self, key: str, now_m: Optional[float] = None) -> int:
        now_val = time.monotonic() if now_m is None else now_m
        cutoff = now_val - self._window_sec
        with self._lock:
            if key not in self._buckets and len(self._buckets) >= self._max_keys:
                self._evict_if_full(now_val)
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now_val)
            return len(dq)

    def clear(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)

    def __getitem__(self, key: str) -> Deque[float]:
        with self._lock:
            return self._buckets[key]

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)


class AppConfig:
    def __init__(self) -> None:
        load_dotenv_file(os.path.join(BASE_DIR, ".env"))
        self.host = os.environ.get("HOST", "127.0.0.1")
        self.port = int(os.environ.get("PORT", "8080"))
        self.debug = os.environ.get("DEBUG", "false").lower() == "true"
        self.trust_proxy = os.environ.get("TRUST_PROXY", "false").lower() == "true"
        self.trusted_proxy_cidrs_raw = os.environ.get("TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")
        self.trusted_proxy_networks = _parse_trusted_proxy_networks(self.trusted_proxy_cidrs_raw)
        self.secure_cookies = os.environ.get("SECURE_COOKIES", "false").lower() == "true"
        raw_session_secret = os.environ.get("SESSION_SECRET", "")
        self._ephemeral_session_secret = _is_placeholder_secret(raw_session_secret, min_len=32)
        self.session_secret = _safe_server_secret(raw_session_secret, min_len=32)
        self.strict_startup = os.environ.get("STRICT_STARTUP", "false").lower() == "true"
        self.sms_api_key = os.environ.get("SMS_GATEWAY_API_KEY", "")
        self.sms_provider = os.environ.get("SMS_PROVIDER", "").strip().lower()
        self.sms_dlt_entity_id = os.environ.get("SMS_DLT_ENTITY_ID", "").strip()
        self.msg91_sender_id = (
            os.environ.get("SMS_SENDER_ID") or os.environ.get("MSG91_SENDER_ID") or "RMPHSP"
        ).strip()
        self.msg91_template_id = (
            os.environ.get("SMS_DLT_TEMPLATE_ID") or os.environ.get("MSG91_TEMPLATE_ID") or ""
        ).strip()
        self.public_base_url = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
        self.smtp_host = os.environ.get("SMTP_HOST", "").strip()
        self.smtp_port = int(os.environ.get("SMTP_PORT", "587") or "587")
        self.smtp_user = os.environ.get("SMTP_USER", "").strip()
        self.smtp_password = os.environ.get("SMTP_PASSWORD", "").strip()
        self.whatsapp_provider = os.environ.get("WHATSAPP_PROVIDER", "meta").strip().lower()
        self.whatsapp_api_token = os.environ.get("WHATSAPP_API_TOKEN", "").strip()
        self.whatsapp_phone_number_id = os.environ.get("WHATSAPP_PHONE_NUMBER_ID", "").strip()
        self.whatsapp_template_name = os.environ.get("WHATSAPP_TEMPLATE_NAME", "appointment_confirmed_mr_en").strip()
        self.whatsapp_template_lang = os.environ.get("WHATSAPP_TEMPLATE_LANG", "en").strip()
        self.razorpay_key_id = os.environ.get("RAZORPAY_KEY_ID", "rzp_test_replace_me")
        self.razorpay_key_secret = _safe_server_secret(os.environ.get("RAZORPAY_KEY_SECRET", ""), min_len=16)
        self.razorpay_webhook_secret = _safe_server_secret(os.environ.get("RAZORPAY_WEBHOOK_SECRET", ""), min_len=16)
        origins_raw = os.environ.get("ALLOWED_ORIGINS", "http://127.0.0.1:8080,http://localhost:8080")
        self.allowed_origins = {o.strip() for o in origins_raw.split(",") if o.strip()}
        self.db_path = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "data", "hospital.db"))
        self.max_workers = max(4, int(os.environ.get("MAX_WORKERS", "64")))
        self.max_concurrent_requests = max(
            self.max_workers,
            int(os.environ.get("MAX_CONCURRENT_REQUESTS", str(max(256, self.max_workers * 4)))),
        )
        self.rate_limit_public = int(os.environ.get("RATE_LIMIT_PUBLIC", "120"))
        self.rate_limit_booking = int(os.environ.get("RATE_LIMIT_BOOKING", "15"))
        self.rate_limit_login = int(os.environ.get("RATE_LIMIT_LOGIN", "10"))
        self.rate_limit_notify = int(os.environ.get("RATE_LIMIT_NOTIFY", "30"))
        self.max_revoked_tokens = max(1, int(os.environ.get("MAX_REVOKED_TOKENS", "8192")))
        self.forgot_cooldown_sec = max(1, int(os.environ.get("FORGOT_COOLDOWN_SEC", "120")))
        self.rate_limit_forgot_global = max(
            1, int(os.environ.get("RATE_LIMIT_FORGOT_GLOBAL", str(max(30, self.rate_limit_login * 4))))
        )
        self.max_notify_queue = max(4, int(os.environ.get("MAX_NOTIFY_QUEUE", "64")))
        self.job_workers = max(1, min(4, int(os.environ.get("JOB_WORKERS", "1"))))
        self.job_poll_interval_sec = max(0.05, float(os.environ.get("JOB_POLL_INTERVAL_SEC", "2.0")))
        self.job_lease_sec = max(5, int(os.environ.get("JOB_LEASE_SEC", "60")))
        self.job_max_attempts = max(1, int(os.environ.get("JOB_MAX_ATTEMPTS", "5")))
        self.job_backoff_base_sec = max(1, int(os.environ.get("JOB_BACKOFF_BASE_SEC", "5")))
        self.job_backoff_max_sec = max(self.job_backoff_base_sec, int(os.environ.get("JOB_BACKOFF_MAX_SEC", "300")))
        self.job_shutdown_wait_sec = max(0.5, float(os.environ.get("JOB_SHUTDOWN_WAIT_SEC", "5.0")))
        self.staff_passwords = {
            "admin": os.environ.get("ADMIN_PASSWORD", "").strip() or secrets.token_urlsafe(20),
            "dr_rohan": os.environ.get("DR_ROHAN_PASSWORD", "").strip() or secrets.token_urlsafe(20),
            "dr_rahul": os.environ.get("DR_RAHUL_PASSWORD", "").strip() or secrets.token_urlsafe(20),
            "dr_manjusha": os.environ.get("DR_MANJUSHA_PASSWORD", "").strip() or secrets.token_urlsafe(20),
            "dr_snehal": os.environ.get("DR_SNEHAL_PASSWORD", "").strip() or secrets.token_urlsafe(20),
            "reception": os.environ.get("RECEPTION_PASSWORD", "").strip() or secrets.token_urlsafe(20),
            "nurse": os.environ.get("NURSE_PASSWORD", "").strip() or secrets.token_urlsafe(20),
            "billing_desk": os.environ.get("BILLING_PASSWORD", "").strip() or secrets.token_urlsafe(20),
        }
        if self.strict_startup:
            violations = self.validate_production_startup(raw_session_secret)
            if violations:
                raise RuntimeError("STRICT_STARTUP aborted server boot: " + "; ".join(violations))

    def validate_production_startup(self, raw_session_secret: Optional[str] = None) -> List[str]:
        """Return blocking production security violations (used when STRICT_STARTUP=true)."""
        violations: List[str] = []
        ephemeral = (
            self._ephemeral_session_secret
            if raw_session_secret is None
            else _is_placeholder_secret(raw_session_secret, min_len=32)
        )
        if self.debug:
            violations.append("DEBUG must be false")
        if ephemeral:
            violations.append("SESSION_SECRET must be a persistent 32+ character non-placeholder secret")
        if not self.secure_cookies:
            violations.append("SECURE_COOKIES must be true")
        if not self.allowed_origins or "*" in self.allowed_origins or any(
            "127.0.0.1" in o or "localhost" in o for o in self.allowed_origins
        ):
            violations.append("ALLOWED_ORIGINS must exclude localhost/127.0.0.1 and wildcards")
        if self.trust_proxy and not self.trusted_proxy_networks:
            violations.append("TRUSTED_PROXY_CIDRS must specify at least one proxy IP/CIDR when TRUST_PROXY=true")
        return violations


class MetricsCollector:
    """Thread-safe observability metrics (never stores PII, tokens, or passwords)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.time()
        self.total_requests = 0
        self.active_requests = 0
        self.peak_concurrent = 0
        self.status_2xx = 0
        self.status_4xx = 0
        self.status_429 = 0
        self.status_5xx = 0

    def enter_request(self) -> None:
        with self._lock:
            self.active_requests += 1
            if self.active_requests > self.peak_concurrent:
                self.peak_concurrent = self.active_requests

    def exit_request(self) -> None:
        with self._lock:
            self.active_requests = max(0, self.active_requests - 1)

    def record(self, status: int) -> None:
        with self._lock:
            self.total_requests += 1
            if 200 <= status < 300:
                self.status_2xx += 1
            elif status == 429:
                self.status_429 += 1
                self.status_4xx += 1
            elif 400 <= status < 500:
                self.status_4xx += 1
            elif status >= 500:
                self.status_5xx += 1

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "uptime_seconds": round(time.time() - self.started_at, 1),
                "total_requests": self.total_requests,
                "active_requests": self.active_requests,
                "peak_concurrent": self.peak_concurrent,
                "status_2xx": self.status_2xx,
                "status_4xx": self.status_4xx,
                "status_429": self.status_429,
                "status_5xx": self.status_5xx,
            }


class PublicTTLCache:
    """Short-TTL bounded cache strictly for non-sensitive public hospital catalog data."""

    def __init__(self, ttl_sec: float = 30.0, max_entries: int = 512) -> None:
        self._lock = threading.Lock()
        self._ttl = ttl_sec
        self._max_entries = max(32, max_entries)
        self._store: Dict[str, Tuple[float, Any]] = {}

    def get(self, key: str) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            item = self._store.get(key)
            if not item:
                return None
            if item[0] <= now:
                self._store.pop(key, None)
                return None
            return item[1]

    def set(self, key: str, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            if key in self._store:
                self._store.pop(key, None)
            elif len(self._store) >= self._max_entries:
                expired = [k for k, (exp, _) in list(self._store.items()) if exp <= now]
                for k in expired:
                    self._store.pop(k, None)
                while len(self._store) >= self._max_entries:
                    oldest = next(iter(self._store))
                    self._store.pop(oldest, None)
            self._store[key] = (now + self._ttl, value)


def _parse_retry_after_header(headers: Any) -> Optional[int]:
    """Parse integer Retry-After seconds safely (clamped to [1, 3600])."""
    if not headers:
        return None
    raw = str(headers.get("Retry-After", "") or "").strip()
    if raw.isdigit():
        return max(1, min(3600, int(raw)))
    return None


def _http_post_json_detailed(url: str, body: Dict[str, Any], headers: Dict[str, str], timeout: float = 4.0) -> Tuple[str, str, Optional[int], str]:
    """Execute bounded JSON POST outside DB write locks without exposing URLs or secrets in error summaries."""
    req = urllib_request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib_request.urlopen(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                return "completed", "sent", None, ""
            if resp.status == 429 or 500 <= resp.status < 600:
                return "retry", "gateway_error", _parse_retry_after_header(resp.headers), f"http_{resp.status}"
            return "permanent_fail", "gateway_error", None, f"http_{resp.status}"
    except urllib_error.HTTPError as he:
        ra = _parse_retry_after_header(getattr(he, "headers", None))
        if he.code == 429 or 500 <= he.code < 600:
            return "retry", "gateway_error", ra, f"http_{he.code}"
        return "permanent_fail", "gateway_error", None, f"http_{he.code}"
    except TimeoutError:
        return "retry", "gateway_error", None, "network_timeout"
    except (urllib_error.URLError, ValueError, OSError):
        return "retry", "gateway_error", None, "network_error"


def _send_sms_gateway_detailed(cfg: AppConfig, mobile: str, text: str) -> Tuple[str, str, Optional[int], str]:
    """Dispatch SMS via configured provider and return (outcome, status, retry_after_sec, safe_error)."""
    if not (cfg.sms_api_key and not cfg.sms_api_key.startswith("replace_with_")):
        return "completed", "queued_local", None, ""
    if cfg.sms_provider == "fast2sms":
        f2s_body: Dict[str, Any] = {
            "route": "dlt" if (cfg.msg91_template_id and not cfg.msg91_template_id.startswith("replace_with_")) else "q",
            "message": text,
            "language": "english",
            "flash": 0,
            "numbers": mobile,
        }
        if f2s_body["route"] == "dlt":
            f2s_body["sender_id"] = cfg.msg91_sender_id
            f2s_body["template_id"] = cfg.msg91_template_id
            if cfg.sms_dlt_entity_id and not cfg.sms_dlt_entity_id.startswith("replace_with_"):
                f2s_body["entity_id"] = cfg.sms_dlt_entity_id
        return _http_post_json_detailed(
            "https://www.fast2sms.com/dev/bulkV2",
            f2s_body,
            {"authorization": cfg.sms_api_key, "Content-Type": "application/json"},
            timeout=4.0,
        )
    if cfg.sms_provider == "msg91" and cfg.msg91_template_id:
        return _http_post_json_detailed(
            "https://control.msg91.com/api/v5/flow/",
            {
                "template_id": cfg.msg91_template_id,
                "short_url": "0",
                "recipients": [{"mobiles": f"91{mobile}", "message": text}],
            },
            {"authkey": cfg.sms_api_key, "Content-Type": "application/json"},
            timeout=4.0,
        )
    return "completed", "sent", None, ""


def _send_sms_gateway(cfg: AppConfig, mobile: str, text: str) -> str:
    """Server-side SMS dispatcher using hidden SMS_GATEWAY_API_KEY env var."""
    return _send_sms_gateway_detailed(cfg, mobile, text)[1]


def _has_real_whatsapp_cfg(cfg: AppConfig) -> bool:
    tok = cfg.whatsapp_api_token
    pid = cfg.whatsapp_phone_number_id
    return bool(
        tok
        and "replace_with_" not in tok.lower()
        and (cfg.whatsapp_provider != "meta" or (pid and "replace_with_" not in pid.lower()))
    )


def _send_whatsapp_gateway_detailed(cfg: AppConfig, mobile: str, text: str) -> Tuple[str, str, Optional[int], str]:
    """Dispatch WhatsApp alert via configured provider and return (outcome, status, retry_after_sec, safe_error)."""
    if not _has_real_whatsapp_cfg(cfg):
        return "completed", "queued_local", None, ""
    if cfg.whatsapp_provider == "interakt":
        url = "https://api.interakt.ai/v1/public/message/"
        body = {
            "countryCode": "+91",
            "phoneNumber": mobile,
            "type": "Template",
            "template": {
                "name": cfg.whatsapp_template_name,
                "languageCode": cfg.whatsapp_template_lang,
                "bodyValues": [text[:500]],
            },
        }
        headers = {
            "Authorization": f"Basic {cfg.whatsapp_api_token}",
            "Content-Type": "application/json",
        }
    else:
        url = f"https://graph.facebook.com/v20.0/{cfg.whatsapp_phone_number_id}/messages"
        body = {
            "messaging_product": "whatsapp",
            "to": f"91{mobile}",
            "type": "text",
            "text": {"preview_url": False, "body": text[:1000]},
        }
        headers = {
            "Authorization": f"Bearer {cfg.whatsapp_api_token}",
            "Content-Type": "application/json",
        }
    return _http_post_json_detailed(url, body, headers, timeout=4.0)


def _send_email_smtp(cfg: AppConfig, to_email: str, subject: str, body_text: str) -> str:
    """Send recovery OTP email over TLS SMTP when production SMTP credentials are configured."""
    if not (
        cfg.smtp_host
        and cfg.smtp_user
        and cfg.smtp_password
        and "replace_with_" not in cfg.smtp_user.lower()
        and "replace_with_" not in cfg.smtp_password.lower()
    ):
        return "queued_local"
    try:
        msg = EmailMessage()
        msg["From"] = cfg.smtp_user
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.set_content(body_text)
        ctx = ssl.create_default_context()
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=5) as client:
            client.starttls(context=ctx)
            client.login(cfg.smtp_user, cfg.smtp_password)
            client.send_message(msg)
        return "sent"
    except Exception:
        return "smtp_error"


class HospitalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 512

    def __init__(
        self,
        server_address,
        handler_cls,
        config: AppConfig,
        db: HospitalDB,
        dispatch_override: Optional[
            Callable[[Dict[str, Any], Optional[Dict[str, Any]]], Tuple[str, str, Optional[int], str]]
        ] = None,
        start_job_workers: bool = True,
    ):
        super().__init__(server_address, handler_cls)
        self.config = config
        self.db = db
        self.signer = TokenSigner(config.session_secret, max_revoked=config.max_revoked_tokens, db=db)
        self.rate_limiter = SlidingWindowRateLimiter()
        self._forgot_account_limiter = SlidingWindowRateLimiter(max_keys=4096)
        self.metrics = MetricsCollector()
        self.public_cache = PublicTTLCache(ttl_sec=30.0)
        self.idempotency_cache = PublicTTLCache(ttl_sec=600.0)
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=config.max_workers)
        self._concurrency_sem = threading.BoundedSemaphore(config.max_concurrent_requests)
        # Separate bounded notification executor prevents deadlocking HTTP request worker threads
        self._notify_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="rmp-notify")
        self._notify_sem = threading.BoundedSemaphore(config.max_notify_queue)
        self._recovery_lock = threading.Lock()
        self.recovery_dispatch_stats: Dict[str, int] = {
            "dispatched": 0,
            "completed": 0,
            "suppressed_cooldown": 0,
            "dropped_queue_full": 0,
            "sms_attempted": 0,
            "email_attempted": 0,
        }
        self._login_failures = BoundedFailureMap(window_sec=300.0, max_failures=5, max_keys=4096)
        self._login_lock = self._login_failures._lock
        self._otp_failures = BoundedFailureMap(window_sec=600.0, max_failures=5, max_keys=4096)
        self._worker_stop = threading.Event()
        self._worker_cv = threading.Condition()
        self._worker_pause_depth = 0
        self._active_jobs = 0
        self._worker_id_prefix = f"srv-{os.getpid()}-{secrets.token_hex(4)}"
        self._dispatch_override: Optional[
            Callable[[Dict[str, Any], Optional[Dict[str, Any]]], Tuple[str, str, Optional[int], str]]
        ] = dispatch_override
        self.outbox_stats_lock = threading.Lock()
        self.outbox_stats: Dict[str, int] = {"claimed": 0, "completed": 0, "retried": 0, "dead": 0}
        self._job_threads: List[threading.Thread] = []
        if start_job_workers:
            self.start_job_workers()

    def start_job_workers(self) -> None:
        """Start background outbox worker threads once safely after initialization."""
        if self._job_threads or self._worker_stop.is_set():
            return
        for idx in range(getattr(self.config, "job_workers", 1)):
            th = threading.Thread(
                target=self._job_worker_loop,
                args=(idx,),
                name=f"rmp-outbox-{idx}",
                daemon=True,
            )
            th.start()
            self._job_threads.append(th)

    def _record_outbox_stat(self, key: str, delta: int = 1) -> None:
        with self.outbox_stats_lock:
            self.outbox_stats[key] = self.outbox_stats.get(key, 0) + delta

    def wake_job_worker(self) -> None:
        """Signal idle background job worker(s) promptly after transactional commit."""
        with self._worker_cv:
            self._worker_cv.notify_all()

    @contextlib.contextmanager
    def pause_job_worker(self):
        """Temporarily pause worker claims for deterministic manual queue inspection in tests."""
        with self._worker_cv:
            self._worker_pause_depth += 1
            while self._active_jobs > 0:
                self._worker_cv.wait(timeout=0.05)
        try:
            yield
        finally:
            with self._worker_cv:
                self._worker_pause_depth = max(0, self._worker_pause_depth - 1)
                self._worker_cv.notify_all()

    def wait_outbox_idle(self, timeout: float = 3.0) -> bool:
        """Wait bounded time until due pending and in-flight jobs finish or enter delayed retry."""
        deadline = time.monotonic() + max(0.05, float(timeout))
        while time.monotonic() < deadline:
            now_s = int(time.time())
            try:
                stats = self.db.get_job_stats()
                eta = self.db.next_pending_job_eta()
                with self._worker_cv:
                    active = self._active_jobs
                due_pending = eta is not None and eta <= now_s
                if active == 0 and stats.get("processing", 0) == 0 and not due_pending:
                    return True
            except Exception:
                return False
            time.sleep(0.015)
        return False

    def _compute_retry_delay(self, attempts: int, retry_after_sec: Optional[int]) -> int:
        base_s = max(1, int(getattr(self.config, "job_backoff_base_sec", 5)))
        max_s = max(base_s, int(getattr(self.config, "job_backoff_max_sec", 300)))
        exp_delay = min(max_s, base_s * (2 ** max(0, int(attempts) - 1)))
        jitter = random.uniform(0.0, max(1.0, exp_delay * 0.2))
        computed = max(1, int(round(exp_delay + jitter)))
        if retry_after_sec is not None and retry_after_sec > 0:
            computed = min(max_s, max(computed, int(retry_after_sec)))
        return computed

    def _execute_outbox_job(self, job: Dict[str, Any]) -> Tuple[str, str, Optional[int], str, Optional[int]]:
        """Execute a claimed job completely outside DB write transactions."""
        job_type = str(job.get("job_type", ""))
        if job_type == "appointment_notification":
            try:
                payload = json.loads(job.get("payload_json") or "{}")
            except Exception:
                return "permanent_fail", "failed", None, "invalid_payload_json", None
            appt_id = int(payload.get("appointment_id") or 0)
            notif_id = int(payload.get("notification_id") or 0)
            ctx = self.db.get_notification_dispatch_context(appt_id, notif_id)
            if not ctx:
                return "permanent_fail", "failed", None, "missing_dispatch_target", notif_id or None
            if self._dispatch_override is not None:
                outcome, d_status, retry_after, err_code = self._dispatch_override(job, ctx)
                return outcome, d_status, retry_after, err_code, notif_id
            ch = str(ctx.get("channel") or payload.get("channel") or "sms")
            mobile = str(ctx.get("mobile") or "")
            body_text = str(ctx.get("body") or "")
            if ch == "whatsapp":
                outcome, d_status, retry_after, err_code = _send_whatsapp_gateway_detailed(self.config, mobile, body_text)
            else:
                outcome, d_status, retry_after, err_code = _send_sms_gateway_detailed(self.config, mobile, body_text)
            return outcome, d_status, retry_after, err_code, notif_id

        if job_type == "appointment_reminder":
            if self._dispatch_override is not None:
                outcome, d_status, retry_after, err_code = self._dispatch_override(job, None)
                return outcome, d_status, retry_after, err_code, None
            return "completed", "processed", None, "", None

        return "permanent_fail", "failed", None, f"unsupported_job_type:{job_type[:32]}", None

    def run_single_outbox_job(self, worker_id: Optional[str] = None) -> bool:
        """Claim and process at most one due outbox job; returns False if stopping or queue empty."""
        if self._worker_stop.is_set():
            return False
        w_id = worker_id or f"{self._worker_id_prefix}-manual"
        job = self.db.claim_next_due_job(worker_id=w_id, lease_sec=self.config.job_lease_sec)
        if not job:
            return False
        self._record_outbox_stat("claimed")
        with self._worker_cv:
            self._active_jobs += 1
        try:
            outcome, d_status, retry_after, err_code, notif_id = self._execute_outbox_job(job)
            if outcome == "completed":
                ok_done = self.db.complete_job(
                    job_id=int(job["id"]),
                    lease_owner=w_id,
                    notification_id=notif_id,
                    delivery_status=d_status,
                )
                if ok_done:
                    self._record_outbox_stat("completed")
            else:
                delay_s = self._compute_retry_delay(int(job.get("attempts", 1)), retry_after)
                res_st = self.db.fail_job_attempt(
                    job_id=int(job["id"]),
                    lease_owner=w_id,
                    error_summary=err_code or "dispatch_failed",
                    retry_delay_sec=delay_s,
                    permanent=(outcome == "permanent_fail"),
                    notification_id=notif_id,
                )
                if res_st == "dead":
                    self._record_outbox_stat("dead")
                elif res_st == "pending":
                    self._record_outbox_stat("retried")
            return True
        except Exception as exc:
            delay_s = self._compute_retry_delay(int(job.get("attempts", 1)), None)
            try:
                res_st = self.db.fail_job_attempt(
                    job_id=int(job["id"]),
                    lease_owner=w_id,
                    error_summary=type(exc).__name__[:64],
                    retry_delay_sec=delay_s,
                )
                if res_st == "dead":
                    self._record_outbox_stat("dead")
                elif res_st == "pending":
                    self._record_outbox_stat("retried")
            except Exception:
                pass
            return True
        finally:
            with self._worker_cv:
                self._active_jobs = max(0, self._active_jobs - 1)
                self._worker_cv.notify_all()

    def _job_worker_loop(self, worker_idx: int) -> None:
        w_id = f"{self._worker_id_prefix}-w{worker_idx}"
        while not self._worker_stop.is_set():
            with self._worker_cv:
                if self._worker_stop.is_set():
                    break
                paused = self._worker_pause_depth > 0
            if paused:
                with self._worker_cv:
                    self._worker_cv.wait(timeout=0.05)
                continue
            did_work = False
            try:
                did_work = self.run_single_outbox_job(worker_id=w_id)
            except Exception:
                did_work = False
            if did_work:
                continue
            wait_sec = float(self.config.job_poll_interval_sec)
            try:
                eta = self.db.next_pending_job_eta()
                if eta is not None:
                    delta = max(0.02, float(eta - time.time()))
                    if delta < wait_sec:
                        wait_sec = delta
            except Exception:
                pass
            with self._worker_cv:
                if self._worker_stop.is_set():
                    break
                self._worker_cv.wait(timeout=wait_sec)

    def record_recovery_stat(self, key: str, delta: int = 1) -> None:
        with self._recovery_lock:
            self.recovery_dispatch_stats[key] = self.recovery_dispatch_stats.get(key, 0) + delta

    def submit_recovery_dispatch(self, phone: str, email: str, code: str) -> bool:
        """Schedule bounded asynchronous recovery SMS/email delivery outside request workers."""
        if not self._notify_sem.acquire(blocking=False):
            self.record_recovery_stat("dropped_queue_full")
            return False
        self.record_recovery_stat("dispatched")

        def _worker() -> None:
            try:
                if phone:
                    self.record_recovery_stat("sms_attempted")
                    _send_sms_gateway(
                        self.config,
                        phone,
                        f"Shri R.M. Patil Hospital password reset OTP: {code} (valid 10 min).",
                    )
                if email:
                    self.record_recovery_stat("email_attempted")
                    _send_email_smtp(
                        self.config,
                        email,
                        "Shri R.M. Patil Hospital — Password Reset Code",
                        f"Your single-use password reset code is: {code}\nThis code expires in 10 minutes.\n",
                    )
                self.record_recovery_stat("completed")
            finally:
                self._notify_sem.release()

        try:
            self._notify_pool.submit(_worker)
            return True
        except Exception:
            self._notify_sem.release()
            self.record_recovery_stat("dropped_queue_full")
            return False

    def process_request(self, request, client_address) -> None:
        request.settimeout(10.0)
        if not self._concurrency_sem.acquire(blocking=False):
            self.metrics.record(503)
            try:
                # Drain buffered request bytes so Windows closesocket() emits a clean FIN rather than TCP RST over HTTP 503
                request.settimeout(0.05)
                try:
                    request.recv(8192)
                except OSError:
                    pass
                request.settimeout(1.0)
                body = b'{"error":"Server is temporarily busy. Please try again shortly."}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Retry-After: 5\r\n"
                    b"Cache-Control: no-store, private\r\n"
                    b"X-Content-Type-Options: nosniff\r\n"
                    b"Server: HospitalWeb\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                request.sendall(resp)
            except Exception:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            self._pool.submit(self._bounded_worker, request, client_address)
        except Exception:
            self._concurrency_sem.release()
            self.shutdown_request(request)
            raise

    def _bounded_worker(self, request, client_address) -> None:
        self.metrics.enter_request()
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.metrics.exit_request()
            self._concurrency_sem.release()
            self.shutdown_request(request)

    def server_close(self) -> None:
        self._worker_stop.set()
        with self._worker_cv:
            self._worker_cv.notify_all()
        deadline = time.monotonic() + float(getattr(self.config, "job_shutdown_wait_sec", 5.0))
        for th in self._job_threads:
            rem = max(0.0, deadline - time.monotonic())
            if th.is_alive():
                th.join(timeout=rem)
        for pool in (self._notify_pool, self._pool):
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
        super().server_close()


_STATIC_FILE_CACHE: Dict[Tuple[str, int, int], Tuple[int, int, bytes, Optional[bytes], str]] = {}
_STATIC_CACHE_LOCK = threading.Lock()


def _load_cached_static(
    target: str,
    compressible: bool,
    min_gzip_bytes: int = 512,
    compresslevel: int = 6,
) -> Tuple[bytes, Optional[bytes], str]:
    """Read, ETag-hash, and optionally gzip-compress allowlisted static files once per (mtime_ns, size)."""
    st = os.stat(target)
    cache_key = (target, min_gzip_bytes if compressible else 0, compresslevel if compressible else 0)
    with _STATIC_CACHE_LOCK:
        hit = _STATIC_FILE_CACHE.get(cache_key)
        if hit and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
            return hit[2], hit[3], hit[4]
    with open(target, "rb") as fh:
        raw_data = fh.read()
    etag = f'"{hashlib.sha256(raw_data).hexdigest()[:16]}"'
    gz_data = (
        gzip.compress(raw_data, compresslevel=compresslevel)
        if (compressible and len(raw_data) > min_gzip_bytes)
        else None
    )
    with _STATIC_CACHE_LOCK:
        if cache_key not in _STATIC_FILE_CACHE and len(_STATIC_FILE_CACHE) >= 64:
            _STATIC_FILE_CACHE.pop(next(iter(_STATIC_FILE_CACHE)), None)
        _STATIC_FILE_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, raw_data, gz_data, etag)
    return raw_data, gz_data, etag


class HospitalRequestHandler(BaseHTTPRequestHandler):
    def version_string(self) -> str:
        return "HospitalWeb"

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        safe_msg = "Request could not be processed" if code >= 500 else (message or "Bad request")
        self._send_json(code, {"error": safe_msg})

    def log_message(self, format: str, *args: Any) -> None:
        if self.server.config.debug:  # type: ignore[attr-defined]
            super().log_message(format, *args)

    @property
    def cfg(self) -> AppConfig:
        return self.server.config  # type: ignore[attr-defined]

    @property
    def db(self) -> HospitalDB:
        return self.server.db  # type: ignore[attr-defined]

    @property
    def signer(self) -> TokenSigner:
        return self.server.signer  # type: ignore[attr-defined]

    @property
    def limiter(self) -> SlidingWindowRateLimiter:
        return self.server.rate_limiter  # type: ignore[attr-defined]

    def _client_ip(self) -> str:
        peer = self.client_address[0] if self.client_address else "unknown"
        if self.cfg.trust_proxy and self.cfg.trusted_proxy_networks:
            try:
                ip_obj = ipaddress.ip_address(peer)
                if getattr(ip_obj, "ipv4_mapped", None):
                    ip_obj = ip_obj.ipv4_mapped
                is_trusted_proxy = any(
                    ip_obj.version == net.version and ip_obj in net
                    for net in self.cfg.trusted_proxy_networks
                )
            except ValueError:
                is_trusted_proxy = False
            if is_trusted_proxy:
                real_ip = (self.headers.get("X-Real-IP") or "").strip()
                if real_ip:
                    try:
                        client_obj = ipaddress.ip_address(real_ip)
                        if getattr(client_obj, "ipv4_mapped", None):
                            client_obj = client_obj.ipv4_mapped
                        return str(client_obj)
                    except ValueError:
                        pass
        return peer

    def _has_real_sms_key(self) -> bool:
        return bool(self.cfg.sms_api_key and not self.cfg.sms_api_key.startswith("replace_with_"))

    def _has_real_razorpay(self) -> bool:
        kid = self.cfg.razorpay_key_id
        sec = self.cfg.razorpay_key_secret
        return bool(
            kid.startswith("rzp_")
            and not kid.startswith("rzp_test_replace")
            and not kid.startswith("rzp_test_local")
            and sec
            and not sec.startswith("replace_with_")
        )

    def _create_razorpay_order(self, amount_inr: int, receipt_ref: str) -> Optional[str]:
        """Create a real Razorpay Order server-side when real test/live keys are configured."""
        if not self._has_real_razorpay():
            return None
        auth_b64 = base64.b64encode(
            f"{self.cfg.razorpay_key_id}:{self.cfg.razorpay_key_secret}".encode("utf-8")
        ).decode("ascii")
        payload = json.dumps({
            "amount": amount_inr * 100,
            "currency": "INR",
            "receipt": receipt_ref[:40],
        }).encode("utf-8")
        req = urllib_request.Request(
            "https://api.razorpay.com/v1/orders",
            data=payload,
            headers={
                "Authorization": f"Basic {auth_b64}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib_request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                order_id = str(data.get("id", "")).strip()
                return order_id if order_id.startswith("order_") else None
        except Exception:
            return None

    def _dispatch_sms(self, mobile: str, text: str) -> str:
        """Server-side SMS dispatcher delegating to shared bounded gateway helper."""
        return _send_sms_gateway(self.cfg, mobile, text)

    def _has_real_smtp(self) -> bool:
        return bool(
            self.cfg.smtp_host
            and self.cfg.smtp_user
            and self.cfg.smtp_password
            and "replace_with_" not in self.cfg.smtp_user.lower()
            and "replace_with_" not in self.cfg.smtp_password.lower()
        )

    def _dispatch_email(self, to_email: str, subject: str, body_text: str) -> str:
        """Send email over TLS SMTP delegating to shared SMTP helper."""
        return _send_email_smtp(self.cfg, to_email, subject, body_text)

    def _has_real_whatsapp(self) -> bool:
        return _has_real_whatsapp_cfg(self.cfg)

    def _dispatch_whatsapp(self, mobile: str, text: str) -> str:
        """Send WhatsApp patient alert server-side (Meta Cloud API or Interakt); falls back safely locally."""
        return _send_whatsapp_gateway_detailed(self.cfg, mobile, text)[1]

    def _mint_session_cookie(
        self, username: str, full_name: str, role: str, epoch: int = 1
    ) -> Tuple[str, str]:
        """Sign a fresh session token with current epoch and return (csrf_token, set_cookie_header)."""
        token = self.signer.sign(
            {
                "username": username,
                "full_name": full_name,
                "role": role,
                "epoch": int(epoch),
            },
            ttl_seconds=3600,
        )
        verified = self.signer.verify(token)
        csrf_val = verified["csrf"] if verified else ""
        cookie_flags = "HttpOnly; SameSite=Strict; Path=/"
        if self.cfg.secure_cookies:
            cookie_flags += "; Secure"
        return csrf_val, f"rmp_session={token}; {cookie_flags}"

    def _require_session(
        self,
        allowed_roles: Optional[Tuple[str, ...]] = None,
        check_csrf: bool = False,
        forbidden_msg: str = "Forbidden",
    ) -> Optional[Dict[str, Any]]:
        """Validate session cookie, optional CSRF token, and allowed RBAC roles cleanly."""
        session = self._get_session()
        if not session:
            self._send_json(401, {"error": "Authentication required"})
            return None
        if check_csrf:
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return None
        if allowed_roles and session.get("role") not in allowed_roles:
            self._send_json(403, {"error": forbidden_msg})
            return None
        return session

    def _apply_security_headers(self, is_api: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if is_api:
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
            self.send_header("Pragma", "no-cache")
        else:
            self.send_header("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com data:; "
                "img-src 'self' data: https://*.razorpay.com; "
                "frame-src https://api.razorpay.com https://checkout.razorpay.com; "
                "connect-src 'self' https://api.razorpay.com https://lumberjack.razorpay.com; "
                "object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
            )
        origin = self.headers.get("Origin")
        if origin and origin in self.cfg.allowed_origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")

    def _send_json(
        self,
        status: int,
        payload: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        if status >= 400:
            self._drain_unread_small_body()
        self.server.metrics.record(status)  # type: ignore[attr-defined]
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._apply_security_headers(is_api=True)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_print_html(self, page: bytes) -> None:
        self.server.metrics.record(200)  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self._apply_security_headers(is_api=False)
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
        self.end_headers()
        self.wfile.write(page)

    def _send_body_error(self, err: Optional[str]) -> None:
        status = 413 if err == PAYLOAD_TOO_LARGE_ERR else 400
        self._send_json(status, {"error": err or "Bad request"})

    def _guard_request(self, path: str) -> bool:
        """Enforce CRLF/null-byte rejection, Host-header hygiene, and 410 Gone on retired modules."""
        self._body_consumed = False
        raw_target = self.path or ""
        raw_lower = raw_target.lower()
        if any(tok in raw_lower for tok in ("\r", "\n", "\x00", "%0d", "%0a", "%00")):
            self._send_json(400, {"error": "Invalid characters in request URI"})
            return False
        host_hdr = self.headers.get("Host", "")
        if host_hdr and re.search(r"[\s@<>\"'\\/\r\n]", host_hdr):
            self._send_json(400, {"error": "Invalid Host header"})
            return False
        if path == "/api/pharmacy" or path.startswith("/api/pharmacy/") or path == "/api/lab" or path.startswith("/api/lab/"):
            self._send_json(410, {"error": "This module has been retired and is no longer provided by the hospital."})
            return False
        return True

    def _drain_unread_small_body(self) -> None:
        """Drain small buffered request bodies before early 4xx/5xx closes to avoid Windows TCP RST (WinError 10053)."""
        if getattr(self, "_body_consumed", False):
            return
        self._body_consumed = True
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return
        if 0 < length <= 128 * 1024:
            self.close_connection = True
            try:
                self.connection.settimeout(0.25)
                self.rfile.read(length)
            except Exception:
                pass
            finally:
                try:
                    self.connection.settimeout(10.0)
                except Exception:
                    pass

    def _drain_oversized_body(self, length: int) -> None:
        self._body_consumed = True
        self.close_connection = True
        if 0 < length <= 128 * 1024:
            try:
                self.rfile.read(length)
            except Exception:
                pass

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if ctype and ctype not in ("application/json", "application/problem+json"):
            return None, "Content-Type must be application/json"
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "Invalid Content-Length header"
        if length > MAX_BODY_BYTES:
            self._drain_oversized_body(length)
            return None, PAYLOAD_TOO_LARGE_ERR
        if length <= 0:
            return None, "Payload size out of allowed bounds"
        raw = self.rfile.read(length)
        self._body_consumed = True
        try:
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                return None, "JSON object expected"
            return data, None
        except Exception:
            return None, "Malformed JSON payload"

    def _get_session(self) -> Optional[Dict[str, Any]]:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        if "rmp_session" not in jar:
            return None
        payload = self.signer.verify(jar["rmp_session"].value)
        if not payload:
            return None
        auth_state = self.db.get_user_auth_state(str(payload.get("username", "")))
        if (
            not auth_state
            or not auth_state.get("active")
            or str(auth_state.get("role", "")).lower() in ("pharmacist", "lab_tech")
        ):
            return None
        if auth_state.get("role") != payload.get("role"):
            return None
        try:
            token_epoch = int(payload.get("epoch", 0) or 0)
        except (TypeError, ValueError):
            return None
        if token_epoch != int(auth_state.get("session_epoch", 1)):
            return None
        return payload

    def _check_rate_limit(self, group: str, limit: int, window_sec: float = 60.0) -> bool:
        key = f"{group}:{self._client_ip()}"
        ok, retry = self.limiter.allow(key, limit, window_sec)
        if not ok:
            self._send_json(
                429,
                {"error": "Too many requests. Please try again shortly."},
                extra_headers={"Retry-After": str(retry)},
            )
            return False
        return True

    def _method_not_allowed(self) -> None:
        self._send_json(405, {"error": "Method not allowed"})

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_TRACE(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin in self.cfg.allowed_origins:
            self.send_response(204)
            self._apply_security_headers(is_api=True)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token")
            self.end_headers()
        else:
            self._send_json(403, {"error": "Origin not allowed"})

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._guard_request(path):
            return
        qs = parse_qs(parsed.query)

        if not self._check_rate_limit("public", self.cfg.rate_limit_public, 60.0):
            return

        if path == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "hospital": "Shri R.M. Patil Multi Speciality Hospital & Trauma Care",
                    "timezone": "Asia/Kolkata",
                    "server_time_ist": ist_now_iso(),
                    "debug": False,
                    "sms_gateway_configured": self._has_real_sms_key(),
                    "razorpay_configured": self._has_real_razorpay(),
                    "whatsapp_configured": self._has_real_whatsapp(),
                },
            )
            return

        if path == "/api/appointments/check":
            self._send_json(
                405,
                {"error": "Method not allowed. Use POST /api/appointments/check with JSON body."},
                extra_headers={"Allow": "POST"},
            )
            return

        if path == "/api/payments/config":
            has_rzp = self._has_real_razorpay()
            self._send_json(
                200,
                {
                    "razorpay_configured": has_rzp,
                    "key_id": self.cfg.razorpay_key_id if has_rzp else None,
                    "mode": "test" if self.cfg.razorpay_key_id.startswith("rzp_test_") else ("live" if has_rzp else "placeholder"),
                },
            )
            return

        if path == "/api/public/info":
            today_s = ist_today()
            cache_key = f"public_info:{today_s}"
            cached = self.server.public_cache.get(cache_key)  # type: ignore[attr-defined]
            if cached is not None:
                self._send_json(200, cached, extra_headers={"X-Cache": "HIT"})
                return
            payload = {
                "hospital": "Shri R.M. Patil Multi Speciality Hospital & Trauma Care",
                "timezone": "Asia/Kolkata",
                "today_ist": today_s,
                "address": "Manu-Madhav Plaza, SBI Bank Building, Near Old Bus Stand, Chakur, Dist. Latur, Maharashtra",
                "phones": ["02381-299133", "94217 62599"],
                "departments": self.db.list_departments(),
                "doctors": self.db.list_doctors(),
            }
            self.server.public_cache.set(cache_key, payload)  # type: ignore[attr-defined]
            self._send_json(200, payload, extra_headers={"X-Cache": "MISS"})
            return

        # Public doctor availability & open time slots (blocks past dates, holidays, breaks, booked slots)
        if path.startswith("/api/doctors/") and path.endswith("/slots"):
            parts = path.strip("/").split("/")
            if len(parts) != 4:
                self._send_json(400, {"error": "Invalid doctor slots route"})
                return
            doc_user = parts[2].strip().lower()
            date_param = qs.get("date", [ist_today()])[0]
            valid_date = validate_date_str(date_param)
            if not valid_date:
                self._send_json(400, {"error": "Invalid date parameter (expected YYYY-MM-DD)"})
                return
            try:
                info = self.db.get_available_slots(doc_user, valid_date)
                self._send_json(200, info)
            except SlotUnavailableError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if path == "/api/auth/me":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            auth_state = self.db.get_user_auth_state(session["username"]) or {}
            self._send_json(
                200,
                {
                    "username": session["username"],
                    "full_name": session["full_name"],
                    "role": session["role"],
                    "csrf_token": session["csrf"],
                    "totp_enabled": bool(auth_state.get("totp_enabled", 0)),
                },
            )
            return

        # Daily & Monthly summary strictly scoped by doctor RBAC
        if path == "/api/staff/appointments/summary":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            role = session.get("role")
            if role not in ("admin", "receptionist", "doctor", "billing"):
                self._send_json(403, {"error": "Forbidden"})
                return
            today = ist_today()
            date_param = qs.get("date", [today])[0]
            month_param = qs.get("month", [date_param[:7]])[0]
            valid_date = validate_date_str(date_param)
            valid_month = validate_month_str(month_param)
            if not valid_date or not valid_month:
                self._send_json(400, {"error": "Invalid date (YYYY-MM-DD) or month (YYYY-MM) parameter"})
                return
            doctor_scope = session["username"] if role == "doctor" else None
            summary = self.db.get_appointment_summary(valid_date, valid_month, doctor_username=doctor_scope)
            self._send_json(200, summary)
            return

        # Staff appointments (supports ?date=YYYY-MM-DD or ?month=YYYY-MM)
        if path == "/api/staff/appointments":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            role = session.get("role")
            if role not in ("admin", "receptionist", "doctor", "billing"):
                self._send_json(403, {"error": "Forbidden"})
                return
            date_filter = None
            month_filter = None
            if "date" in qs and qs["date"][0]:
                date_filter = validate_date_str(qs["date"][0])
                if not date_filter:
                    self._send_json(400, {"error": "Invalid date parameter (expected YYYY-MM-DD)"})
                    return
            elif "month" in qs and qs["month"][0]:
                month_filter = validate_month_str(qs["month"][0])
                if not month_filter:
                    self._send_json(400, {"error": "Invalid month parameter (expected YYYY-MM)"})
                    return
            doctor_scope = session["username"] if role == "doctor" else None
            rows = self.db.list_appointments(
                doctor_username=doctor_scope,
                appointment_date=date_filter,
                month_prefix=month_filter,
            )
            self._send_json(200, {"appointments": rows, "count": len(rows)})
            return

        # Doctor/Staff notifications log (strictly scoped to own patients for doctors)
        if path == "/api/staff/notifications":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            role = session.get("role")
            if role not in ("admin", "receptionist", "doctor", "billing"):
                self._send_json(403, {"error": "Forbidden"})
                return
            doctor_scope = session["username"] if role == "doctor" else None
            notes = self.db.list_notifications(doctor_username=doctor_scope, limit=50)
            self._send_json(200, {"notifications": notes, "count": len(notes)})
            return

        # Patient-only profile (strictly isolated to logged-in patient)
        if path == "/api/patient/me":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            self._send_json(200, {"patient": prof, "csrf_token": session["csrf"]})
            return

        # Patient-only appointment list (zero cross-patient access)
        if path == "/api/patient/appointments":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            rows = self.db.list_patient_appointments(prof["patient_code"], prof["mobile"])
            self._send_json(200, {"appointments": rows, "count": len(rows)})
            return

        # Patient-only single appointment lookup (blocks guessing another patient's ID with 403)
        if path.startswith("/api/patient/appointments/"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            try:
                appt_id = int(path.rsplit("/", 1)[-1])
            except ValueError:
                self._send_json(400, {"error": "Invalid appointment ID"})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            appt = self.db.get_patient_appointment_by_id(appt_id, prof["patient_code"], prof["mobile"])
            if not appt:
                self.db.log_audit(session["username"], f"BLOCKED_CROSS_PATIENT_READ:{appt_id}", self._client_ip(), 403)
                self._send_json(403, {"error": "Access denied to requested appointment"})
                return
            self._send_json(200, {"appointment": appt})
            return

        if path == "/api/patient/prescriptions":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            rows = self.db.list_patient_prescriptions(prof["patient_code"], prof["mobile"])
            self._send_json(200, {"prescriptions": rows, "count": len(rows)})
            return

        if path == "/api/patient/privacy-requests":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            rows = self.db.list_privacy_requests(patient_code=prof["patient_code"])
            self._send_json(200, {"privacy_requests": rows, "count": len(rows)})
            return

        if path == "/api/patient/export":
            session = self._require_session(("patient",), forbidden_msg="Patient account required")
            if not session:
                return
            bundle = self.db.export_patient_dpdp_bundle(session["username"])
            if not bundle:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            p_code = re.sub(r"[^A-Za-z0-9_-]", "", str(bundle["patient_profile"].get("patient_code", "patient")))
            self.db.log_audit(p_code or session["username"], f"DPDP_DATA_EXPORT:{p_code}", self._client_ip(), 200)
            self._send_json(
                200,
                bundle,
                extra_headers={"Content-Disposition": f'attachment; filename="dpdp_export_{p_code}.json"'},
            )
            return

        # Shared Ward Nurse Roster & Notifications (Nurse, Doctor, Admin ONLY — zero billing/admin leak!)
        if path == "/api/nurse/notifications":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") not in ("nurse", "doctor", "admin"):
                self._send_json(403, {"error": "Nurse, Doctor, or Admin access required"})
                return
            self._send_json(200, self.db.list_nurse_roster_and_alerts())
            return

        if path == "/api/billing/invoices":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") not in ("billing", "receptionist", "admin"):
                self._send_json(403, {"error": "Billing, Receptionist, or Admin access required"})
                return
            rows = self.db.list_invoices()
            self._send_json(200, {"invoices": rows, "count": len(rows)})
            return

        if path.startswith("/api/billing/invoices/") and path.endswith("/print"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            parts = path.strip("/").split("/")
            if len(parts) != 5:
                self._send_json(400, {"error": "Invalid invoice print route"})
                return
            try:
                inv_id = int(parts[3])
            except ValueError:
                self._send_json(400, {"error": "Invalid invoice ID"})
                return
            inv = self.db.get_invoice_detail(inv_id)
            if not inv:
                self._send_json(404, {"error": "Invoice not found"})
                return
            role = session.get("role")
            if role == "patient":
                prof = self.db.get_patient_profile(session["username"])
                if not prof or (inv.get("patient_code") != prof["patient_code"] and inv.get("mobile") != prof["mobile"]):
                    self._send_json(403, {"error": "Access denied to this invoice"})
                    return
            elif role not in ("admin", "billing", "receptionist"):
                self._send_json(403, {"error": "Access denied"})
                return
            legacy_extra = int(inv.get("lab_inr") or 0) + int(inv.get("pharmacy_inr") or 0)
            legacy_row = (
                f"<tr><td style='padding:8px;border-bottom:1px solid #e2e8f0;'>Prior Ancillary Charges (Archived)</td>"
                f"<td style='padding:8px;border-bottom:1px solid #e2e8f0;text-align:right;'>₹{legacy_extra}</td></tr>"
                if legacy_extra > 0
                else ""
            )
            rfd_block = (
                f"<p style='margin-top:10px;padding:10px;border-radius:6px;background:#fffbeb;border:1px solid #fde68a;color:#92400e;'>"
                f"<strong>Refund Processed:</strong> {html.escape(str(inv['refund_code']))} · "
                f"₹{int(inv.get('refund_amount_inr') or 0)} · Reason: {html.escape(str(inv.get('refund_reason') or '-'))}</p>"
                if inv.get("refund_code")
                else ""
            )
            mode_label = "Video Teleconsultation" if inv.get("consultation_type") == "video_call" else "Hospital Visit (OPD)"
            eff_status = (
                "REFUNDED"
                if inv.get("refund_code") or str(inv.get("payment_status", "")).upper() == "REFUNDED"
                else ("PAID" if str(inv.get("payment_status", "")).upper() == "PAID" or inv.get("status") == "PAID" else "UNPAID")
            )
            body_html = f"""
              <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;">
                <h2 style="margin:0;color:#0d9488;">Official Hospital Tax Invoice</h2>
                <span style="padding:4px 10px;border-radius:999px;font-weight:bold;font-size:12px;background:{'#dcfce7' if eff_status == 'PAID' else ('#fef3c7' if eff_status == 'REFUNDED' else '#fee2e2')};color:{'#166534' if eff_status == 'PAID' else ('#92400e' if eff_status == 'REFUNDED' else '#991b1b')};">{html.escape(eff_status)}</span>
              </div>
              <p><strong>Invoice No:</strong> {html.escape(str(inv['invoice_number']))} &nbsp;|&nbsp; <strong>Issued:</strong> {html.escape(str(inv.get('created_at_ist') or ''))}<br/>
              <strong>Appointment No:</strong> {html.escape(str(inv['appointment_number']))} ({html.escape(str(inv['appointment_date']))} {html.escape(str(inv.get('slot_time') or ''))} · {html.escape(mode_label)})<br/>
              <strong>Patient:</strong> {html.escape(str(inv['first_name']))} {html.escape(str(inv['last_name']))} · Mobile: {html.escape(str(inv['mobile']))}<br/>
              <strong>Department / Doctor:</strong> {html.escape(str(inv['department']))}{' (Reg. ' + html.escape(str(inv['doctor_reg_no'])) + ')' if inv.get('doctor_reg_no') else ''}</p>
              <table style="width:100%;border-collapse:collapse;margin:14px 0;font-size:14px;">
                <thead>
                  <tr style="background:#f1f5f9;">
                    <th style="padding:8px;text-align:left;border-bottom:2px solid #cbd5e1;">Description</th>
                    <th style="padding:8px;text-align:right;border-bottom:2px solid #cbd5e1;">Amount (INR)</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td style="padding:8px;border-bottom:1px solid #e2e8f0;">Specialist Consultation Fee</td>
                    <td style="padding:8px;border-bottom:1px solid #e2e8f0;text-align:right;">₹{int(inv.get('consultation_inr') or 0)}</td>
                  </tr>
                  {legacy_row}
                  <tr style="background:#f8fafc;font-weight:bold;">
                    <td style="padding:10px 8px;">Total Invoice Amount</td>
                    <td style="padding:10px 8px;text-align:right;color:#0f172a;">₹{int(inv.get('total_inr') or 0)}</td>
                  </tr>
                </tbody>
              </table>
              <p><strong>Payment Receipt No:</strong> {html.escape(str(inv.get('receipt_number') or 'Pending Collection'))} &nbsp;|&nbsp;
              <strong>Method:</strong> {html.escape(str(inv.get('payment_method') or 'pay_at_hospital'))}{' · Paid: ' + html.escape(str(inv['paid_at_ist'])) if inv.get('paid_at_ist') else ''}</p>
              {rfd_block}
            """
            page = render_letterhead_html(f"Invoice {inv['invoice_number']}", body_html)
            self._send_print_html(page)
            return

        if path == "/api/billing/refunds":
            session = self._require_session(("billing", "admin"), forbidden_msg="Billing or Admin access required")
            if not session:
                return
            rows = self.db.list_refunds()
            self._send_json(200, {"refunds": rows, "count": len(rows)})
            return

        if path == "/api/billing/summary":
            session = self._require_session(("billing", "admin"), forbidden_msg="Billing or Admin access required")
            if not session:
                return
            month = (qs.get("month", [""])[0] or ist_today()[:7]).strip()
            if not validate_month_str(month):
                self._send_json(400, {"error": "Invalid month format. Expected YYYY-MM."})
                return
            report = self.db.get_monthly_billing_report(month)
            self._send_json(200, {"summary": report["summary"], "row_count": len(report["rows"])})
            return

        if path == "/api/billing/export":
            session = self._require_session(("billing", "admin"), forbidden_msg="Billing or Admin access required")
            if not session:
                return
            month = (qs.get("month", [""])[0] or ist_today()[:7]).strip()
            if not validate_month_str(month):
                self._send_json(400, {"error": "Invalid month format. Expected YYYY-MM."})
                return
            report = self.db.get_monthly_billing_report(month)
            buf = io.StringIO()
            writer = csv.writer(buf, lineterminator="\n")
            writer.writerow(
                [
                    "Appointment No",
                    "Appointment Date",
                    "Slot Time",
                    "Consultation Mode",
                    "Booked At (IST)",
                    "Patient Name",
                    "Mobile",
                    "Department",
                    "Doctor",
                    "Appointment Status",
                    "Fee (INR)",
                    "Payment Method",
                    "Payment Status",
                    "Receipt No",
                    "Paid At (IST)",
                    "Collected By",
                    "Invoice No",
                    "Invoice Total (INR)",
                    "Invoice Status",
                    "Refund Code",
                    "Refund Amount (INR)",
                    "Refund Reason",
                    "Refunded By",
                    "Refunded At (IST)",
                ]
            )
            for row in report["rows"]:
                patient_name = f"{row.get('first_name', '')} {row.get('last_name', '')}".strip()
                writer.writerow(
                    [
                        csv_safe_cell(row.get("appointment_number", "")),
                        csv_safe_cell(row.get("appointment_date", "")),
                        csv_safe_cell(row.get("slot_time", "")),
                        csv_safe_cell(row.get("consultation_type", "")),
                        csv_safe_cell(row.get("booked_at_ist", "")),
                        csv_safe_cell(patient_name),
                        csv_safe_cell(row.get("mobile", "")),
                        csv_safe_cell(row.get("department", "")),
                        csv_safe_cell(row.get("doctor_name", "")),
                        csv_safe_cell(row.get("appointment_status", "")),
                        int(row.get("fee_inr") or 0),
                        csv_safe_cell(row.get("payment_method", "")),
                        csv_safe_cell(row.get("payment_status", "")),
                        csv_safe_cell(row.get("receipt_number", "")),
                        csv_safe_cell(row.get("paid_at_ist", "")),
                        csv_safe_cell(row.get("collected_by", "")),
                        csv_safe_cell(row.get("invoice_number", "")),
                        int(row.get("invoice_total_inr") or 0),
                        csv_safe_cell(row.get("invoice_status", "")),
                        csv_safe_cell(row.get("refund_code", "")),
                        int(row.get("refund_amount_inr") or 0),
                        csv_safe_cell(row.get("refund_reason", "")),
                        csv_safe_cell(row.get("refunded_by", "")),
                        csv_safe_cell(row.get("refunded_at_ist", "")),
                    ]
                )
            csv_bytes = buf.getvalue().encode("utf-8")
            self.db.log_audit(session["username"], f"BILLING_CSV_EXPORT:{month}", self._client_ip(), 200)
            self.server.metrics.record(200)  # type: ignore[attr-defined]
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="hospital_billing_{month}.csv"')
            self.send_header("Content-Length", str(len(csv_bytes)))
            self._apply_security_headers(is_api=True)
            self.end_headers()
            self.wfile.write(csv_bytes)
            return

        if path == "/api/ipd/beds":
            session = self._require_session(
                ("admin", "doctor", "nurse", "receptionist", "billing"),
                forbidden_msg="Hospital staff access required for IPD wards",
            )
            if not session:
                return
            doc_scope = session["username"] if session.get("role") == "doctor" else None
            self._send_json(200, self.db.list_ipd_beds(doctor_scope=doc_scope))
            return

        if path == "/api/ipd/admissions":
            session = self._require_session(
                ("admin", "doctor", "nurse", "receptionist", "billing"),
                forbidden_msg="Hospital staff access required for IPD admissions",
            )
            if not session:
                return
            doc_scope = session["username"] if session.get("role") == "doctor" else None
            rows = self.db.list_ipd_admissions(doctor_username=doc_scope)
            self._send_json(200, {"admissions": rows, "count": len(rows)})
            return

        if path == "/api/staff/holidays":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            role = session.get("role")
            if role not in ("doctor", "receptionist", "admin"):
                self._send_json(403, {"error": "Staff access required"})
                return
            doc_scope = session["username"] if role == "doctor" else None
            rows = self.db.list_doctor_holidays(doctor_username=doc_scope)
            self._send_json(200, {"holidays": rows, "count": len(rows)})
            return

        # Printable Official Letterhead Receipt (Admin, Receptionist, or Owning Patient ONLY)
        if path.startswith("/api/receipts/") and path.endswith("/print"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            parts = path.strip("/").split("/")
            if len(parts) != 4:
                self._send_json(400, {"error": "Invalid receipt route"})
                return
            try:
                appt_id = int(parts[2])
            except ValueError:
                self._send_json(400, {"error": "Invalid appointment ID"})
                return
            rec = self.db.get_receipt_detail(appt_id)
            if not rec:
                self._send_json(404, {"error": "Receipt not found"})
                return
            role = session.get("role")
            if role == "patient":
                prof = self.db.get_patient_profile(session["username"])
                if not prof or (rec.get("patient_code") != prof["patient_code"] and rec.get("mobile") != prof["mobile"]):
                    self._send_json(403, {"error": "Access denied to this receipt"})
                    return
            elif role not in ("admin", "receptionist", "billing"):
                self._send_json(403, {"error": "Access denied"})
                return
            body_html = f"""
              <h2 style="margin-top:0;color:#0d9488;">Payment &amp; Appointment Receipt</h2>
              <p><strong>Receipt No:</strong> {html.escape(str(rec.get('receipt_number') or 'PENDING'))}<br/>
              <strong>Appointment No:</strong> {html.escape(str(rec['appointment_number']))} ({html.escape(str(rec['appointment_date']))} {html.escape(str(rec.get('slot_time') or ''))})<br/>
              <strong>Patient:</strong> {html.escape(str(rec['first_name']))} {html.escape(str(rec['last_name']))} · Mobile: {html.escape(str(rec['mobile']))}<br/>
              <strong>Department / Doctor:</strong> {html.escape(str(rec['department']))}<br/>
              <strong>Consultation Fee:</strong> ₹{int(rec.get('amount_inr') or 0)}<br/>
              <strong>Payment Status:</strong> {html.escape(str(rec.get('payment_status') or 'PENDING'))} ({html.escape(str(rec.get('method') or 'pay_at_hospital'))})</p>
            """
            page = render_letterhead_html(f"Receipt {rec.get('receipt_number') or rec['appointment_number']}", body_html)
            self._send_print_html(page)
            return

        # Printable Official Letterhead Prescription (Admin, Authoring Doctor, or Owning Patient ONLY)
        if path.startswith("/api/prescriptions/") and path.endswith("/print"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            parts = path.strip("/").split("/")
            if len(parts) != 4:
                self._send_json(400, {"error": "Invalid prescription route"})
                return
            try:
                rx_id = int(parts[2])
            except ValueError:
                self._send_json(400, {"error": "Invalid prescription ID"})
                return
            rx = self.db.get_prescription_detail(rx_id)
            if not rx:
                self._send_json(404, {"error": "Prescription not found"})
                return
            role = session.get("role")
            if role == "doctor" and rx["doctor_username"] != session["username"]:
                self._send_json(403, {"error": "Access denied to another doctor's prescription"})
                return
            elif role == "patient":
                prof = self.db.get_patient_profile(session["username"])
                if not prof or (rx.get("patient_code") != prof["patient_code"] and rx.get("mobile") != prof["mobile"]):
                    self._send_json(403, {"error": "Access denied to this prescription"})
                    return
            elif role not in ("admin", "doctor", "patient"):
                self._send_json(403, {"error": "Access denied"})
                return
            body_html = f"""
              <h2 style="margin-top:0;color:#0d9488;">Digital Prescription (Rx)</h2>
              <p><strong>Appointment No:</strong> {html.escape(str(rx['appointment_number']))} · Date: {html.escape(str(rx['appointment_date']))}<br/>
              <strong>Patient:</strong> {html.escape(str(rx['first_name']))} {html.escape(str(rx['last_name']))} · Mobile: {html.escape(str(rx['mobile']))}<br/>
              <strong>Department / Doctor:</strong> {html.escape(str(rx['department']))}</p>
              <hr/>
              <p><strong>Diagnosis:</strong> {rx['diagnosis']}</p>
              <p><strong>Rx / Medicines:</strong> {rx['medicines_text']}</p>
              <p><strong>Advice:</strong> {rx['advice'] or 'Follow up as needed'}</p>
            """
            page = render_letterhead_html(f"Prescription {rx['appointment_number']}", body_html)
            self._send_print_html(page)
            return

        if path == "/api/admin/metrics":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_METRICS_ACCESS", self._client_ip(), 403)
                self._send_json(403, {"error": "Admin privileges required"})
                return
            snap = self.server.metrics.snapshot()  # type: ignore[attr-defined]
            snap["background_jobs"] = self.db.get_job_stats()
            self._send_json(200, {"metrics": snap})
            return

        if path == "/api/admin/overview":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_ADMIN_OVERVIEW", self._client_ip(), 403)
                self._send_json(403, {"error": "Admin privileges required"})
                return
            self._send_json(200, {"overview": self.db.get_admin_overview()})
            return

        if path in ("/admin", "/admin.html"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Admin authentication required to access /admin"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_ADMIN_PAGE_ACCESS", self._client_ip(), 403)
                self._send_json(403, {"error": "Forbidden: Only Hospital Administrators can access /admin"})
                return
            self._serve_static("admin.html", no_store=True)
            return

        if path == "/api/admin/users":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_ADMIN_USERS_LIST", self._client_ip(), 403)
                self._send_json(403, {"error": "Admin privileges required"})
                return
            users = self.db.list_staff_users()
            self._send_json(200, {"staff_users": users, "count": len(users)})
            return

        if path == "/api/admin/audit":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_ADMIN_ACCESS", self._client_ip(), 403)
                self._send_json(403, {"error": "Admin privileges required"})
                return
            logs = self.db.list_audit_logs(50)
            self._send_json(
                200,
                {
                    "audit_logs": logs,
                    "total_appointments": self.db.count_appointments(),
                },
            )
            return

        if path == "/api/admin/privacy-requests":
            session = self._require_session(("admin",), forbidden_msg="Admin privileges required")
            if not session:
                return
            reqs = self.db.list_privacy_requests()
            self._send_json(200, {"privacy_requests": reqs, "count": len(reqs)})
            return

        if path == "/api/admin/preflight":
            session = self._require_session(("admin",), forbidden_msg="Admin privileges required")
            if not session:
                return
            self._send_json(200, {"preflight": run_preflight(self.cfg, self.db)})
            return

        if path == "/robots.txt":
            txt = b"User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /staff\nDisallow: /patient\nDisallow: /api/\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(txt)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self._apply_security_headers(is_api=False)
            self.end_headers()
            self.wfile.write(txt)
            return

        if path == "/manifest.json":
            mf_path = os.path.realpath(os.path.join(PUBLIC_DIR, "manifest.json"))
            if not mf_path.startswith(os.path.realpath(PUBLIC_DIR) + os.sep) or not os.path.isfile(mf_path):
                self._send_json(404, {"error": "Not found"})
                return
            with open(mf_path, "rb") as fh:
                mf_bytes = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
            self.send_header("Content-Length", str(len(mf_bytes)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self._apply_security_headers(is_api=False)
            self.end_headers()
            self.wfile.write(mf_bytes)
            return

        if path == "/favicon.ico":
            icon = (
                b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
                b'<rect width="64" height="64" rx="16" fill="#00768A"/>'
                b'<path d="M27 14h10v13h13v10H37v13H27V37H14V27h13z" fill="#fff"/>'
                b"</svg>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(icon)))
            self.send_header("Cache-Control", "public, max-age=604800")
            self._apply_security_headers(is_api=False)
            self.end_headers()
            self.wfile.write(icon)
            return

        if path == "/sitemap.xml":
            loc = f"{self.cfg.public_base_url}/" if self.cfg.public_base_url.startswith(("http://", "https://")) else "/"
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f"<url><loc>{html.escape(loc)}</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>"
                "</urlset>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(xml)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self._apply_security_headers(is_api=False)
            self.end_headers()
            self.wfile.write(xml)
            return

        if path in ("/staff", "/staff.html"):
            self._serve_static("staff.html", no_store=True)
            return

        if path in ("/patient", "/patient.html"):
            self.send_response(302)
            self.send_header("Location", "/#appointment-hub")
            self.send_header("Cache-Control", "no-store, private")
            self._apply_security_headers(is_api=False)
            self.end_headers()
            return

        if path.startswith("/assets/"):
            asset_name = path[len("/assets/"):]
            if asset_name not in ASSET_ALLOWLIST:
                self._send_json(404, {"error": "Not found"})
                return
            mime_type, compressible = ASSET_ALLOWLIST[asset_name]
            assets_root = os.path.realpath(os.path.join(PUBLIC_DIR, "assets"))
            target = os.path.realpath(os.path.join(assets_root, asset_name))
            if not target.startswith(assets_root + os.sep) or not os.path.isfile(target):
                self._send_json(404, {"error": "Not found"})
                return
            raw_data, gz_data, etag = _load_cached_static(
                target, compressible=compressible, min_gzip_bytes=512, compresslevel=6
            )
            if self.headers.get("If-None-Match", "").strip() == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "public, max-age=31536000, immutable")
                self._apply_security_headers(is_api=False)
                self.end_headers()
                return
            use_gzip = compressible and "gzip" in self.headers.get("Accept-Encoding", "").lower() and gz_data is not None
            payload_bytes = gz_data if use_gzip else raw_data
            self.send_response(200)
            self.send_header("Content-Type", mime_type)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=31536000, immutable")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(payload_bytes)))
            self._apply_security_headers(is_api=False)
            self.end_headers()
            self.wfile.write(payload_bytes)
            return

        if path == "/" or path == "/index.html":
            self._serve_static("index.html")
            return

        if not path.startswith("/api/") and "text/html" in self.headers.get("Accept", "").lower():
            public_root = os.path.realpath(PUBLIC_DIR)
            not_found_path = os.path.realpath(os.path.join(public_root, "404.html"))
            if not_found_path.startswith(public_root + os.sep) and os.path.isfile(not_found_path):
                raw_nf, gz_nf, _ = _load_cached_static(
                    not_found_path, compressible=True, min_gzip_bytes=1024, compresslevel=5
                )
                use_gzip = "gzip" in self.headers.get("Accept-Encoding", "").lower() and gz_nf is not None
                nf_bytes = gz_nf if use_gzip else raw_nf
                self.send_response(404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                if use_gzip:
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Vary", "Accept-Encoding")
                self.send_header("Content-Length", str(len(nf_bytes)))
                self.send_header("Cache-Control", "no-store, private")
                self._apply_security_headers(is_api=False)
                self.end_headers()
                self.wfile.write(nf_bytes)
                return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._guard_request(path):
            return

        if path == "/api/patients/register":
            if not self._check_rate_limit("login", self.cfg.rate_limit_login, 60.0):
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            raw_first = str(body.get("first_name", "")).strip()
            raw_last = str(body.get("last_name", "")).strip()
            raw_mobile = normalize_indian_mobile(str(body.get("mobile", "")))
            raw_pass = str(body.get("password", ""))
            if not NAME_RE.match(raw_first) or not NAME_RE.match(raw_last):
                self._send_json(400, {"error": "Please enter valid first and last names (letters only, 2-60 chars)."})
                return
            if not MOBILE_RE.match(raw_mobile):
                self._send_json(400, {"error": "Please enter a valid 10-digit Indian mobile number."})
                return
            pw_err = _validate_password_strength(raw_pass, "Password")
            if pw_err:
                self._send_json(400, {"error": pw_err})
                return
            created = self.db.register_patient(
                first_name=sanitize_text(raw_first, 60),
                last_name=sanitize_text(raw_last, 60),
                mobile=raw_mobile,
                password=raw_pass,
                email=sanitize_text(str(body.get("email", "")), 120),
                gender=sanitize_text(str(body.get("gender", "")), 20),
                blood_group=sanitize_text(str(body.get("blood_group", "")), 10),
                address=sanitize_text(str(body.get("address", "")), 200),
                emergency_contact_name=sanitize_text(str(body.get("emergency_contact_name", "")), 80),
                emergency_contact_phone=sanitize_text(str(body.get("emergency_contact_phone", "")), 20),
            )
            if not created:
                self._send_json(409, {"error": "An account with this mobile number already exists."})
                return
            self.db.log_audit(created["username"], f"PATIENT_REGISTER:{created['patient_code']}", self._client_ip(), 201)
            self._send_json(201, {"message": "Patient registered", "patient": created})
            return

        if path == "/api/auth/login":
            if not self._check_rate_limit("login", self.cfg.rate_limit_login, 60.0):
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            username = str(body.get("username", "")).strip().lower()
            password = str(body.get("password", ""))
            now_m = time.monotonic()
            if self.server._login_failures.is_locked(username, now_m):  # type: ignore[attr-defined]
                self.db.log_audit(username or "anonymous", "ACCOUNT_LOCKED_BRUTEFORCE", self._client_ip(), 429)
                self._send_json(
                    429,
                    {"error": "Account temporarily locked due to too many failed login attempts. Try again in 5 minutes."},
                    extra_headers={"Retry-After": "300"},
                )
                return
            user = self.db.get_user_by_username(username)
            if (
                not user
                or not verify_password(password, user["password_hash"])
                or str(user.get("role", "")).lower() in ("pharmacist", "lab_tech")
                or int(user.get("active", 1)) == 0
            ):
                self.server._login_failures.record(username, now_m)  # type: ignore[attr-defined]
                self.db.log_audit(username or "anonymous", "LOGIN_FAILED", self._client_ip(), 401)
                self._send_json(401, {"error": "Invalid username or password"})
                return
            if int(user.get("totp_enabled", 0)) == 1:
                totp_code = str(body.get("totp_code", "")).strip()
                if not totp_code:
                    self.db.log_audit(username, "LOGIN_MFA_REQUIRED", self._client_ip(), 401)
                    self._send_json(
                        401,
                        {"error": "Two-factor authenticator code required.", "mfa_required": True},
                    )
                    return
                if not self.db.consume_totp_login_step(username, totp_code):
                    self.server._login_failures.record(username, now_m)  # type: ignore[attr-defined]
                    self.db.log_audit(username, "LOGIN_MFA_FAILED", self._client_ip(), 401)
                    self._send_json(
                        401,
                        {"error": "Invalid or already used authenticator code.", "mfa_required": True},
                    )
                    return
            self.server._login_failures.clear(username)  # type: ignore[attr-defined]
            prev_cookie = self.headers.get("Cookie", "")
            if prev_cookie:
                prev_jar = cookies.SimpleCookie()
                try:
                    prev_jar.load(prev_cookie)
                    if "rmp_session" in prev_jar:
                        self.signer.revoke(prev_jar["rmp_session"].value)
                except Exception:
                    pass
            csrf_val, set_cookie = self._mint_session_cookie(
                user["username"],
                user["full_name"],
                user["role"],
                int(user.get("session_epoch", 1)),
            )
            self.db.log_audit(user["username"], "LOGIN_SUCCESS", self._client_ip(), 200)
            self._send_json(
                200,
                {
                    "message": "Authenticated",
                    "user": {
                        "username": user["username"],
                        "full_name": user["full_name"],
                        "role": user["role"],
                        "totp_enabled": bool(user.get("totp_enabled", 0)),
                    },
                    "csrf_token": csrf_val,
                },
                extra_headers={"Set-Cookie": set_cookie},
            )
            return

        if path == "/api/auth/logout":
            raw_cookie = self.headers.get("Cookie", "")
            session_token: Optional[str] = None
            if raw_cookie:
                jar = cookies.SimpleCookie()
                try:
                    jar.load(raw_cookie)
                    if "rmp_session" in jar and jar["rmp_session"].value:
                        session_token = jar["rmp_session"].value
                except Exception:
                    session_token = None
            if session_token is not None:
                rev_status = self.signer.revoke_with_status(session_token)
                if rev_status in ("capacity_exhausted", "store_error"):
                    audit_tag = "LOGOUT_REVOCATION_CAPACITY" if rev_status == "capacity_exhausted" else "LOGOUT_REVOCATION_UNAVAILABLE"
                    self.db.log_audit("auth", audit_tag, self._client_ip(), 503)
                    self._send_json(
                        503,
                        {"error": "Session revocation store is unavailable or at capacity. Please retry logout shortly."},
                        extra_headers={"Retry-After": "60"},
                    )
                    return
                if rev_status == "invalid":
                    self.db.log_audit("auth", "LOGOUT_INVALID_TOKEN", self._client_ip(), 400)
                    self._send_json(400, {"error": "Invalid session token."})
                    return
            clear_cookie = "rmp_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            if self.cfg.secure_cookies:
                clear_cookie += "; Secure"
            self._send_json(
                200,
                {"message": "Logged out"},
                extra_headers={"Set-Cookie": clear_cookie},
            )
            return

        if path == "/api/appointments/check":
            if not self._check_rate_limit("appt_check", 15, 60.0):
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            raw_appt_no = str(body.get("appointment_number", "")).strip().upper()
            raw_mobile = normalize_indian_mobile(str(body.get("mobile", "")))
            if not re.fullmatch(r"[A-Z0-9-]{3,32}", raw_appt_no):
                self._send_json(400, {"error": "Please enter a valid Appointment Number (e.g. APT-20261128-001)."})
                return
            if not MOBILE_RE.match(raw_mobile):
                self._send_json(400, {"error": "Please enter the exact 10-digit registered mobile number."})
                return
            target_bucket = f"appt_target:{hashlib.sha256(raw_appt_no.encode('utf-8')).hexdigest()[:16]}"
            if not self._check_rate_limit(target_bucket, 12, 60.0):
                return
            found = self.db.lookup_appointment_status(raw_appt_no, raw_mobile)
            if not found:
                self.db.log_audit("public", "PUBLIC_APPT_CHECK:NOT_FOUND", self._client_ip(), 404)
                self._send_json(
                    404,
                    {"error": "No appointment found matching that Appointment Number and Mobile Number."},
                )
                return
            self.db.log_audit("public", f"PUBLIC_APPT_CHECK:FOUND:{found['appointment_number']}", self._client_ip(), 200)
            self._send_json(200, {"found": True, "appointment": found})
            return

        if path == "/api/appointments":
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return

            if str(body.get("website_url", "") or "").strip():
                self.db.log_audit("public", "BOT_HONEYPOT_TRIGGERED", self._client_ip(), 400)
                self._send_json(400, {"error": "Invalid booking submission."})
                return

            idem_raw = (self.headers.get("Idempotency-Key") or str(body.get("idempotency_key", ""))).strip()
            idem_cache_key = ""
            if idem_raw and re.fullmatch(r"[A-Za-z0-9._-]{8,80}", idem_raw):
                idem_cache_key = f"book:{self._client_ip()}:{idem_raw}"
                cached_booking = self.server.idempotency_cache.get(idem_cache_key)  # type: ignore[attr-defined]
                if cached_booking is not None:
                    self._send_json(200, cached_booking, extra_headers={"X-Idempotent-Replay": "true"})
                    return

            if not self._check_rate_limit("booking", self.cfg.rate_limit_booking, 60.0):
                return

            raw_first = str(body.get("first_name", "")).strip()
            raw_last = str(body.get("last_name", "")).strip()
            raw_mobile = normalize_indian_mobile(str(body.get("mobile", "")))
            department = str(body.get("department", "")).strip()
            raw_msg = str(body.get("message", ""))
            raw_date = str(body.get("appointment_date", "")).strip() or ist_today()

            if not NAME_RE.match(raw_first) or not NAME_RE.match(raw_last):
                self._send_json(400, {"error": "Please enter valid first and last names (letters only, 2-60 chars)."})
                return
            if not MOBILE_RE.match(raw_mobile):
                self._send_json(400, {"error": "Please enter a valid 10-digit Indian mobile number."})
                return
            if department not in DEPARTMENT_TO_DOCTOR:
                self._send_json(400, {"error": "Invalid department selected."})
                return
            valid_date = validate_date_str(raw_date)
            if not valid_date:
                self._send_json(400, {"error": "Please choose a valid appointment date (YYYY-MM-DD)."})
                return

            first_name = sanitize_text(raw_first, 60)
            last_name = sanitize_text(raw_last, 60)
            message = sanitize_text(raw_msg, 300)
            doctor_username = DEPARTMENT_TO_DOCTOR[department]

            session = self._get_session()
            linked_patient_code = None
            if session and session.get("role") == "patient":
                prof = self.db.get_patient_profile(session["username"])
                if prof:
                    linked_patient_code = prof["patient_code"]
            payment_method = str(body.get("payment_method", "pay_at_hospital")).strip().lower()
            if payment_method not in ("pay_at_hospital", "online_razorpay"):
                self._send_json(400, {"error": "Invalid payment_method (choose pay_at_hospital or online_razorpay)."})
                return
            raw_ctype = str(body.get("consultation_type", "in_person")).strip().lower()
            if raw_ctype not in ("in_person", "video_call"):
                self._send_json(400, {"error": "Invalid consultation_type (choose in_person or video_call)."})
                return
            if raw_ctype == "video_call" and payment_method != "online_razorpay":
                self._send_json(400, {"error": "Video Call consultations require mandatory online_razorpay payment."})
                return
            raw_slot = str(body.get("slot_time", "")).strip()
            whatsapp_opt_in = bool(body.get("whatsapp_opt_in", False))
            if raw_slot and not TIME_RE.match(raw_slot):
                self._send_json(400, {"error": "Invalid time slot format (expected HH:MM)."})
                return
            try:
                record = self.db.create_appointment(
                    first_name=first_name,
                    last_name=last_name,
                    mobile=raw_mobile,
                    department=department,
                    doctor_username=doctor_username,
                    message=message,
                    appointment_date=valid_date,
                    patient_code=linked_patient_code,
                    slot_time=raw_slot,
                    whatsapp_opt_in=whatsapp_opt_in,
                    consultation_type=raw_ctype,
                    queue_confirmation_outbox=True,
                    max_attempts=self.cfg.job_max_attempts,
                )
            except SlotConflictError as exc:
                self._send_json(409, {"error": str(exc)})
                return
            except SlotUnavailableError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            fee_inr = self.db.get_doctor_fee_inr(doctor_username)
            rzp_order_id = (
                self._create_razorpay_order(fee_inr, record["appointment_number"])
                if payment_method == "online_razorpay"
                else None
            )
            payment_rec = self.db.create_payment_record(
                appointment_id=int(record["id"]),
                appointment_number=record["appointment_number"],
                doctor_username=doctor_username,
                method=payment_method,
                provider_order_id=rzp_order_id,
            )

            outbox = record.pop("_outbox_notifications", {})
            sms_record = outbox.get("sms") or {}
            wa_record = outbox.get("whatsapp")
            self.db.log_audit(
                "public",
                f"BOOK_APPOINTMENT:{record['appointment_number']}",
                self._client_ip(),
                201,
            )
            self.server.wake_job_worker()  # type: ignore[attr-defined]
            booking_response = {
                "message": "Appointment confirmed & confirmation SMS queued",
                "appointment": {
                    "id": record["id"],
                    "appointment_number": record["appointment_number"],
                    "reference_code": record["reference_code"],
                    "appointment_date": record["appointment_date"],
                    "slot_time": record["slot_time"],
                    "department": record["department"],
                    "status": record["status"],
                    "consultation_type": record.get("consultation_type", "in_person"),
                    "qr_token": record["qr_token"],
                    "whatsapp_opt_in": record.get("whatsapp_opt_in", False),
                    "message": record["message"],
                },
                "payment": payment_rec,
                "confirmation_sms": {
                    "to": raw_mobile,
                    "status": sms_record.get("delivery_status", "queued"),
                    "text": sms_record.get("body", ""),
                },
            }
            if wa_record:
                booking_response["confirmation_whatsapp"] = {
                    "to": raw_mobile,
                    "channel": "whatsapp",
                    "status": wa_record["delivery_status"],
                }
            if idem_cache_key:
                self.server.idempotency_cache.set(idem_cache_key, booking_response)  # type: ignore[attr-defined]
            self._send_json(201, booking_response)
            return

        # Doctor / Admin Teleconsultation Video Room Controls (PAID + owning doctor required)
        if path.startswith("/api/doctor/video/") and (path.endswith("/start") or path.endswith("/end")):
            session = self._require_session(
                ("doctor", "admin"),
                check_csrf=True,
                forbidden_msg="Doctor or Admin role required for video consultations",
            )
            if not session:
                return
            parts = path.strip("/").split("/")
            if len(parts) != 5 or not parts[3].isdigit():
                self._send_json(400, {"error": "Invalid video route"})
                return
            appt_id = int(parts[3])
            activate = parts[4] == "start"
            res_vid, verr = self.db.set_video_room_active(
                appointment_id=appt_id,
                active=activate,
                doctor_username=session["username"],
                is_admin=(session.get("role") == "admin"),
            )
            if verr == "FORBIDDEN":
                self.db.log_audit(session["username"], f"CROSS_DOC_VIDEO_BLOCKED:{appt_id}", self._client_ip(), 403)
                self._send_json(403, {"error": "You can only control video rooms for your own patients."})
                return
            if verr or not res_vid:
                self._send_json(400, {"error": verr or "Cannot update video room"})
                return
            self.db.log_audit(
                session["username"],
                f"VIDEO_ROOM_{'STARTED' if activate else 'ENDED'}:{res_vid['appointment_number']}",
                self._client_ip(),
                200,
            )
            self._send_json(200, {"message": "Video consultation started" if activate else "Video consultation ended", "video": res_vid})
            return

        # Doctor / Staff sends notification to a specific patient (strict ownership + CSRF + rate limit)
        # Option B: Online Payment Verification (HMAC-SHA256 signature verified server-side)
        if path == "/api/payments/online/verify":
            if not self._check_rate_limit("booking", self.cfg.rate_limit_booking, 60.0):
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            order_id = str(body.get("order_id") or body.get("razorpay_order_id") or "").strip()
            payment_id = str(body.get("payment_id") or body.get("razorpay_payment_id") or "").strip()
            signature = str(body.get("signature") or body.get("razorpay_signature") or "").strip()
            if not order_id or not payment_id or not signature:
                self._send_json(400, {"error": "order_id, payment_id, and signature are required."})
                return
            expected = hmac.new(
                self.cfg.razorpay_key_secret.encode("utf-8"),
                f"{order_id}|{payment_id}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(expected, signature):
                self.db.log_audit("public", f"PAYMENT_SIGNATURE_FAILED:{order_id}", self._client_ip(), 400)
                self._send_json(400, {"error": "Payment signature verification failed."})
                return
            paid = self.db.mark_payment_paid(
                provider_order_id=order_id,
                provider_payment_id=payment_id,
                collected_by="razorpay_verified",
            )
            if not paid:
                self._send_json(404, {"error": "Payment order not found."})
                return
            self.db.log_audit("public", f"PAYMENT_VERIFIED:{paid['receipt_number']}", self._client_ip(), 200)
            self._send_json(200, {"message": "Payment verified", "payment": paid})
            return

        # Razorpay Webhook with HMAC verification & duplicate event replay protection
        if path == "/api/payments/webhook":
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length > MAX_BODY_BYTES:
                self._drain_oversized_body(length)
                self._send_json(413, {"error": PAYLOAD_TOO_LARGE_ERR})
                return
            if length <= 0:
                self._send_json(400, {"error": "Payload size out of bounds"})
                return
            raw_bytes = self.rfile.read(length)
            self._body_consumed = True
            sig_hdr = self.headers.get("X-Razorpay-Signature", "").strip()
            expected_wh = hmac.new(
                self.cfg.razorpay_webhook_secret.encode("utf-8"),
                raw_bytes,
                hashlib.sha256,
            ).hexdigest()
            if not sig_hdr or not hmac.compare_digest(expected_wh, sig_hdr):
                self._send_json(400, {"error": "Invalid webhook signature"})
                return
            try:
                wh = json.loads(raw_bytes.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "Malformed webhook JSON"})
                return
            pay_entity = ((wh.get("payload") or {}).get("payment") or {}).get("entity") or {}
            wh_event = str(wh.get("event") or "").strip().lower()
            event_id = str(self.headers.get("X-Razorpay-Event-Id") or wh.get("event_id") or "").strip()
            order_id = str(pay_entity.get("order_id") or wh.get("order_id") or "").strip()
            payment_id = str(pay_entity.get("id") or wh.get("payment_id") or "").strip()
            if not event_id or not order_id:
                self._send_json(400, {"error": "Missing event_id or order_id"})
                return
            is_new = self.db.record_webhook_event(event_id, order_id)
            if not is_new:
                self._send_json(200, {"message": "Duplicate webhook ignored", "duplicate": True})
                return
            if "failed" in wh_event:
                self.db.log_audit("public", f"WEBHOOK_PAYMENT_FAILED:{order_id}", self._client_ip(), 200)
                self._send_json(200, {"message": "Payment failure recorded", "duplicate": False, "paid": False, "payment": None})
                return
            paid = self.db.mark_payment_paid(
                provider_order_id=order_id,
                provider_payment_id=payment_id or f"wh_{event_id}",
                collected_by="razorpay_webhook",
            )
            self._send_json(200, {"message": "Webhook processed", "duplicate": False, "paid": bool(paid), "payment": paid})
            return

        # Option A: Receptionist/Admin collects Pay-at-Hospital payment
        if path.startswith("/api/staff/payments/") and path.endswith("/collect"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") not in ("admin", "receptionist", "billing"):
                self.db.log_audit(session["username"], "UNAUTHORIZED_PAYMENT_COLLECT", self._client_ip(), 403)
                self._send_json(403, {"error": "Only receptionists or admins can collect payments"})
                return
            parts = path.strip("/").split("/")
            if len(parts) != 5:
                self._send_json(400, {"error": "Invalid payment route"})
                return
            try:
                appt_id = int(parts[3])
            except ValueError:
                self._send_json(400, {"error": "Invalid appointment ID"})
                return
            paid = self.db.mark_payment_paid(appointment_id=appt_id, collected_by=session["username"])
            if not paid:
                self._send_json(404, {"error": "Payment record not found"})
                return
            self.db.log_audit(session["username"], f"PAYMENT_COLLECTED:{paid['receipt_number']}", self._client_ip(), 200)
            self._send_json(200, {"message": "Payment collected", "payment": paid})
            return

        # Reception QR Code Scan & Queue Token Check-In (opaque non-sensitive token)
        if path == "/api/staff/checkin/scan":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") not in ("admin", "receptionist"):
                self._send_json(403, {"error": "Only receptionists or admins can perform QR check-in"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            qr_token = str(body.get("qr_token", "")).strip()
            if not qr_token.startswith("QR-"):
                self._send_json(400, {"error": "Invalid QR token format"})
                return
            checked = self.db.checkin_by_qr_token(qr_token)
            if not checked:
                self._send_json(404, {"error": "Appointment QR token not found"})
                return
            self.db.log_audit(session["username"], f"QR_CHECKIN:{checked['appointment_number']}:{checked['queue_token']}", self._client_ip(), 200)
            self._send_json(200, {"message": "Patient checked in", "checkin": checked})
            return

        # Patient Cancel & Reschedule Appointment (releases/locks slot atomically)
        if path.startswith("/api/patient/appointments/") and (path.endswith("/cancel") or path.endswith("/reschedule")):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            parts = path.strip("/").split("/")
            if len(parts) != 5:
                self._send_json(400, {"error": "Invalid patient appointment route"})
                return
            try:
                appt_id = int(parts[3])
            except ValueError:
                self._send_json(400, {"error": "Invalid appointment ID"})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            action = parts[4]
            if action == "cancel":
                ok = self.db.cancel_patient_appointment(appt_id, prof["patient_code"], prof["mobile"])
                if not ok:
                    self._send_json(403, {"error": "Appointment not found, already completed, or not yours"})
                    return
                self.db.log_audit(session["username"], f"PATIENT_CANCEL:{appt_id}", self._client_ip(), 200)
                self._send_json(200, {"message": "Appointment cancelled and time slot released", "id": appt_id})
                return
            else:
                body, err = self._read_json_body()
                if err or body is None:
                    self._send_body_error(err)
                    return
                new_date = validate_date_str(str(body.get("appointment_date", "")).strip())
                new_slot = str(body.get("slot_time", "")).strip()
                if not new_date or not TIME_RE.match(new_slot):
                    self._send_json(400, {"error": "Valid appointment_date (YYYY-MM-DD) and slot_time (HH:MM) required."})
                    return
                try:
                    updated = self.db.reschedule_patient_appointment(
                        appt_id, prof["patient_code"], prof["mobile"], new_date, new_slot
                    )
                except SlotConflictError as exc:
                    self._send_json(409, {"error": str(exc)})
                    return
                except SlotUnavailableError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                if not updated:
                    self._send_json(403, {"error": "Appointment not found or cannot be rescheduled"})
                    return
                self.db.log_audit(session["username"], f"PATIENT_RESCHEDULE:{appt_id}:{new_date}:{new_slot}", self._client_ip(), 200)
                self._send_json(200, {"message": "Appointment rescheduled", "appointment": updated})
                return

        # Doctor-only Digital Prescription & Diagnosis (Receptionist strictly blocked -> 403!)
        if path == "/api/doctor/prescriptions":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") != "doctor":
                self.db.log_audit(session["username"], "UNAUTHORIZED_DIAGNOSIS_WRITE", self._client_ip(), 403)
                self._send_json(403, {"error": "Only the assigned doctor can author diagnoses and prescriptions"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            try:
                appt_id = int(body.get("appointment_id", 0))
            except ValueError:
                self._send_json(400, {"error": "Valid appointment_id required"})
                return
            diagnosis = sanitize_text(str(body.get("diagnosis", "")), 300)
            medicines = sanitize_text(str(body.get("medicines_text", "")), 500)
            advice = sanitize_text(str(body.get("advice", "")), 300)
            follow_up = str(body.get("follow_up_date", "")).strip()
            if not diagnosis or not medicines:
                self._send_json(400, {"error": "Diagnosis and medicines_text are required."})
                return
            rx = self.db.create_prescription(appt_id, session["username"], diagnosis, medicines, advice, follow_up)
            if not rx:
                self._send_json(403, {"error": "Appointment not found or not assigned to you"})
                return
            self.db.log_audit(session["username"], f"CREATE_PRESCRIPTION:{appt_id}", self._client_ip(), 201)
            self._send_json(201, {"message": "Prescription saved", "prescription": rx})
            return

        # Unified Billing Invoice Generation (Receptionist/Admin)
        if path == "/api/billing/invoices":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") not in ("billing", "receptionist", "admin"):
                self._send_json(403, {"error": "Billing, Receptionist, or Admin access required"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            try:
                appt_id = int(body.get("appointment_id", 0))
                pharmacy_inr = int(body.get("pharmacy_inr", 0))
            except (ValueError, TypeError):
                self._send_json(400, {"error": "Invalid appointment_id or pharmacy_inr"})
                return
            if appt_id <= 0 or pharmacy_inr < 0 or pharmacy_inr > 500000:
                self._send_json(400, {"error": "appointment_id must be positive and pharmacy_inr must be between 0 and 500000."})
                return
            inv = self.db.generate_unified_invoice(appt_id, pharmacy_inr=pharmacy_inr)
            if not inv:
                self._send_json(404, {"error": "Appointment not found"})
                return
            self.db.log_audit(session["username"], f"INVOICE_CREATED:{inv['invoice_number']}", self._client_ip(), 201)
            self._send_json(201, {"message": "Invoice generated", "invoice": inv})
            return

        # DPDP Patient Consent Grant / Withdrawal (Patient-only + CSRF)
        if path == "/api/patient/consent":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            purpose = sanitize_text(str(body.get("purpose", "")), 80)
            granted = bool(body.get("granted", False))
            if not purpose:
                self._send_json(400, {"error": "Consent purpose is required."})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            rec = self.db.set_patient_consent(prof["patient_code"], purpose, granted)
            self.db.log_audit(prof["patient_code"], f"CONSENT:{'GRANT' if granted else 'WITHDRAW'}:{purpose}", self._client_ip(), 200)
            self._send_json(200, {"message": "Consent preference saved", "consent": rec})
            return

        # DPDP Patient Data Access / Correction / Erasure Request (Patient-only + CSRF)
        if path == "/api/patient/privacy-requests":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            req_type = str(body.get("request_type", "")).strip().lower()
            details = sanitize_text(str(body.get("details", "")), 400)
            if req_type not in ("access", "correction", "erasure", "consent_withdrawal"):
                self._send_json(400, {"error": "Invalid request_type (access, correction, erasure, consent_withdrawal)."})
                return
            prof = self.db.get_patient_profile(session["username"])
            if not prof:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            rec = self.db.create_privacy_request(prof["patient_code"], req_type, details)
            self.db.log_audit(prof["patient_code"], f"PRIVACY_REQUEST:{rec['request_code']}:{req_type}", self._client_ip(), 201)
            self._send_json(201, {"message": "Privacy request recorded", "privacy_request": rec})
            return

        # Refund Workflow (Strictly Billing Officer or Admin + CSRF; blocks double-refunds with 409)
        if path == "/api/billing/refunds":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") not in ("billing", "admin"):
                self.db.log_audit(session["username"], "UNAUTHORIZED_REFUND_ATTEMPT", self._client_ip(), 403)
                self._send_json(403, {"error": "Only Billing Officers or Administrators can process refunds"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            try:
                appt_id = int(body.get("appointment_id", 0))
            except ValueError:
                self._send_json(400, {"error": "Valid appointment_id required"})
                return
            reason = sanitize_text(str(body.get("reason", "")), 200)
            if not reason:
                self._send_json(400, {"error": "Refund reason is required."})
                return
            rec, r_err = self.db.process_refund(appt_id, reason, session["username"])
            if r_err == "not_found":
                self._send_json(404, {"error": "Payment record not found"})
                return
            if r_err == "already_refunded":
                self._send_json(409, {"error": "Payment has already been refunded"})
                return
            if r_err == "not_paid":
                self._send_json(400, {"error": "Only PAID payments can be refunded"})
                return
            self.db.log_audit(session["username"], f"REFUND_PROCESSED:{rec['refund_code']}", self._client_ip(), 201)
            self._send_json(201, {"message": "Refund processed", "refund": rec})
            return

        # Authenticated Self-Service Password Change (Any Active Role + CSRF)
        if path == "/api/auth/change-password":
            if not self._check_rate_limit("login", self.cfg.rate_limit_login, 60.0):
                return
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            cur_pw = str(body.get("current_password", ""))
            new_pw = str(body.get("new_password", ""))
            pw_err = _validate_password_strength(new_pw, "New password")
            if not cur_pw or pw_err:
                self._send_json(400, {"error": pw_err or "Current password and a strong new password are required."})
                return
            if hmac.compare_digest(cur_pw, new_pw):
                self._send_json(400, {"error": "New password must differ from current password."})
                return
            ok, reason = self.db.change_user_password(session["username"], cur_pw, new_pw)
            if not ok:
                code = 401 if reason == "wrong_current" else 404
                self.db.log_audit(session["username"], "PASSWORD_CHANGE_FAILED", self._client_ip(), code)
                self._send_json(code, {"error": "Current password is incorrect." if code == 401 else "Account not found."})
                return
            self.server._login_failures.clear(session["username"])  # type: ignore[attr-defined]
            self.server._otp_failures.clear(session["username"])  # type: ignore[attr-defined]
            auth_state = self.db.get_user_auth_state(session["username"]) or {}
            new_csrf, set_cookie = self._mint_session_cookie(
                session["username"],
                session.get("full_name", session["username"]),
                session["role"],
                int(auth_state.get("session_epoch", 1)),
            )
            self.db.log_audit(session["username"], "PASSWORD_CHANGED", self._client_ip(), 200)
            self._send_json(
                200,
                {"message": "Password changed successfully", "csrf_token": new_csrf},
                extra_headers={"Set-Cookie": set_cookie},
            )
            return

        # Two-Factor Authenticator (RFC 6238 TOTP MFA) Setup / Enable / Disable for Staff & Admin
        if path == "/api/auth/mfa/setup":
            session = self._require_session(
                ("admin", "doctor", "receptionist", "nurse", "billing"),
                check_csrf=True,
                forbidden_msg="Two-factor authenticator setup is reserved for staff and admin accounts",
            )
            if not session:
                return
            cur_auth = self.db.get_user_auth_state(session["username"]) or {}
            if int(cur_auth.get("totp_enabled", 0)) == 1:
                self._send_json(409, {"error": "Two-factor MFA is already enabled. Disable MFA first before regenerating your key."})
                return
            secret_b32 = self.db.begin_totp_setup(session["username"])
            if not secret_b32:
                self._send_json(404, {"error": "Staff account not found or inactive"})
                return
            issuer = "Shri R.M. Patil Hospital"
            label = quote(f"{issuer}:{session['username']}", safe=":")
            otpauth_uri = f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&digits=6&period=30"
            self.db.log_audit(session["username"], "MFA_SETUP_STAGED", self._client_ip(), 200)
            self._send_json(
                200,
                {
                    "secret": secret_b32,
                    "otpauth_uri": otpauth_uri,
                    "issuer": issuer,
                    "instructions": "Add this secret key in Google Authenticator / Authy and confirm with the 6-digit code.",
                },
            )
            return

        if path == "/api/auth/mfa/enable":
            if not self._check_rate_limit("login", self.cfg.rate_limit_login, 60.0):
                return
            session = self._require_session(
                ("admin", "doctor", "receptionist", "nurse", "billing"),
                check_csrf=True,
                forbidden_msg="Two-factor authenticator is reserved for staff and admin accounts",
            )
            if not session:
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            pw = str(body.get("password", ""))
            code = str(body.get("totp_code", "")).strip()
            ok, reason = self.db.enable_totp(session["username"], pw, code)
            if not ok:
                status_c = 401 if reason == "wrong_password" else (404 if reason == "not_found" else 400)
                msg = (
                    "Current password is incorrect."
                    if reason == "wrong_password"
                    else ("Run Setup TOTP first to generate a key." if reason == "no_setup" else "Invalid 6-digit authenticator code.")
                )
                self._send_json(status_c, {"error": msg})
                return
            auth_state = self.db.get_user_auth_state(session["username"]) or {}
            new_csrf, set_cookie = self._mint_session_cookie(
                session["username"],
                session.get("full_name", session["username"]),
                session["role"],
                int(auth_state.get("session_epoch", 1)),
            )
            self.db.log_audit(session["username"], "MFA_ENABLED", self._client_ip(), 200)
            self._send_json(
                200,
                {"message": "Two-factor authenticator enabled cleanly", "totp_enabled": True, "csrf_token": new_csrf},
                extra_headers={"Set-Cookie": set_cookie},
            )
            return

        if path == "/api/auth/mfa/disable":
            if not self._check_rate_limit("login", self.cfg.rate_limit_login, 60.0):
                return
            session = self._require_session(
                ("admin", "doctor", "receptionist", "nurse", "billing"),
                check_csrf=True,
                forbidden_msg="Staff and admin accounts only",
            )
            if not session:
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            pw = str(body.get("password", ""))
            code = str(body.get("totp_code", "")).strip()
            ok, reason = self.db.disable_totp(session["username"], pw, code)
            if not ok:
                status_c = 401 if reason == "wrong_password" else (404 if reason == "not_found" else 400)
                self._send_json(
                    status_c,
                    {"error": "Current password is incorrect." if reason == "wrong_password" else "Valid 6-digit authenticator code required to disable MFA."},
                )
                return
            auth_state = self.db.get_user_auth_state(session["username"]) or {}
            new_csrf, set_cookie = self._mint_session_cookie(
                session["username"],
                session.get("full_name", session["username"]),
                session["role"],
                int(auth_state.get("session_epoch", 1)),
            )
            self.db.log_audit(session["username"], "MFA_DISABLED", self._client_ip(), 200)
            self._send_json(
                200,
                {"message": "Two-factor authenticator disabled", "totp_enabled": False, "csrf_token": new_csrf},
                extra_headers={"Set-Cookie": set_cookie},
            )
            return

        if path == "/api/admin/users/reset-mfa":
            session = self._require_session(("admin",), check_csrf=True, forbidden_msg="Admin privileges required")
            if not session:
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            target_u = str(body.get("username", "")).strip().lower()
            if not target_u:
                self._send_json(400, {"error": "Username is required."})
                return
            ok = self.db.admin_reset_user_mfa(target_u)
            if not ok:
                self._send_json(404, {"error": "Staff account not found"})
                return
            self.db.log_audit(session["username"], f"ADMIN_RESET_MFA:{target_u}", self._client_ip(), 200)
            self._send_json(200, {"message": f"Two-factor MFA cleared for {target_u}"})
            return

        if path == "/api/admin/backup":
            session = self._require_session(("admin",), check_csrf=True, forbidden_msg="Admin privileges required")
            if not session:
                return
            try:
                res = run_backup(db_path=self.cfg.db_path)
            except Exception:
                self.db.log_audit(session["username"], "ADMIN_BACKUP_FAILED", self._client_ip(), 500)
                self._send_json(500, {"error": "Backup failed"})
                return
            self.db.log_audit(session["username"], f"ADMIN_BACKUP_CREATED:{res['sha256'][:12]}", self._client_ip(), 201)
            self._send_json(201, {"message": "Verified WAL backup created", "backup": res})
            return

        if path == "/api/admin/backups/verify":
            session = self._require_session(("admin",), check_csrf=True, forbidden_msg="Admin privileges required")
            if not session:
                return
            raw_cl = self.headers.get("Content-Length", "0").strip()
            if raw_cl and raw_cl != "0":
                body, err = self._read_json_body()
                if err or body is None:
                    self._send_body_error(err)
                    return
            else:
                body = {}
            bk_info = list_backups_status()
            req_name = str(body.get("filename", "") or "").strip()
            if req_name:
                if not re.fullmatch(r"hospital_\d{8}_\d{6}\.db", req_name):
                    self.db.log_audit(session["username"], "ADMIN_BACKUP_VERIFY_INVALID", self._client_ip(), 400)
                    self._send_json(400, {"error": "Invalid backup filename format."})
                    return
                target_name = req_name
            else:
                target_name = bk_info.get("latest_file") or ""
            if not target_name:
                self._send_json(404, {"error": "No SQLite backup file found yet."})
                return
            bk_dir_real = os.path.realpath(bk_info["backup_dir"])
            target_path = os.path.realpath(os.path.join(bk_dir_real, target_name))
            if not target_path.startswith(bk_dir_real + os.sep) or not os.path.isfile(target_path):
                self._send_json(404, {"error": "Requested backup file not found."})
                return
            try:
                ver = verify_backup_file(target_path)
            except Exception:
                self.db.log_audit(session["username"], f"ADMIN_BACKUP_VERIFY_ERROR:{target_name}", self._client_ip(), 500)
                self._send_json(500, {"error": "Backup verification failed"})
                return
            ver_out = {
                "filename": target_name,
                "status": ver["status"],
                "size_bytes": ver["size_bytes"],
                "sha256": ver["sha256"],
                "sha256_verified": ver["sha256_verified"],
                "integrity_check": ver["integrity_check"],
            }
            self.db.log_audit(session["username"], f"ADMIN_BACKUP_VERIFY:{ver['status']}:{target_name}", self._client_ip(), 200)
            self._send_json(200, {"verification": ver_out})
            return

        # Admin-Only Individual Staff Account Creation & Password Assignment
        if path == "/api/admin/users":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_ADMIN_USER_CREATE", self._client_ip(), 403)
                self._send_json(403, {"error": "Admin privileges required"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            uname = str(body.get("username", "")).strip().lower()
            full_name = sanitize_text(str(body.get("full_name", "")), 80)
            role = str(body.get("role", "")).strip().lower()
            dept = sanitize_text(str(body.get("department", "")), 80)
            pw = str(body.get("password", ""))
            if not re.fullmatch(r"[a-z][a-z0-9_]{2,31}", uname):
                self._send_json(400, {"error": "Username must be 3-32 lowercase letters, numbers, or underscore (start with letter)."})
                return
            if not full_name or len(full_name) < 2:
                self._send_json(400, {"error": "Full name is required."})
                return
            if role not in ("admin", "doctor", "receptionist", "nurse", "billing"):
                self._send_json(400, {"error": "Invalid staff role."})
                return
            pw_err = _validate_password_strength(pw, "Password")
            if pw_err:
                self._send_json(400, {"error": pw_err})
                return
            created = self.db.create_staff_user(uname, full_name, role, dept, pw)
            if not created:
                self._send_json(409, {"error": "Username already exists."})
                return
            self.db.log_audit(session["username"], f"ADMIN_CREATE_STAFF:{uname}:{role}", self._client_ip(), 201)
            self._send_json(201, {"message": "Staff account created", "user": created})
            return

        if path == "/api/admin/users/reset-password":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_ADMIN_PW_RESET", self._client_ip(), 403)
                self._send_json(403, {"error": "Admin privileges required"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            target_u = str(body.get("username", "")).strip().lower()
            new_pw = str(body.get("new_password", ""))
            pw_err = _validate_password_strength(new_pw, "New password")
            if not target_u or pw_err:
                self._send_json(400, {"error": pw_err or "Valid username and new password required."})
                return
            ok = self.db.admin_reset_user_password(target_u, new_pw)
            if not ok:
                self._send_json(404, {"error": "Staff account not found"})
                return
            self.server._login_failures.clear(target_u)  # type: ignore[attr-defined]
            self.server._otp_failures.clear(target_u)  # type: ignore[attr-defined]
            self.db.log_audit(session["username"], f"ADMIN_RESET_PASSWORD:{target_u}", self._client_ip(), 200)
            self._send_json(200, {"message": f"Password updated for {target_u}"})
            return

        # Save/Update User Gmail & Phone for Password Recovery (Authenticated + CSRF)
        if path == "/api/auth/contact-info":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            email = str(body.get("email", "")).strip().lower()
            phone = normalize_indian_mobile(str(body.get("phone", "")))
            if email and not re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email):
                self._send_json(400, {"error": "Please enter a valid email address (e.g. name@gmail.com)."})
                return
            if phone and not MOBILE_RE.match(phone):
                self._send_json(400, {"error": "Please enter a valid 10-digit Indian mobile number."})
                return
            if not email and not phone:
                self._send_json(400, {"error": "Provide at least a Gmail/email or 10-digit phone number."})
                return
            self.db.update_user_recovery_contact(session["username"], sanitize_text(email, 120), phone)
            self.db.log_audit(session["username"], "UPDATE_RECOVERY_CONTACT", self._client_ip(), 200)
            self._send_json(200, {"message": "Recovery email and phone saved"})
            return

        # Forgot Password (IP + persistent global/account cooldown; anonymized logs; non-persisted async OTP dispatch)
        if path == "/api/auth/forgot-password":
            if not self._check_rate_limit("login", self.cfg.rate_limit_login, 60.0):
                return
            try:
                ok_glob, retry_glob = self.db.consume_recovery_rate_limit(
                    "forgot_global", self.cfg.rate_limit_forgot_global, 60.0
                )
            except Exception:
                self._send_json(
                    503,
                    {"error": "Password recovery service is temporarily unavailable."},
                    extra_headers={"Retry-After": "60"},
                )
                return
            if not ok_glob:
                self.db.log_audit("recovery", "PASSWORD_RESET_GLOBAL_THROTTLE", self._client_ip(), 429)
                self._send_json(
                    429,
                    {"error": "Too many recovery requests. Please try again shortly."},
                    extra_headers={"Retry-After": str(retry_glob)},
                )
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            username = str(body.get("username", "")).strip().lower()
            email = str(body.get("email", "")).strip().lower()
            phone = normalize_indian_mobile(str(body.get("phone", "")))
            if not username or len(username) > 64 or (not email and not phone):
                self._send_json(400, {"error": "Username and registered Gmail or phone number are required."})
                return
            generic_msg = {"message": "If the username and recovery email/phone match, a 6-digit reset code has been dispatched."}
            # Persistent cooldown applied uniformly per keyed account hash independent of peer IP or server restart
            acct_bucket = f"acct:{self.signer.anonymize_identifier(f'fp:{username}')}"
            try:
                acct_allowed, _ = self.db.consume_recovery_rate_limit(
                    acct_bucket, 1, float(self.cfg.forgot_cooldown_sec)
                )
            except Exception:
                self._send_json(
                    503,
                    {"error": "Password recovery service is temporarily unavailable."},
                    extra_headers={"Retry-After": "60"},
                )
                return
            if not acct_allowed:
                self.server.record_recovery_stat("suppressed_cooldown")  # type: ignore[attr-defined]
                self.db.log_audit("recovery", "PASSWORD_RESET_REQUESTED", self._client_ip(), 200)
                self._send_json(200, generic_msg)
                return
            code = self.db.create_password_reset_code(
                username, email=email, phone=phone, audit_ip=self._client_ip()
            )
            if code:
                self.server.submit_recovery_dispatch(phone=phone, email=email, code=code)  # type: ignore[attr-defined]
            self._send_json(200, generic_msg)
            return

        # Reset Password with 6-Digit Recovery Code (Single-use, 10-min expiry, scrypt hashed, OTP lockout)
        if path == "/api/auth/reset-password":
            if not self._check_rate_limit("login", self.cfg.rate_limit_login, 60.0):
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            username = str(body.get("username", "")).strip().lower()
            code = str(body.get("code", "")).strip()
            new_pw = str(body.get("new_password", ""))
            if not username or not re.match(r"^\d{6}$", code):
                self._send_json(400, {"error": "Valid username and 6-digit recovery code required."})
                return
            pw_err = _validate_password_strength(new_pw, "New password")
            if pw_err:
                self._send_json(400, {"error": pw_err})
                return
            anon_actor = f"rec_{self.signer.anonymize_identifier(username)}"
            now_m = time.monotonic()
            if self.server._otp_failures.is_locked(username, now_m):  # type: ignore[attr-defined]
                self.db.log_audit(anon_actor, "PASSWORD_RESET_LOCKED", self._client_ip(), 429)
                self._send_json(
                    429,
                    {"error": "Too many invalid recovery code attempts. Request a new code after 10 minutes."},
                    extra_headers={"Retry-After": "600"},
                )
                return
            ok = self.db.reset_password_with_code(username, code, new_pw)
            if not ok:
                fails = self.server._otp_failures.record(username, now_m)  # type: ignore[attr-defined]
                if fails >= 5:
                    # Burn active unused tokens in SQLite so guessed/leaked codes cannot outlive memory lockout
                    self.db.invalidate_password_reset_tokens(username)
                    self.db.log_audit(anon_actor, "PASSWORD_RESET_LOCKED", self._client_ip(), 429)
                    self._send_json(
                        429,
                        {"error": "Too many invalid recovery code attempts. Recovery code invalidated; request a new code after 10 minutes."},
                        extra_headers={"Retry-After": "600"},
                    )
                    return
                self.db.log_audit(anon_actor, "PASSWORD_RESET_FAILED", self._client_ip(), 400)
                self._send_json(400, {"error": "Invalid or expired recovery code."})
                return
            self.server._login_failures.clear(username)  # type: ignore[attr-defined]
            self.server._otp_failures.clear(username)  # type: ignore[attr-defined]
            self.db.log_audit(anon_actor, "PASSWORD_RESET_SUCCESS", self._client_ip(), 200)
            self._send_json(200, {"message": "Password updated successfully. Please sign in with your new password."})
            return

        # Shared Ward Nurse Notifications (Nurse, Doctor, Admin ONLY)
        if path == "/api/nurse/notifications":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") not in ("nurse", "doctor", "admin"):
                self._send_json(403, {"error": "Nurse, Doctor, or Admin access required"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            title = sanitize_text(str(body.get("title", "")), 100)
            msg = sanitize_text(str(body.get("message", "")), 300)
            appt_no = sanitize_text(str(body.get("appointment_number", "")), 40)
            priority = str(body.get("priority", "normal")).strip().lower()
            if priority not in ("normal", "urgent"):
                priority = "normal"
            if not title or not msg:
                self._send_json(400, {"error": "Notification title and message are required."})
                return
            rec = self.db.create_nurse_notification(title, msg, session["username"], appt_no, priority)
            self.db.log_audit(session["username"], f"NURSE_ALERT:{priority}", self._client_ip(), 201)
            self._send_json(201, {"message": "Nurse ward notification posted", "notification": rec})
            return

        # IPD Ward Patient Admission (Doctor, Receptionist, Nurse, Admin + CSRF; atomic bed lock)
        if path == "/api/ipd/admissions":
            session = self._require_session(
                ("admin", "doctor", "nurse", "receptionist"),
                check_csrf=True,
                forbidden_msg="Only doctors, nurses, receptionists, or admins can admit IPD patients",
            )
            if not session:
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            try:
                bed_id = int(body.get("bed_id", 0))
            except (ValueError, TypeError):
                bed_id = 0
            p_name = sanitize_text(str(body.get("patient_name", "")), 80)
            p_mob = normalize_indian_mobile(str(body.get("patient_mobile", "")))
            if p_mob and not MOBILE_RE.match(p_mob):
                self._send_json(400, {"error": "Invalid 10-digit patient mobile number."})
                return
            diag = sanitize_text(str(body.get("diagnosis", "")), 300)
            p_code = sanitize_text(str(body.get("patient_code", "")), 32)
            doc_user = session["username"] if session.get("role") == "doctor" else str(body.get("doctor_username", "")).strip().lower()
            if bed_id <= 0 or not p_name or not doc_user:
                self._send_json(400, {"error": "bed_id, patient_name, and doctor_username are required."})
                return
            rec, adm_err = self.db.admit_ipd_patient(
                bed_id=bed_id,
                patient_name=p_name,
                patient_mobile=p_mob,
                doctor_username=doc_user,
                diagnosis=diag,
                admitted_by=session["username"],
                patient_code=p_code,
            )
            if adm_err == "invalid_doctor":
                self._send_json(400, {"error": "Assigned doctor account not found or inactive."})
                return
            if adm_err == "bed_not_found":
                self._send_json(404, {"error": "IPD bed not found."})
                return
            if adm_err == "bed_unavailable":
                self._send_json(409, {"error": "Selected bed is currently occupied or under maintenance."})
                return
            self.db.log_audit(session["username"], f"IPD_ADMIT:{rec['admission_number']}:{rec['bed_code']}", self._client_ip(), 201)
            self._send_json(201, {"message": "Patient admitted to IPD bed", "admission": rec})
            return

        # IPD Clinical Discharge & Bed Charge Calculation (Owning Doctor or Admin ONLY; releases bed)
        if path.startswith("/api/ipd/admissions/") and path.endswith("/discharge"):
            session = self._require_session(
                ("admin", "doctor"),
                check_csrf=True,
                forbidden_msg="Only the attending Doctor or Admin can discharge IPD patients",
            )
            if not session:
                return
            parts = path.strip("/").split("/")
            if len(parts) != 5:
                self._send_json(400, {"error": "Invalid IPD discharge route"})
                return
            try:
                adm_id = int(parts[3])
            except ValueError:
                self._send_json(400, {"error": "Invalid admission ID"})
                return
            body, err = self._read_json_body()
            if err == PAYLOAD_TOO_LARGE_ERR:
                self._send_json(413, {"error": err})
                return
            if err or body is None:
                body = {}
            notes = sanitize_text(str(body.get("discharge_notes", "")), 400)
            doc_scope = session["username"] if session.get("role") == "doctor" else None
            rec, d_err = self.db.discharge_ipd_patient(
                admission_id=adm_id,
                discharged_by=session["username"],
                doctor_scope=doc_scope,
                discharge_notes=notes,
            )
            if d_err == "not_found":
                self._send_json(404, {"error": "Admission record not found"})
                return
            if d_err == "forbidden":
                self.db.log_audit(session["username"], f"BLOCKED_CROSS_DOCTOR_DISCHARGE:{adm_id}", self._client_ip(), 403)
                self._send_json(403, {"error": "Access denied: cannot discharge another doctor's IPD patient"})
                return
            if d_err == "already_discharged":
                self._send_json(409, {"error": "Patient is already discharged"})
                return
            self.db.log_audit(session["username"], f"IPD_DISCHARGE:{rec['admission_number']}:INR{rec['bed_charges_inr']}", self._client_ip(), 200)
            self._send_json(200, {"message": "IPD patient discharged & bed released", "admission": rec})
            return

        if path == "/api/staff/holidays":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            role = session.get("role")
            if role not in ("admin", "doctor"):
                self._send_json(403, {"error": "Only doctors or admins can manage leave/holidays"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            target_doc = session["username"] if role == "doctor" else str(body.get("doctor_username", "")).strip().lower()
            h_date = validate_date_str(str(body.get("holiday_date", "")).strip())
            reason = sanitize_text(str(body.get("reason", "Doctor on leave")), 120) or "Doctor on leave"
            if not target_doc or not h_date:
                self._send_json(400, {"error": "Valid doctor_username and holiday_date (YYYY-MM-DD) required."})
                return
            if not self.db.doctor_exists_active(target_doc):
                self._send_json(400, {"error": "Target doctor account not found or inactive."})
                return
            rec = self.db.add_doctor_holiday(target_doc, h_date, reason)
            self.db.log_audit(session["username"], f"ADD_HOLIDAY:{target_doc}:{h_date}", self._client_ip(), 201)
            self._send_json(201, {"message": "Holiday saved", "holiday": rec})
            return

        if path.startswith("/api/staff/appointments/") and path.endswith("/notify"):
            if not self._check_rate_limit("notify", self.cfg.rate_limit_notify, 60.0):
                return
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            parts = path.strip("/").split("/")
            # Expected: ['api', 'staff', 'appointments', '<id>', 'notify']
            if len(parts) != 5:
                self._send_json(400, {"error": "Invalid notification route"})
                return
            try:
                appt_id = int(parts[3])
            except ValueError:
                self._send_json(400, {"error": "Invalid appointment ID"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            raw_note = str(body.get("message", "")).strip()
            channel = str(body.get("channel", "sms")).strip().lower()
            if channel not in ("sms", "whatsapp", "both"):
                self._send_json(400, {"error": "Invalid channel (choose sms, whatsapp, or both)."})
                return
            if len(raw_note) < 3 or len(raw_note) > 260:
                self._send_json(400, {"error": "Notification message must be 3 to 260 characters."})
                return

            role = session.get("role")
            if role not in ("admin", "doctor", "receptionist"):
                self.db.log_audit(session["username"], f"UNAUTHORIZED_STAFF_NOTIFY:{appt_id}", self._client_ip(), 403)
                self._send_json(403, {"error": "Staff authorization required"})
                return
            doctor_scope = session["username"] if role == "doctor" else None
            appt = self.db.get_appointment_by_id(appt_id, doctor_username=doctor_scope)
            if not appt:
                self.db.log_audit(
                    session["username"],
                    f"BLOCKED_CROSS_DOCTOR_NOTIFY:{appt_id}",
                    self._client_ip(),
                    403,
                )
                self._send_json(403, {"error": "Appointment not found or not assigned to you"})
                return

            clean_note = sanitize_text(raw_note, 260)
            msg_body = (
                f"Shri R.M. Patil Hospital ({session['full_name']}) — "
                f"Appt {appt['appointment_number']}: {clean_note}"
            )
            targets = ("sms", "whatsapp") if channel == "both" else (channel,)
            saved_notes = self.db.enqueue_staff_notification_outbox(
                appointment_id=int(appt["id"]),
                appointment_number=appt["appointment_number"],
                doctor_username=appt["doctor_username"],
                recipient_mobile=appt["mobile"],
                notification_type="doctor_notification",
                body=msg_body,
                sent_by=session["username"],
                channels=targets,
                max_attempts=self.cfg.job_max_attempts,
            )
            self.db.log_audit(
                session["username"],
                f"SEND_NOTIFICATION:{channel.upper()}:{appt['appointment_number']}",
                self._client_ip(),
                201,
            )
            self.server.wake_job_worker()  # type: ignore[attr-defined]
            self._send_json(
                201,
                {"message": "Notification queued for reliable delivery", "notification": saved_notes[0], "notifications": saved_notes},
            )
            return

        self._send_json(404, {"error": "Not found"})

    def do_PATCH(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._guard_request(path):
            return
        if not self._check_rate_limit("public", self.cfg.rate_limit_public, 60.0):
            return

        if path.startswith("/api/ipd/beds/"):
            session = self._require_session(
                ("admin", "nurse"),
                check_csrf=True,
                forbidden_msg="Only Ward Nurses or Administrators can update bed maintenance state",
            )
            if not session:
                return
            try:
                bed_id = int(path.rsplit("/", 1)[-1])
            except ValueError:
                self._send_json(400, {"error": "Invalid bed ID"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            new_status = str(body.get("status", "")).strip().upper()
            updated, b_err = self.db.set_ipd_bed_status(bed_id, new_status)
            if b_err == "invalid_status":
                self._send_json(400, {"error": "Status must be AVAILABLE or MAINTENANCE"})
                return
            if b_err == "not_found":
                self._send_json(404, {"error": "Bed not found"})
                return
            if b_err == "occupied":
                self._send_json(409, {"error": "Cannot change status while bed is OCCUPIED"})
                return
            self.db.log_audit(session["username"], f"IPD_BED_STATUS:{updated['bed_code']}:{new_status}", self._client_ip(), 200)
            self._send_json(200, {"message": "Bed status updated", "bed": updated})
            return

        if path == "/api/patient/me":
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            if session.get("role") != "patient":
                self._send_json(403, {"error": "Patient account required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            ok = self.db.update_patient_profile(
                username=session["username"],
                email=sanitize_text(str(body.get("email", "")), 120),
                address=sanitize_text(str(body.get("address", "")), 200),
                blood_group=sanitize_text(str(body.get("blood_group", "")), 10),
                emergency_contact_name=sanitize_text(str(body.get("emergency_contact_name", "")), 80),
                emergency_contact_phone=sanitize_text(str(body.get("emergency_contact_phone", "")), 20),
            )
            if not ok:
                self._send_json(404, {"error": "Patient profile not found"})
                return
            self.db.log_audit(session["username"], "PATIENT_PROFILE_UPDATE", self._client_ip(), 200)
            self._send_json(200, {"message": "Profile updated"})
            return

        if path.startswith("/api/admin/privacy-requests/"):
            session = self._require_session(("admin",), check_csrf=True, forbidden_msg="Admin privileges required")
            if not session:
                return
            try:
                req_id = int(path.rsplit("/", 1)[-1])
            except ValueError:
                self._send_json(400, {"error": "Invalid privacy request ID"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            next_st = str(body.get("status", "")).strip().lower()
            note = sanitize_text(str(body.get("resolution_note", "")), 300)
            rec, u_err = self.db.update_privacy_request(req_id, next_st, session["username"], resolution_note=note)
            if u_err == "invalid_status":
                self._send_json(400, {"error": "Status must be submitted, in_review, completed, or retained_legal."})
                return
            if u_err == "not_found" or not rec:
                self._send_json(404, {"error": "Privacy request not found"})
                return
            self.db.log_audit(session["username"], f"PRIVACY_REQUEST_UPDATED:{rec['request_code']}:{next_st}", self._client_ip(), 200)
            self._send_json(200, {"message": "Privacy request updated", "privacy_request": rec})
            return

        if path.startswith("/api/admin/users/"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            if session.get("role") != "admin":
                self.db.log_audit(session["username"], "UNAUTHORIZED_ADMIN_USER_PATCH", self._client_ip(), 403)
                self._send_json(403, {"error": "Admin privileges required"})
                return
            target_u = path[len("/api/admin/users/"):].strip("/").lower()
            if not target_u or "/" in target_u:
                self._send_json(400, {"error": "Invalid staff username"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            if "active" not in body:
                self._send_json(400, {"error": "Boolean active field required"})
                return
            active_val = bool(body.get("active"))
            if target_u == session["username"] and not active_val:
                self._send_json(400, {"error": "Cannot deactivate your own signed-in administrator account."})
                return
            ok = self.db.admin_set_user_active(target_u, active_val)
            if not ok:
                self._send_json(404, {"error": "Staff account not found"})
                return
            self.db.log_audit(session["username"], f"ADMIN_SET_ACTIVE:{target_u}:{active_val}", self._client_ip(), 200)
            self._send_json(200, {"message": "Staff account status updated", "username": target_u, "active": active_val})
            return

        if path.startswith("/api/staff/appointments/"):
            session = self._get_session()
            if not session:
                self._send_json(401, {"error": "Authentication required"})
                return
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf_hdr, session.get("csrf", "")):
                self._send_json(403, {"error": "Invalid CSRF token"})
                return
            try:
                appt_id = int(path.rsplit("/", 1)[-1])
            except ValueError:
                self._send_json(400, {"error": "Invalid appointment ID"})
                return
            body, err = self._read_json_body()
            if err or body is None:
                self._send_body_error(err)
                return
            new_status = str(body.get("status", "")).strip().lower()
            if new_status not in ALLOWED_STATUSES:
                self._send_json(400, {"error": "Invalid appointment status"})
                return

            role = session.get("role")
            if role not in ("admin", "doctor", "receptionist"):
                self.db.log_audit(session["username"], f"UNAUTHORIZED_STAFF_APPT_PATCH:{appt_id}", self._client_ip(), 403)
                self._send_json(403, {"error": "Staff authorization required"})
                return
            doctor_scope = session["username"] if role == "doctor" else None
            updated = self.db.update_appointment_status(appt_id, new_status, doctor_username=doctor_scope)
            if not updated:
                self._send_json(404, {"error": "Appointment not found or access denied"})
                return
            self.db.log_audit(session["username"], f"UPDATE_APPT:{appt_id}:{new_status}", self._client_ip(), 200)
            self._send_json(200, {"message": "Appointment updated", "id": appt_id, "status": new_status})
            return

        self._send_json(404, {"error": "Not found"})

    def _serve_static(self, filename: str, no_store: bool = False) -> None:
        if filename not in STATIC_ALLOWLIST:
            self._send_json(404, {"error": "Not found"})
            return
        target = os.path.realpath(os.path.join(PUBLIC_DIR, filename))
        if not target.startswith(os.path.realpath(PUBLIC_DIR) + os.sep) or not os.path.isfile(target):
            self._send_json(404, {"error": "Not found"})
            return
        raw_data, gz_data, etag = _load_cached_static(
            target, compressible=True, min_gzip_bytes=1024, compresslevel=5
        )
        if not no_store and self.headers.get("If-None-Match", "").strip() == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=300, must-revalidate")
            self._apply_security_headers(is_api=False)
            self.end_headers()
            return

        use_gzip = "gzip" in self.headers.get("Accept-Encoding", "").lower() and gz_data is not None
        data = gz_data if use_gzip else raw_data
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(data)))
        self._apply_security_headers(is_api=False)
        if no_store:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Robots-Tag", "noindex, nofollow")
        else:
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=300, must-revalidate")
        self.end_headers()
        self.wfile.write(data)


def create_server(
    config: Optional[AppConfig] = None,
    dispatch_override: Optional[
        Callable[[Dict[str, Any], Optional[Dict[str, Any]]], Tuple[str, str, Optional[int], str]]
    ] = None,
    start_job_workers: bool = True,
) -> HospitalServer:
    cfg = config or AppConfig()
    if getattr(cfg, "strict_startup", False):
        violations = cfg.validate_production_startup()
        if violations:
            raise RuntimeError("STRICT_STARTUP aborted server boot: " + "; ".join(violations))
    db = HospitalDB(cfg.db_path)
    db.seed_default_staff(cfg.staff_passwords)
    return HospitalServer(
        (cfg.host, cfg.port),
        HospitalRequestHandler,
        cfg,
        db,
        dispatch_override=dispatch_override,
        start_job_workers=start_job_workers,
    )


if __name__ == "__main__":
    srv = create_server()
    print(f"Shri R.M. Patil Hospital Server listening on http://{srv.config.host}:{srv.config.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
