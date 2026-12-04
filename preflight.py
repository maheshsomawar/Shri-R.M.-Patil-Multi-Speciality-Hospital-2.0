"""Production Go-Live Preflight Readiness Audit for Shri R.M. Patil Hospital 2.0.

Zero external dependencies. Inspects runtime configuration, database health,
staff password hygiene, gateway readiness, and local backups WITHOUT ever exposing secrets.
"""

import os
import sqlite3
from typing import Any, Dict, List

from backup_db import list_backups_status
from migrations import MIGRATIONS, ist_now_iso


def _is_placeholder(val: str) -> bool:
    v = (val or "").strip().lower()
    return (not v) or any(tok in v for tok in ("replace_with", "change_me", "placeholder", "replace_me", "rzp_test_replace"))


def run_preflight(cfg: Any, db: Any = None) -> Dict[str, Any]:
    checks: List[Dict[str, str]] = []

    def add(cid: str, label: str, level: str, detail: str) -> None:
        checks.append({"id": cid, "label": label, "level": level, "detail": detail})

    raw_sess = os.environ.get("SESSION_SECRET", "").strip()
    if len(raw_sess) >= 32 and not _is_placeholder(raw_sess):
        add("session_secret", "Persistent SESSION_SECRET", "pass", "Configured (32+ chars).")
    else:
        add("session_secret", "Persistent SESSION_SECRET", "warn", "Using ephemeral/placeholder secret; set strong 64-hex SESSION_SECRET in production .env.")

    add(
        "debug_off",
        "DEBUG Mode Disabled",
        "pass" if not cfg.debug else "fail",
        "DEBUG=false (safe)." if not cfg.debug else "DEBUG=true exposes internal logs; disable in production.",
    )
    add(
        "secure_cookies",
        "HTTPS Secure Cookies",
        "pass" if cfg.secure_cookies else "warn",
        "SECURE_COOKIES=true." if cfg.secure_cookies else "SECURE_COOKIES=false (set true behind HTTPS Caddy).",
    )
    trusted_nets = tuple(getattr(cfg, "trusted_proxy_networks", ()) or ())
    if cfg.trust_proxy:
        if not trusted_nets:
            tp_level = "fail"
            tp_detail = "TRUST_PROXY=true requires explicit TRUSTED_PROXY_CIDRS allowlist."
        elif any(getattr(net, "prefixlen", 32) == 0 for net in trusted_nets):
            tp_level = "fail"
            tp_detail = "TRUSTED_PROXY_CIDRS must not wildcard all addresses (0.0.0.0/0 or ::/0)."
        else:
            tp_level = "pass"
            tp_detail = f"TRUST_PROXY=true (allowlist: {', '.join(str(n) for n in trusted_nets)})."
    else:
        tp_level = "warn"
        tp_detail = "TRUST_PROXY=false (enable behind Caddy/Nginx with explicit TRUSTED_PROXY_CIDRS)."
    add("trust_proxy", "Reverse Proxy Real-IP Trust", tp_level, tp_detail)

    strict_on = bool(getattr(cfg, "strict_startup", False))
    add(
        "strict_startup",
        "Strict Production Startup Gate",
        "pass" if strict_on else "warn",
        "STRICT_STARTUP=true (refuses insecure startup)." if strict_on else "STRICT_STARTUP=false (set true in production .env so unsafe boots fail closed).",
    )

    base_url = (cfg.public_base_url or "").strip()
    if base_url.startswith("https://") and "example.com" not in base_url:
        add("public_url", "Canonical HTTPS Domain", "pass", f"Configured ({base_url}).")
    else:
        add("public_url", "Canonical HTTPS Domain", "warn", "Set PUBLIC_BASE_URL=https://yourdomain.in in production .env.")

    has_local_cors = any("127.0.0.1" in o or "localhost" in o for o in (cfg.allowed_origins or set()))
    add(
        "cors_strict",
        "Strict Production CORS Origins",
        "warn" if (not cfg.allowed_origins or has_local_cors) else "pass",
        "Contains localhost origin (strip in VPS production)." if has_local_cors else "Strict HTTPS origins only.",
    )

    placeholder_pws = [
        env_k
        for env_k in (
            "ADMIN_PASSWORD", "DR_ROHAN_PASSWORD", "DR_RAHUL_PASSWORD",
            "DR_MANJUSHA_PASSWORD", "DR_SNEHAL_PASSWORD", "RECEPTION_PASSWORD",
            "NURSE_PASSWORD", "BILLING_PASSWORD",
        )
        if _is_placeholder(os.environ.get(env_k, ""))
    ]
    add(
        "staff_passwords",
        "Env Staff Passwords Hardened",
        "pass" if not placeholder_pws else "warn",
        "All staff env passwords custom set." if not placeholder_pws else f"{len(placeholder_pws)} staff env vars unset or placeholder.",
    )

    rzp_id = (cfg.razorpay_key_id or "").strip()
    raw_rzp_sec = os.environ.get("RAZORPAY_KEY_SECRET", "")
    raw_wh_sec = os.environ.get("RAZORPAY_WEBHOOK_SECRET", "")
    if rzp_id.startswith("rzp_live_") and not _is_placeholder(raw_rzp_sec) and not _is_placeholder(raw_wh_sec):
        add("razorpay", "Razorpay Live Checkout & Webhook", "pass", "Live rzp_live_ key + webhook secret configured.")
    elif rzp_id.startswith("rzp_test_") and not _is_placeholder(rzp_id) and not _is_placeholder(raw_rzp_sec):
        add("razorpay", "Razorpay Live Checkout & Webhook", "warn", "Test mode configured; switch to rzp_live_ after KYC.")
    else:
        add("razorpay", "Razorpay Live Checkout & Webhook", "warn", "Placeholder Razorpay keys active (offline simulation mode).")

    sms_ok = not _is_placeholder(cfg.sms_api_key) and bool(cfg.msg91_template_id) and not _is_placeholder(cfg.msg91_template_id)
    add(
        "sms_dlt",
        "India TRAI DLT SMS Gateway",
        "pass" if sms_ok else "warn",
        "Live SMS API key & DLT Template ID set." if sms_ok else "Using local SMS queue until SMS_GATEWAY_API_KEY + DLT IDs are set.",
    )

    smtp_ok = bool(cfg.smtp_host) and not _is_placeholder(cfg.smtp_user) and not _is_placeholder(cfg.smtp_password)
    add(
        "smtp_otp",
        "SMTP Recovery Email Dispatch",
        "pass" if smtp_ok else "warn",
        "TLS SMTP credentials configured." if smtp_ok else "SMTP credentials not configured (OTP stored locally).",
    )

    wa_ok = not _is_placeholder(cfg.whatsapp_api_token) and (
        cfg.whatsapp_provider != "meta" or not _is_placeholder(cfg.whatsapp_phone_number_id)
    )
    add(
        "whatsapp",
        "WhatsApp Business Alerts",
        "pass" if wa_ok else "warn",
        f"Configured ({cfg.whatsapp_provider})." if wa_ok else "WhatsApp token not set (using queued_local).",
    )

    # Database WAL, migration currency & backup presence
    db_ok = False
    schema_latest = MIGRATIONS[-1][0]
    mfa_admins = 0
    if os.path.isfile(cfg.db_path):
        try:
            conn = sqlite3.connect(f"file:{cfg.db_path}?mode=ro", uri=True, timeout=3.0)
            jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            vers = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
            mfa_admins = int(
                conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND COALESCE(totp_enabled, 0) = 1").fetchone()[0]
            )
            conn.close()
            db_ok = str(jm).lower() == "wal" and (schema_latest in vers)
        except Exception:
            db_ok = False
    add(
        "sqlite_db",
        "SQLite WAL & Latest Schema",
        "pass" if db_ok else "warn",
        f"WAL enabled & migrated through {schema_latest}." if db_ok else "Run python migrations.py before production launch.",
    )
    add(
        "admin_mfa",
        "Admin TOTP Two-Factor MFA",
        "pass" if mfa_admins > 0 else "warn",
        f"{mfa_admins} admin account(s) protected with RFC 6238 TOTP MFA." if mfa_admins > 0 else "Optional TOTP MFA not enabled yet on admin accounts.",
    )

    bk_info = list_backups_status()
    add(
        "backups",
        "Verified SQLite Backups",
        "pass" if bk_info["count"] > 0 else "warn",
        f"{bk_info['count']} backup(s) available (latest: {bk_info['latest_file']})." if bk_info["count"] > 0 else "No backups created yet (run python backup_db.py).",
    )

    summary = {
        "pass": sum(1 for c in checks if c["level"] == "pass"),
        "warn": sum(1 for c in checks if c["level"] == "warn"),
        "fail": sum(1 for c in checks if c["level"] == "fail"),
        "total": len(checks),
    }
    return {
        "checked_at_ist": ist_now_iso(),
        "ready_strict": summary["fail"] == 0 and summary["warn"] == 0,
        "no_critical_failures": summary["fail"] == 0,
        "summary": summary,
        "backups": bk_info,
        "checks": checks,
    }


if __name__ == "__main__":
    import argparse
    import json
    from server import AppConfig

    parser = argparse.ArgumentParser(description="Hospital Production Go-Live Preflight Audit")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any warning or failure remains")
    args = parser.parse_args()
    rep = run_preflight(AppConfig())
    print(json.dumps(rep, indent=2))
    if rep["summary"]["fail"] > 0 or (args.strict and not rep["ready_strict"]):
        raise SystemExit(1)
