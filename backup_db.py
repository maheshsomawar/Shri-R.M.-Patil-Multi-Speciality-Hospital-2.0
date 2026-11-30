"""
Safe Online SQLite Backup & Integrity Verification Script
for Shri R.M. Patil Multi Speciality Hospital.

- Uses SQLite's native online backup API (safe while server.py is serving live WAL traffic)
- Timestamps backups in Asia/Kolkata (IST)
- Verifies every backup with PRAGMA integrity_check and writes companion SHA-256 checksum
- Restricts backup file permissions (0o600) and prunes old backups automatically
"""

import glob
import hashlib
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional

from migrations import IST

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _sha256_file(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_backup_file(backup_path: str) -> Dict[str, Any]:
    """Verify SHA-256 companion file (if present) and run SQLite PRAGMA integrity_check."""
    if not os.path.isfile(backup_path):
        raise FileNotFoundError(f"Backup file not found: {backup_path}")
    actual_sha = _sha256_file(backup_path)
    sha_path = backup_path + ".sha256"
    sha_match: Optional[bool] = None
    if os.path.isfile(sha_path):
        expected_line = open(sha_path, "r", encoding="utf-8").read().strip().split()
        expected_sha = expected_line[0].lower() if expected_line else ""
        sha_match = bool(expected_sha) and (expected_sha == actual_sha.lower())
    conn = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True, timeout=5.0)
    try:
        integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
    finally:
        conn.close()
    ok = (integrity == "ok") and (sha_match is not False)
    return {
        "status": "ok" if ok else "corrupt",
        "backup_file": backup_path,
        "size_bytes": os.path.getsize(backup_path),
        "sha256": actual_sha,
        "sha256_verified": sha_match,
        "integrity_check": integrity,
    }


def list_backups_status(backup_dir: Optional[str] = None) -> Dict[str, Any]:
    """Inspect existing backups without returning raw data."""
    out_dir = backup_dir or os.environ.get("BACKUP_DIR") or os.path.join(BASE_DIR, "backups", "db")
    if not os.path.isdir(out_dir):
        return {"backup_dir": out_dir, "count": 0, "latest_file": None, "latest_size_bytes": 0, "files": []}
    files = sorted(glob.glob(os.path.join(out_dir, "hospital_*.db")), reverse=True)
    summaries: List[Dict[str, Any]] = []
    for fpath in files[:10]:
        summaries.append({
            "name": os.path.basename(fpath),
            "size_bytes": os.path.getsize(fpath),
            "has_sha256": os.path.isfile(fpath + ".sha256"),
        })
    return {
        "backup_dir": out_dir,
        "count": len(files),
        "latest_file": os.path.basename(files[0]) if files else None,
        "latest_size_bytes": os.path.getsize(files[0]) if files else 0,
        "files": summaries,
    }


def run_backup(
    db_path: Optional[str] = None,
    backup_dir: Optional[str] = None,
    keep_latest: int = 14,
) -> Dict[str, Any]:
    src_path = db_path or os.environ.get("DB_PATH", os.path.join(BASE_DIR, "data", "hospital.db"))
    if not os.path.isfile(src_path):
        raise FileNotFoundError(f"Database file not found: {src_path}")

    out_dir = backup_dir or os.environ.get("BACKUP_DIR") or os.path.join(BASE_DIR, "backups", "db")
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(IST).strftime("%Y%m%d_%H%M%S")
    dest_path = os.path.join(out_dir, f"hospital_{ts}.db")

    src_conn = sqlite3.connect(src_path, timeout=10.0)
    dest_conn = sqlite3.connect(dest_path)
    try:
        src_conn.backup(dest_conn)
        check_res = dest_conn.execute("PRAGMA integrity_check;").fetchone()[0]
    finally:
        dest_conn.close()
        src_conn.close()

    try:
        os.chmod(dest_path, 0o600)
    except OSError:
        pass

    if check_res != "ok":
        os.remove(dest_path)
        raise RuntimeError(f"Backup integrity check failed: {check_res}")

    digest = _sha256_file(dest_path)
    sha_path = dest_path + ".sha256"
    with open(sha_path, "w", encoding="utf-8") as sfh:
        sfh.write(f"{digest}  {os.path.basename(dest_path)}\n")
    try:
        os.chmod(sha_path, 0o600)
    except OSError:
        pass

    # Prune backups and companion checksums beyond keep_latest
    existing = sorted(glob.glob(os.path.join(out_dir, "hospital_*.db")))
    pruned = 0
    while len(existing) > max(1, keep_latest):
        old_file = existing.pop(0)
        os.remove(old_file)
        if os.path.isfile(old_file + ".sha256"):
            os.remove(old_file + ".sha256")
        pruned += 1

    return {
        "status": "ok",
        "source": src_path,
        "backup_file": dest_path,
        "checksum_file": sha_path,
        "sha256": digest,
        "size_bytes": os.path.getsize(dest_path),
        "integrity_check": check_res,
        "pruned_old_backups": pruned,
    }


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Hospital SQLite WAL Online Backup & Verification")
    parser.add_argument("--verify", help="Verify an existing .db backup file (SHA-256 + PRAGMA integrity_check)")
    parser.add_argument("--verify-latest", action="store_true", help="Verify the latest backup in backups/db")
    parser.add_argument("--list", action="store_true", help="List recent backup metadata as JSON")
    args = parser.parse_args()
    if args.list:
        print(json.dumps(list_backups_status(), indent=2))
    elif args.verify_latest:
        info = list_backups_status()
        if not info.get("latest_file"):
            print(json.dumps({"status": "missing", "error": "No SQLite backups found"}, indent=2))
            raise SystemExit(1)
        res = verify_backup_file(os.path.join(info["backup_dir"], info["latest_file"]))
        print(json.dumps(res, indent=2))
        if res["status"] != "ok":
            raise SystemExit(1)
    elif args.verify:
        res = verify_backup_file(args.verify)
        print(json.dumps(res, indent=2))
        if res["status"] != "ok":
            raise SystemExit(1)
    else:
        print(json.dumps(run_backup(), indent=2))
