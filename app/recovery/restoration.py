"""Backup restoration testing and data-accuracy verification.

A restore test copies the stored backup into an isolated, server-named sandbox folder
(never over the original), re-hashes the restored copy from disk, compares it with the
SHA-256 / size baseline recorded at ingest, and then checks the restored data is actually
usable for its format (CSV parses with consistent columns, ZIP/TAR/GZ open cleanly, ...).
The time taken is recorded and feeds the measured RTO.
"""
import csv
import gzip
import io
import os
import shutil
import tarfile
import time
import uuid
import zipfile

from flask import current_app, g

from .. import audit
from ..db import get_db
from ..services import ValidationError
from .common import (get_backup_row, is_regular_file, require_public_id, safe_join,
                     sha256_file, ts, utcnow)

MAX_TEXT_CHECK = 25 * 1024 * 1024


def _actor():
    user = getattr(g, "user", None)
    return user["username"] if user else "system"


# ---------------- structure / data-accuracy checks ----------------
def _decode_text(data):
    if b"\x00" in data:
        raise ValueError("binary content (NUL bytes) in a text backup")
    return data.decode("utf-8")


def check_structure(path, filename):
    """Return (result, detail, records) for the restored file.

    result is 'ok', 'failed' or 'not_applicable'. records is a row/entry count when known.
    """
    ext = os.path.splitext(filename.lower())[1]
    if filename.lower().endswith(".tar.gz"):
        ext = ".tgz"
    try:
        if ext in (".csv", ".sql", ".txt"):
            if os.path.getsize(path) > MAX_TEXT_CHECK:
                return "not_applicable", "Too large for a content check; hash verified only.", None
            with open(path, "rb") as f:
                text = _decode_text(f.read())
            if ext == ".csv":
                rows = list(csv.reader(io.StringIO(text)))
                rows = [r for r in rows if r]
                if not rows:
                    return "failed", "CSV contains no rows.", 0
                widths = {len(r) for r in rows}
                if len(widths) != 1:
                    return "failed", f"Inconsistent column counts: {sorted(widths)}.", len(rows)
                return "ok", f"{len(rows)} row(s) x {widths.pop()} column(s) parsed.", len(rows)
            if ext == ".sql":
                statements = [s for s in text.split(";") if s.strip()]
                if not statements:
                    return "failed", "SQL dump contains no statements.", 0
                return "ok", f"{len(statements)} SQL statement(s) readable.", len(statements)
            lines = text.splitlines()
            return "ok", f"{len(lines)} line(s) of UTF-8 text.", len(lines)
        if ext == ".zip":
            with zipfile.ZipFile(path) as z:
                bad = z.testzip()
                if bad:
                    return "failed", "Corrupt member inside archive.", None
                n = len(z.infolist())
            return "ok", f"ZIP opened, {n} entr(y/ies) passed CRC check.", n
        if ext in (".gz", ".tgz"):
            if ext == ".tgz":
                with tarfile.open(path, "r:gz") as t:
                    n = len(t.getmembers())
                return "ok", f"TAR.GZ opened, {n} member(s).", n
            with gzip.open(path, "rb") as z:
                total = 0
                for chunk in iter(lambda: z.read(1024 * 1024), b""):
                    total += len(chunk)
            return "ok", f"GZIP stream decompressed ({total} bytes).", None
        if ext == ".tar":
            with tarfile.open(path, "r:") as t:
                n = len(t.getmembers())
            return "ok", f"TAR opened, {n} member(s).", n
    except (ValueError, UnicodeDecodeError, zipfile.BadZipFile, tarfile.TarError,
            OSError, EOFError, csv.Error) as exc:
        return "failed", f"Restored data is not readable: {type(exc).__name__}.", None
    return "not_applicable", "No format check for this type; SHA-256 and size verified.", None


# ---------------- restore test ----------------
def run_restore_test(backup_public_id):
    backup = get_backup_row(backup_public_id)
    started_at = ts()
    t0 = time.perf_counter()

    test_id = uuid.uuid4().hex
    sandbox_root = current_app.config["RESTORE_DIR"]
    os.makedirs(sandbox_root, exist_ok=True)
    sandbox = safe_join(sandbox_root, test_id)
    result = {
        "actual_sha256": None, "actual_size": None, "hash_match": 0, "size_match": 0,
        "structure_check": "skipped", "structure_detail": "", "records_found": None,
    }
    simulation_id = None
    try:
        source = safe_join(current_app.config["STORAGE_DIR"], backup["stored_filename"])
        from .simulation import simulation_input
        source, simulation_id = simulation_input(backup_public_id, source)
        if not is_regular_file(source):
            reason = "Stored backup file is missing; nothing to restore."
        else:
            os.makedirs(sandbox)
            restored = os.path.join(sandbox, "restored" + os.path.splitext(backup["stored_filename"])[1])
            shutil.copyfile(source, restored)
            actual, size = sha256_file(restored)  # hash the restored copy, not the source
            result.update(actual_sha256=actual, actual_size=size,
                          hash_match=int(actual == backup["sha256"]),
                          size_match=int(size == backup["size_bytes"]))
            if result["hash_match"] and result["size_match"]:
                s, detail, records = check_structure(restored, backup["original_filename"])
                result.update(structure_check=s, structure_detail=detail, records_found=records)
                reason = ("Restored data matches baseline and is readable."
                          if s != "failed" else "Checksum matched but data is not readable.")
            else:
                result["structure_detail"] = "Skipped: restored data does not match the baseline."
                reason = "Restored data does not match the SHA-256/size baseline (modified or corrupted)."
    except OSError:
        reason = "Restore failed with an I/O error."
    finally:
        if not current_app.config.get("RESTORE_KEEP_FILES") and os.path.isdir(sandbox):
            shutil.rmtree(sandbox, ignore_errors=True)

    if simulation_id:
        reason += f" [isolated simulation {simulation_id}]"
    duration_ms = int(round((time.perf_counter() - t0) * 1000))
    passed = bool(result["hash_match"] and result["size_match"]
                  and result["structure_check"] in ("ok", "not_applicable"))
    db = get_db()
    db.execute(
        "INSERT INTO restore_tests (public_id, backup_public_id, backup_filename, backup_created_at,"
        " asset_id, asset_name, expected_sha256, actual_sha256, expected_size, actual_size,"
        " hash_match, size_match, structure_check, structure_detail, records_found, outcome,"
        " reason, duration_ms, started_at, finished_at, created_by)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (test_id, backup["public_id"], backup["original_filename"], backup["created_at"],
         backup["asset_id"], backup["asset_name"], backup["sha256"], result["actual_sha256"],
         backup["size_bytes"], result["actual_size"], result["hash_match"], result["size_match"],
         result["structure_check"], result["structure_detail"], result["records_found"],
         "passed" if passed else "failed", reason, duration_ms, started_at, ts(utcnow()), _actor()),
    )
    db.commit()
    audit.log("restore_test", "success" if passed else "failure", target=backup["public_id"],
              detail=f"test={test_id} outcome={'passed' if passed else 'failed'} ms={duration_ms}")
    return get_restore_test(test_id)


# ---------------- queries ----------------
def get_restore_test(test_public_id):
    require_public_id(test_public_id, "restore_test")
    row = get_db().execute("SELECT * FROM restore_tests WHERE public_id = ?",
                           (test_public_id,)).fetchone()
    return to_dict(row) if row else None


def list_restore_tests(backup_public_id=None, asset_id=None, outcome=None, limit=200):
    sql = "SELECT * FROM restore_tests WHERE 1=1"
    params = []
    if backup_public_id:
        sql += " AND backup_public_id = ?"
        params.append(require_public_id(backup_public_id))
    if asset_id not in (None, ""):
        try:
            params.append(int(asset_id))
        except (TypeError, ValueError):
            raise ValidationError("invalid_asset", "Invalid asset filter.")
        sql += " AND asset_id = ?"
    if outcome:
        if outcome not in ("passed", "failed"):
            raise ValidationError("invalid_outcome", "Outcome must be passed or failed.")
        sql += " AND outcome = ?"
        params.append(outcome)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 500)))
    return [to_dict(r) for r in get_db().execute(sql, params).fetchall()]


def to_dict(row):
    d = {k: row[k] for k in row.keys() if k != "id"}
    d["hash_match"] = bool(d["hash_match"])
    d["size_match"] = bool(d["size_match"])
    return d
