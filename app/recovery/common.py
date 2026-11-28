"""Shared helpers for the recovery package: safe paths, hashing, time and lookups."""
import hashlib
import os
import re
from datetime import datetime, timezone

from ..db import get_db
from ..services import ValidationError

PUBLIC_ID_RE = re.compile(r"^[0-9a-f]{32}$")
STORED_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def utcnow():
    return datetime.now(timezone.utc)


def ts(dt=None):
    return (dt or utcnow()).strftime(TS_FORMAT)


def parse_ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def require_public_id(value, what="backup"):
    """Validate a 32-hex server-generated id before it touches SQL or the filesystem."""
    if not isinstance(value, str) or not PUBLIC_ID_RE.match(value):
        raise ValidationError(f"invalid_{what}_id", f"A valid {what} id is required.")
    return value


def get_backup_row(public_id):
    require_public_id(public_id)
    row = get_db().execute(
        "SELECT b.id, b.public_id, b.asset_id, b.original_filename, b.stored_filename,"
        " b.size_bytes, b.sha256, b.retention_days, b.created_at, a.name AS asset_name"
        " FROM backups b JOIN assets a ON a.id = b.asset_id WHERE b.public_id = ?",
        (public_id,),
    ).fetchone()
    if row is None:
        raise ValidationError("backup_not_found", "Backup not found.", 404)
    return row


def safe_join(directory, name):
    """Join a server-generated file name onto a directory, refusing anything path-like."""
    if (not name or name in (".", "..") or os.path.basename(name) != name
            or not STORED_NAME_RE.match(name)):
        raise ValidationError("invalid_storage_path", "Invalid storage reference.", 400)
    base = os.path.realpath(directory)
    full = os.path.realpath(os.path.join(base, name))
    if os.path.dirname(full) != base:
        raise ValidationError("invalid_storage_path", "Invalid storage reference.", 400)
    return full


def sha256_file(path):
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def is_regular_file(path):
    return os.path.isfile(path) and not os.path.islink(path)


def csv_safe(value):
    """Neutralise spreadsheet formula injection in exported CSV cells."""
    if value is None:
        return ""
    s = str(value)
    if s and s[0] in "=+-@\t\r":
        return "'" + s
    return s
