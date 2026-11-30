from datetime import datetime, timedelta, timezone
from .db import get_db


def policy_minimum(asset_id):
    row = get_db().execute(
        "SELECT p.retention_days FROM asset_policies a JOIN retention_policies p "
        "ON p.id=a.policy_id WHERE a.asset_id=?", (asset_id,)).fetchone()
    return row[0] if row else 0


def check_retention(public_id):
    """Check whether a backup's retention period has expired."""

    db = get_db()

    backup = db.execute(
        """
        SELECT public_id, created_at, retention_days, asset_id
        FROM backups
        WHERE public_id = ?
        """,
        (public_id,),
    ).fetchone()

    if backup is None:
        return {
            "status": "not_found",
            "reason": "Backup not found."
        }

    created_at = datetime.fromisoformat(
        backup["created_at"].replace("Z", "+00:00")
    )

    expiry_date = created_at + timedelta(
        days=max(backup["retention_days"], policy_minimum(backup["asset_id"]))
    )

    now = datetime.now(timezone.utc)

    expired = now >= expiry_date

    return {
        "backup_id": backup["public_id"],
        "retention_days": backup["retention_days"],
        "effective_retention_days": max(backup["retention_days"], policy_minimum(backup["asset_id"])),
        "rule_name": "minimum_retention", "rule_version": "1.0",
        "created_at": created_at.isoformat(),
        "expiry_date": expiry_date.isoformat(),
        "status": "expired" if expired else "active",
        "reason": (
            "Backup retention period has expired."
            if expired
            else "Backup is within its retention period."
        )
    }