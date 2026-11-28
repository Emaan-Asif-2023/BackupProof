"""Recovery Point Objective (RPO) and Recovery Time Objective (RTO) calculations.

Definitions used in the report (per asset)
------------------------------------------
* RPO objective / RTO objective: targets set by an admin (or the server defaults).
* Current RPO exposure: time since the newest backup. If disaster struck now, this much
  data would be lost *assuming* that backup is good.
* Verified RPO: time since the newest backup that passed a restore test. This is the data
  loss you can actually prove you would survive.
* Worst gap: the largest interval between consecutive backups (including newest -> now).
* Measured RTO: duration of the most recent restore test for the asset.

RPO status:  met       – verified RPO <= objective
             at_risk   – newest backup is inside the objective but is not proven restorable
             breached  – even the newest backup is older than the objective
             unknown   – no backups
RTO status:  met       – latest restore test passed within the objective
             breached  – latest restore test failed or took longer than the objective
             unknown   – never tested
"""
from flask import current_app, g

from .. import audit
from ..db import get_db
from ..services import ValidationError
from .common import parse_ts, ts, utcnow

MAX_MINUTES = 525600  # one year


def _minutes(value, field):
    if isinstance(value, bool):
        raise ValidationError("invalid_objective", f"{field} must be a whole number of minutes.")
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise ValidationError("invalid_objective", f"{field} must be a whole number of minutes.")
    if isinstance(value, float) and value != n:
        raise ValidationError("invalid_objective", f"{field} must be a whole number of minutes.")
    if not 1 <= n <= MAX_MINUTES:
        raise ValidationError("invalid_objective", f"{field} must be between 1 and {MAX_MINUTES} minutes.")
    return n


def set_objective(asset_id, rpo_minutes, rto_minutes):
    try:
        asset_id = int(asset_id)
    except (TypeError, ValueError):
        raise ValidationError("invalid_asset", "Choose a valid asset.")
    rpo = _minutes(rpo_minutes, "RPO")
    rto = _minutes(rto_minutes, "RTO")
    db = get_db()
    if db.execute("SELECT 1 FROM assets WHERE id = ?", (asset_id,)).fetchone() is None:
        raise ValidationError("asset_not_found", "Asset not found.", 404)
    db.execute(
        "INSERT INTO recovery_objectives (asset_id, rpo_minutes, rto_minutes, updated_by, updated_at)"
        " VALUES (?, ?, ?, ?, ?) ON CONFLICT(asset_id) DO UPDATE SET rpo_minutes = excluded.rpo_minutes,"
        " rto_minutes = excluded.rto_minutes, updated_by = excluded.updated_by,"
        " updated_at = excluded.updated_at",
        (asset_id, rpo, rto, g.user["username"] if getattr(g, "user", None) else "system", ts()),
    )
    db.commit()
    audit.log("recovery_objective_set", "success", target=str(asset_id), detail=f"rpo={rpo} rto={rto}")
    return {"asset_id": asset_id, "rpo_minutes": rpo, "rto_minutes": rto}


def _round(x):
    return None if x is None else round(x, 2)


def asset_report(asset, objective, backups, tests, now):
    """Pure calculation for one asset (easy to unit-test)."""
    rpo_obj = objective["rpo_minutes"] if objective else current_app.config["DEFAULT_RPO_MINUTES"]
    rto_obj = objective["rto_minutes"] if objective else current_app.config["DEFAULT_RTO_MINUTES"]

    times = sorted(parse_ts(b["created_at"]) for b in backups)
    current_rpo = (now - times[-1]).total_seconds() / 60 if times else None
    gaps = [(b - a).total_seconds() / 60 for a, b in zip(times, times[1:])]
    if times:
        gaps.append(current_rpo)
    worst_gap = max(gaps) if gaps else None

    live_ids = {b["public_id"] for b in backups}
    passed_points = [parse_ts(t["backup_created_at"]) for t in tests
                     if t["outcome"] == "passed" and t["backup_public_id"] in live_ids]
    verified_rpo = (now - max(passed_points)).total_seconds() / 60 if passed_points else None

    if current_rpo is None:
        rpo_status = "unknown"
    elif current_rpo > rpo_obj:
        rpo_status = "breached"
    elif verified_rpo is not None and verified_rpo <= rpo_obj:
        rpo_status = "met"
    else:
        rpo_status = "at_risk"

    latest = tests[0] if tests else None  # tests are newest-first
    durations = [t["duration_ms"] for t in tests if t["outcome"] == "passed"]
    if latest is None:
        rto_status, measured = "unknown", None
    else:
        measured = latest["duration_ms"] / 1000.0
        ok = latest["outcome"] == "passed" and measured <= rto_obj * 60
        rto_status = "met" if ok else "breached"

    return {
        "asset_id": asset["id"],
        "asset_name": asset["name"],
        "objective_source": "custom" if objective else "default",
        "rpo_objective_minutes": rpo_obj,
        "rto_objective_minutes": rto_obj,
        "backup_count": len(backups),
        "latest_backup_at": ts(times[-1]) if times else None,
        "current_rpo_minutes": _round(current_rpo),
        "verified_rpo_minutes": _round(verified_rpo),
        "worst_gap_minutes": _round(worst_gap),
        "rpo_status": rpo_status,
        "restore_tests": len(tests),
        "restore_tests_passed": sum(1 for t in tests if t["outcome"] == "passed"),
        "last_restore_outcome": latest["outcome"] if latest else None,
        "last_restore_at": latest["finished_at"] if latest else None,
        "measured_rto_seconds": _round(measured),
        "avg_rto_seconds": _round(sum(durations) / len(durations) / 1000.0) if durations else None,
        "max_rto_seconds": _round(max(durations) / 1000.0) if durations else None,
        "rto_status": rto_status,
    }


def build_report(asset_id=None, now=None):
    now = now or utcnow()
    db = get_db()
    sql, params = "SELECT id, name FROM assets", []
    if asset_id not in (None, ""):
        try:
            params.append(int(asset_id))
        except (TypeError, ValueError):
            raise ValidationError("invalid_asset", "Invalid asset filter.")
        sql += " WHERE id = ?"
    rows = []
    for asset in db.execute(sql + " ORDER BY name", params).fetchall():
        objective = db.execute("SELECT rpo_minutes, rto_minutes FROM recovery_objectives"
                               " WHERE asset_id = ?", (asset["id"],)).fetchone()
        backups = db.execute("SELECT public_id, created_at FROM backups WHERE asset_id = ?",
                             (asset["id"],)).fetchall()
        tests = db.execute("SELECT backup_public_id, backup_created_at, outcome, duration_ms,"
                           " finished_at FROM restore_tests WHERE asset_id = ? ORDER BY id DESC",
                           (asset["id"],)).fetchall()
        rows.append(asset_report(asset, objective, backups, tests, now))

    def count(field, value):
        return sum(1 for r in rows if r[field] == value)

    summary = {
        "generated_at": ts(now),
        "assets": len(rows),
        "rpo_met": count("rpo_status", "met"),
        "rpo_at_risk": count("rpo_status", "at_risk"),
        "rpo_breached": count("rpo_status", "breached"),
        "rto_met": count("rto_status", "met"),
        "rto_breached": count("rto_status", "breached"),
        "untested": count("rto_status", "unknown"),
    }
    return {"summary": summary, "assets": rows}


REPORT_COLUMNS = [
    "asset_name", "objective_source", "rpo_objective_minutes", "current_rpo_minutes",
    "verified_rpo_minutes", "worst_gap_minutes", "rpo_status", "rto_objective_minutes",
    "measured_rto_seconds", "avg_rto_seconds", "max_rto_seconds", "rto_status",
    "backup_count", "latest_backup_at", "restore_tests", "restore_tests_passed",
    "last_restore_outcome", "last_restore_at",
]
