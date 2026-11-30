"""Member 2: saved verification history (table `verification_runs`), page and JSON API.

Rows are written by the verify endpoint (api.py) and are append-only.
"""
import re

from flask import Blueprint, jsonify, render_template, request

from . import audit_query
from .db import get_db
from .security import error_response, login_required

bp = Blueprint("verification", __name__)

STATUSES = ("verified", "missing", "corrupted")
_ID_RE = re.compile(r"^[0-9a-f]{1,32}$")


def record_run(result, actor):
    """Store one verification result (the dict returned by integrity.verify_backup)."""
    db = get_db()
    db.execute(
        "INSERT INTO verification_runs "
        "(backup_public_id, status, expected_sha256, actual_sha256, reason, verified_by, rule_name, rule_version, expected_size, actual_size, duration_ms, simulation_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (result["backup_id"], result["status"], result.get("expected_sha256"),
         result.get("actual_sha256"), result.get("reason"), actor,
         *(result.get(k) for k in ("rule_name", "rule_version", "expected_size", "actual_size", "duration_ms", "simulation_id"))),
    )
    db.commit()


def search_runs(args):
    """Filter: backup_id, status, date_from, date_to, page, per_page. Raises FilterError."""
    backup_id = (args.get("backup_id") or "").strip().lower()
    status = (args.get("status") or "").strip()
    date_from = audit_query._date(args.get("date_from"), "date_from")
    date_to = audit_query._date(args.get("date_to"), "date_to")
    if backup_id and not _ID_RE.match(backup_id):
        raise audit_query.FilterError("backup_id must be a hexadecimal backup identifier.")
    if status and status not in STATUSES:
        raise audit_query.FilterError("status must be one of: " + ", ".join(STATUSES) + ".")
    if date_from and date_to and date_from > date_to:
        raise audit_query.FilterError("date_from must not be after date_to.")
    per_page = audit_query._int(args.get("per_page"), 50, 1, 200, "per_page")
    page = audit_query._int(args.get("page"), 1, 1, 1_000_000, "page")

    clauses, params = [], []
    if backup_id:
        clauses.append("v.backup_public_id = ?"); params.append(backup_id)
    if status:
        clauses.append("v.status = ?"); params.append(status)
    if date_from:
        clauses.append("v.verified_at >= ?"); params.append(date_from + "T00:00:00Z")
    if date_to:
        clauses.append("v.verified_at <= ?"); params.append(date_to + "T23:59:59Z")
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""

    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM verification_runs v" + where, params).fetchone()[0]
    rows = db.execute(
        "SELECT v.id, v.verified_at, v.backup_public_id, b.original_filename AS filename, "
        "v.status, v.expected_sha256, v.actual_sha256, v.reason, v.verified_by, v.rule_name, v.rule_version, v.expected_size, v.actual_size, v.duration_ms, v.simulation_id "
        "FROM verification_runs v LEFT JOIN backups b ON b.public_id = v.backup_public_id"
        + where + " ORDER BY v.id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page],
    ).fetchall()
    return {
        "rows": [dict(r) for r in rows], "total": total, "page": page,
        "pages": max(1, -(-total // per_page)), "per_page": per_page,
        "filters": {"backup_id": backup_id, "status": status,
                    "date_from": date_from, "date_to": date_to},
    }


@bp.get("/verification")
@login_required
def verification_page():
    try:
        result = search_runs(request.args)
    except audit_query.FilterError as e:
        from flask import flash
        flash(str(e), "error")
        result = search_runs({})
    base_args = {k: v for k, v in result["filters"].items() if v}
    return render_template("verification_runs.html", result=result, base_args=base_args,
                           statuses=STATUSES)


@bp.get("/api/verification-runs")
@login_required
def verification_api():
    try:
        return jsonify(search_runs(request.args))
    except audit_query.FilterError as e:
        return error_response(400, "invalid_filter", str(e))
