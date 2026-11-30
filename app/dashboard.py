"""Member 4: dashboard page and JSON API (backup health, security alerts, verification history)."""
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, render_template, request

from .db import get_db
from . import audit_query
from .security import error_response, login_required, roles_required

bp = Blueprint("dashboard", __name__)

VERIFY_ACTION = "backup_integrity_verify"
HEALTH_STATES = ("verified", "corrupted", "missing", "unverified")


def _parse_ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _status_from_detail(detail):
    """Verification results are stored in the audit log as 'status=<value>'."""
    if detail and detail.startswith("status="):
        status = detail.split("=", 1)[1].split(";", 1)[0].strip()
        if status in HEALTH_STATES:
            return status
    return "unverified"


RECOMMENDATIONS = {"verified": "Continue scheduled verification.", "corrupted": "Investigate and restore from a verified copy.", "missing": "Recover or recreate the backup.", "unverified": "Run integrity verification."}


def build_dashboard(is_admin, status="", retention=""):
    if status not in ("", *HEALTH_STATES) or retention not in ("", "active", "expired"):
        raise ValueError("Invalid dashboard filter.")
    db = get_db()
    now = datetime.now(timezone.utc)

    # Latest verification result per backup, read from the append-only audit log.
    rows = db.execute(
        """
        SELECT b.public_id, b.original_filename, b.created_at, b.retention_days, b.asset_id,
               (SELECT a.detail FROM audit_log a
                 WHERE a.action = ? AND a.target = b.public_id
                 ORDER BY a.id DESC LIMIT 1) AS last_detail
        FROM backups b
        """,
        (VERIFY_ACTION,),
    ).fetchall()

    health = {state: 0 for state in HEALTH_STATES}
    expired = 0
    filtered = []
    for r in rows:
        health[_status_from_detail(r["last_detail"])] += 1
        from .retention import policy_minimum
        expiry = _parse_ts(r["created_at"]).timestamp() + max(r["retention_days"], policy_minimum(r["asset_id"])) * 86400
        state = "expired" if now.timestamp() >= expiry else "active"
        expired += state == "expired"
        health_state = _status_from_detail(r["last_detail"])
        if (not status or status == health_state) and (not retention or retention == state):
            filtered.append({"backup_id": r["public_id"], "filename": r["original_filename"],
                             "status": health_state, "retention": state, "simulated": ";simulation=" in (r["last_detail"] or ""),
                             "recommendation": RECOMMENDATIONS[health_state] + (" Review before authorized deletion." if state == "expired" else "")})

    history = db.execute(
        """
        SELECT a.id, a.ts, a.actor, a.target, a.outcome, a.detail, b.original_filename
        FROM audit_log a LEFT JOIN backups b ON b.public_id = a.target
        WHERE a.action = ?
        ORDER BY a.id DESC LIMIT 10
        """,
        (VERIFY_ACTION,),
    ).fetchall()

    data = {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "totals": {"backups": len(rows), "expired": expired},
        "health": health,
        "backups": filtered, "filters": {"status": status, "retention": retention},
        "verification_history": [
            {
                "ts": h["ts"], "actor": h["actor"], "backup_id": h["target"],
                "filename": h["original_filename"], "outcome": h["outcome"],
                "status": _status_from_detail(h["detail"]), "simulated": ";simulation=" in (h["detail"] or ""),
            }
            for h in history
        ],
    }

    # Alert details contain usernames and IP addresses, so they are admin-only.
    if is_admin:
        count = db.execute(
            "SELECT COUNT(*) FROM audit_log WHERE outcome IN ('failure','denied') "
            "AND ts >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 day')"
        ).fetchone()[0]
        alerts = db.execute(
            "SELECT id, ts, actor, action, outcome, target, detail, ip FROM audit_log "
            "WHERE outcome IN ('failure','denied') ORDER BY id DESC LIMIT 10"
        ).fetchall()
        data["alerts_24h"] = count
        data["recent_alerts"] = [dict(a) for a in alerts]
    return data


@bp.get("/dashboard")
@login_required
def dashboard_page():
    try:
        data = build_dashboard(g.user["role"] == "admin", request.args.get("status", ""), request.args.get("retention", ""))
    except ValueError:
        return error_response(400, "invalid_filter", "Invalid dashboard filter.")
    return render_template("dashboard.html", d=data)


@bp.get("/api/dashboard")
@login_required
def dashboard_api():
    try:
        return jsonify(build_dashboard(g.user["role"] == "admin", request.args.get("status", ""), request.args.get("retention", "")))
    except ValueError:
        return error_response(400, "invalid_filter", "Invalid dashboard filter.")


@bp.get("/api/audit")
@roles_required("admin")
def audit_api():
    """Filtered, paginated audit log. Query: q, actor, action, outcome, date_from, date_to, page, per_page."""
    try:
        return jsonify(audit_query.search_audit(request.args))
    except audit_query.FilterError as e:
        return error_response(400, "invalid_filter", str(e))
