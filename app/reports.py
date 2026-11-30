"""Member 4: downloadable CSV reports (security log, verification history, backup health).

All exports are read-only, role-restricted, rate-limited, capped, and themselves audited.
Cells that could be run as spreadsheet formulas are neutralised (CSV injection).
"""
import csv
import io
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, g, render_template, request

from . import audit, audit_query
from .dashboard import VERIFY_ACTION, _parse_ts, _status_from_detail
from .db import get_db
from .security import error_response, rate_limit, roles_required

bp = Blueprint("reports", __name__)
ALL_REPORT_ROLES = ("admin", "operator")


def _cell(value):
    """Prefix risky leading characters so Excel/Sheets treat the cell as text, not a formula."""
    if value is None:
        return ""
    text = str(value)
    return "'" + text if text and text[0] in "=+-@\t\r" else text


def _csv_response(filename, header, rows, truncated=False):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_cell(v) for v in row])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    resp = Response(("\ufeff" + buf.getvalue()).encode("utf-8"), mimetype="text/csv")
    resp.headers["Content-Disposition"] = f'attachment; filename="{filename}-{stamp}.csv"'
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Rows-Truncated"] = "true" if truncated else "false"
    return resp


def _filters_summary(f):
    return " ".join(f"{k}={v}" for k, v in f.items() if v)[:300]


@bp.get("/reports")
@roles_required(*ALL_REPORT_ROLES)
def reports_page():
    return render_template("reports.html", actions=audit_query.distinct_actions(),
                           outcomes=audit_query.OUTCOMES, limit=audit_query.EXPORT_LIMIT)


@bp.get("/api/reports/security.csv")
@roles_required("admin")
@rate_limit("report", 20, 60)
def security_report():
    """Filtered audit log. Query: q, actor, action, outcome, date_from, date_to."""
    try:
        rows, truncated, f = audit_query.export_rows(request.args)
    except audit_query.FilterError as e:
        return error_response(400, "invalid_filter", str(e))
    audit.log("report_export", "success", detail=f"report=security rows={len(rows)} {_filters_summary(f)}")
    return _csv_response(
        "security-report",
        ["id", "time_utc", "actor", "action", "outcome", "target", "details", "ip"],
        [(r["id"], r["ts"], r["actor"], r["action"], r["outcome"], r["target"], r["detail"], r["ip"])
         for r in rows],
        truncated,
    )


@bp.get("/api/reports/verification.csv")
@roles_required(*ALL_REPORT_ROLES)
@rate_limit("report", 20, 60)
def verification_report():
    """Every integrity verification run. Query: outcome, date_from, date_to."""
    try:
        rows, truncated, f = audit_query.export_rows(
            {k: request.args.get(k) for k in ("outcome", "date_from", "date_to")},
            force_action=VERIFY_ACTION)
    except audit_query.FilterError as e:
        return error_response(400, "invalid_filter", str(e))
    names = {r["public_id"]: r["original_filename"]
             for r in get_db().execute("SELECT public_id, original_filename FROM backups")}
    audit.log("report_export", "success", detail=f"report=verification rows={len(rows)} {_filters_summary(f)}")
    return _csv_response(
        "verification-report",
        ["id", "time_utc", "backup_id", "filename", "result", "outcome", "run_by", "ip"],
        [(r["id"], r["ts"], r["target"], names.get(r["target"], "(deleted)"),
          _status_from_detail(r["detail"]), r["outcome"], r["actor"], r["ip"]) for r in rows],
        truncated,
    )


@bp.get("/api/reports/backup-health.csv")
@roles_required(*ALL_REPORT_ROLES)
@rate_limit("report", 20, 60)
def backup_health_report():
    """One row per backup: baseline checksum, retention/expiry and latest verification result."""
    rows = get_db().execute(
        """
        SELECT b.public_id, b.original_filename, a.name AS asset, b.size_bytes, b.sha256,
               b.created_at, b.retention_days, b.asset_id,
               (SELECT x.detail FROM audit_log x WHERE x.action = ? AND x.target = b.public_id
                 ORDER BY x.id DESC LIMIT 1) AS last_detail,
               (SELECT x.ts FROM audit_log x WHERE x.action = ? AND x.target = b.public_id
                 ORDER BY x.id DESC LIMIT 1) AS last_ts
        FROM backups b JOIN assets a ON a.id = b.asset_id
        ORDER BY b.id
        """,
        (VERIFY_ACTION, VERIFY_ACTION),
    ).fetchall()
    now = datetime.now(timezone.utc)
    out = []
    for r in rows:
        from .retention import policy_minimum
        expires = _parse_ts(r["created_at"]) + timedelta(days=max(r["retention_days"], policy_minimum(r["asset_id"])))
        out.append((
            r["public_id"], r["original_filename"], r["asset"], r["size_bytes"], r["sha256"],
            r["created_at"], r["retention_days"], expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "yes" if now >= expires else "no",
            _status_from_detail(r["last_detail"]), r["last_ts"],
        ))
    audit.log("report_export", "success", detail=f"report=backup-health rows={len(out)}")
    return _csv_response(
        "backup-health-report",
        ["backup_id", "filename", "asset", "size_bytes", "sha256_baseline", "created_utc",
         "retention_days", "expires_utc", "expired", "last_verification_result", "last_verified_utc"],
        out,
    )
