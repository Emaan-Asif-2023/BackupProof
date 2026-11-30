"""Member 2: retention policy management and expiry detection (pages + JSON API).

A policy is a named minimum retention period. Policies are assigned to assets; every backup
is then reported as active / expiring_soon / expired and as compliant / below_policy / no_policy.
"""
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import Blueprint, flash, g, jsonify, redirect, render_template, request, url_for

from . import audit, security
from .db import get_db
from .security import login_required, rate_limit, roles_required
from .services import ValidationError

bp = Blueprint("policies", __name__)

WRITE = ("admin", "operator")
EXPIRING_SOON_DAYS = 7
STATES = ("active", "expiring_soon", "expired")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$")


# ---------------------------------------------------------------- validation
def _int_days(value):
    try:
        days = int(value)
    except (TypeError, ValueError):
        raise ValidationError("invalid_retention", "Retention must be a whole number of days.")
    if not 1 <= days <= 3650:
        raise ValidationError("invalid_retention", "Retention must be between 1 and 3650 days.")
    return days


def _name(value):
    value = (value or "").strip() if isinstance(value, str) else ""
    if not _NAME_RE.match(value):
        raise ValidationError(
            "invalid_name",
            "Policy name must be 1-64 characters: letters, digits, spaces, dot, dash or underscore.")
    return value


def _description(value):
    value = (value or "").strip() if isinstance(value, str) else ""
    if len(value) > 200:
        raise ValidationError("invalid_description", "Description must be 200 characters or fewer.")
    return value


# ------------------------------------------------------------------ policies
def list_policies():
    rows = get_db().execute(
        "SELECT p.id, p.name, p.retention_days, p.description, p.created_at, "
        "(SELECT COUNT(*) FROM asset_policies ap WHERE ap.policy_id = p.id) AS assets_using "
        "FROM retention_policies p ORDER BY p.name COLLATE NOCASE").fetchall()
    return [dict(r) for r in rows]


def _get_policy(policy_id):
    row = get_db().execute(
        "SELECT id, name, retention_days, description FROM retention_policies WHERE id = ?",
        (policy_id,)).fetchone()
    if row is None:
        raise ValidationError("policy_not_found", "Retention policy not found.", 404)
    return row


def create_policy(name, days, description, user_id):
    name, days, description = _name(name), _int_days(days), _description(description)
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO retention_policies (name, retention_days, description, created_by) "
            "VALUES (?, ?, ?, ?)", (name, days, description, user_id))
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        raise ValidationError("policy_exists", "A policy with that name already exists.", 409)
    return cur.lastrowid


def update_policy(policy_id, name=None, days=None, description=None):
    current = _get_policy(policy_id)
    new_name = _name(name) if name is not None else current["name"]
    new_days = _int_days(days) if days is not None else current["retention_days"]
    new_desc = _description(description) if description is not None else current["description"]
    db = get_db()
    try:
        db.execute("UPDATE retention_policies SET name = ?, retention_days = ?, description = ? "
                   "WHERE id = ?", (new_name, new_days, new_desc, policy_id))
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        raise ValidationError("policy_exists", "A policy with that name already exists.", 409)


def delete_policy(policy_id):
    _get_policy(policy_id)
    db = get_db()
    used = db.execute("SELECT COUNT(*) FROM asset_policies WHERE policy_id = ?",
                      (policy_id,)).fetchone()[0]
    if used:
        raise ValidationError("policy_in_use",
                              "This policy is assigned to an asset. Unassign it first.", 409)
    db.execute("DELETE FROM retention_policies WHERE id = ?", (policy_id,))
    db.commit()


def assign_policy(asset_id, policy_id, user_id):
    """Assign a policy to an asset, or remove the assignment when policy_id is None."""
    db = get_db()
    if db.execute("SELECT 1 FROM assets WHERE id = ?", (asset_id,)).fetchone() is None:
        raise ValidationError("asset_not_found", "Asset not found.", 404)
    if getattr(g, "user", None) and g.user["role"] != "admin":
        from .retention import policy_minimum
        old = policy_minimum(asset_id)
        new = _get_policy(policy_id)["retention_days"] if policy_id is not None else 0
        if new < old:
            raise ValidationError("policy_weakening_denied", "Only administrators can reduce or remove an assigned retention policy.", 403)
    if policy_id is None:
        db.execute("DELETE FROM asset_policies WHERE asset_id = ?", (asset_id,))
    else:
        _get_policy(policy_id)
        db.execute(
            "INSERT INTO asset_policies (asset_id, policy_id, assigned_by) VALUES (?, ?, ?) "
            "ON CONFLICT(asset_id) DO UPDATE SET policy_id = excluded.policy_id, "
            "assigned_by = excluded.assigned_by, "
            "assigned_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')",
            (asset_id, policy_id, user_id))
    db.commit()


def _optional_id(value, what):
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValidationError("invalid_id", f"{what} is not valid.")


# ------------------------------------------------------------ expiry detection
def expiry_overview(state=None, now=None):
    """Every backup with its expiry date, state and policy compliance."""
    if state and state not in STATES:
        raise ValidationError("invalid_state", "state must be one of: " + ", ".join(STATES) + ".")
    now = now or datetime.now(timezone.utc)
    rows = get_db().execute(
        "SELECT b.public_id, b.original_filename, b.created_at, b.retention_days, "
        "a.id AS asset_id, a.name AS asset, p.name AS policy, p.retention_days AS policy_days "
        "FROM backups b JOIN assets a ON a.id = b.asset_id "
        "LEFT JOIN asset_policies ap ON ap.asset_id = a.id "
        "LEFT JOIN retention_policies p ON p.id = ap.policy_id ORDER BY b.id DESC").fetchall()
    out, summary = [], {"total": 0, "active": 0, "expiring_soon": 0, "expired": 0,
                        "below_policy": 0}
    for r in rows:
        created = datetime.fromisoformat(r["created_at"].replace("Z", "+00:00"))
        expires = created + timedelta(days=max(r["retention_days"], r["policy_days"] or 0))
        seconds = (expires - now).total_seconds()
        if seconds <= 0:
            st = "expired"
        elif seconds <= EXPIRING_SOON_DAYS * 86400:
            st = "expiring_soon"
        else:
            st = "active"
        if r["policy_days"] is None:
            compliance = "no_policy"
        elif r["retention_days"] >= r["policy_days"]:
            compliance = "compliant"
        else:
            compliance = "below_policy"
        summary["total"] += 1
        summary[st] += 1
        summary["below_policy"] += compliance == "below_policy"
        if state and st != state:
            continue
        out.append({
            "backup_id": r["public_id"], "filename": r["original_filename"], "asset": r["asset"],
            "retention_days": r["retention_days"],
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "days_remaining": int(seconds // 86400), "state": st,
            "policy": r["policy"], "policy_days": r["policy_days"], "compliance": compliance,
        })
    return {"summary": summary, "backups": out}


def run_scan(actor_note=""):
    """Expiry scan: compute the overview and record the result in the audit log."""
    summary = expiry_overview()["summary"]
    audit.log("retention_scan", "success",
              detail=(f"total={summary['total']} expired={summary['expired']} "
                      f"expiring_soon={summary['expiring_soon']} "
                      f"below_policy={summary['below_policy']}"))
    return summary


# ------------------------------------------------------------------- pages
@bp.errorhandler(ValidationError)
def _validation(exc):
    audit.log("request_rejected", "failure", target=request.path, detail=exc.code)
    return security.error_response(exc.status, exc.code, exc.message)


def _flash_error(exc):
    audit.log("request_rejected", "failure", target=request.path, detail=exc.code)
    flash(exc.message, "error")


@bp.get("/retention")
@login_required
def retention_page():
    db = get_db()
    assets = db.execute(
        "SELECT a.id, a.name, ap.policy_id FROM assets a "
        "LEFT JOIN asset_policies ap ON ap.asset_id = a.id ORDER BY a.name COLLATE NOCASE"
    ).fetchall()
    try:
        overview = expiry_overview(request.args.get("state") or None)
    except ValidationError as e:
        flash(e.message, "error")
        overview = expiry_overview()
    return render_template("retention.html", policies=list_policies(), assets=assets,
                           overview=overview, states=STATES,
                           selected_state=request.args.get("state", ""))


@bp.post("/retention/policies")
@roles_required("admin")
def policy_create_page():
    try:
        pid = create_policy(request.form.get("name"), request.form.get("retention_days"),
                            request.form.get("description"), g.user["id"])
        audit.log("retention_policy_create", "success", target=str(pid),
                  detail=f"days={request.form.get('retention_days')}")
        flash("Retention policy created.", "ok")
    except ValidationError as e:
        _flash_error(e)
    return redirect(url_for("policies.retention_page"))


@bp.post("/retention/policies/<int:policy_id>")
@roles_required("admin")
def policy_update_page(policy_id):
    try:
        update_policy(policy_id, days=request.form.get("retention_days"),
                      description=request.form.get("description"))
        audit.log("retention_policy_update", "success", target=str(policy_id),
                  detail=f"days={request.form.get('retention_days')}")
        flash("Retention policy updated.", "ok")
    except ValidationError as e:
        _flash_error(e)
    return redirect(url_for("policies.retention_page"))


@bp.post("/retention/policies/<int:policy_id>/delete")
@roles_required("admin")
def policy_delete_page(policy_id):
    try:
        delete_policy(policy_id)
        audit.log("retention_policy_delete", "success", target=str(policy_id))
        flash("Retention policy deleted.", "ok")
    except ValidationError as e:
        _flash_error(e)
    return redirect(url_for("policies.retention_page"))


@bp.post("/retention/assign")
@roles_required(*WRITE)
def policy_assign_page():
    try:
        asset_id = _optional_id(request.form.get("asset_id"), "Asset")
        policy_id = _optional_id(request.form.get("policy_id"), "Policy")
        if asset_id is None:
            raise ValidationError("invalid_id", "Choose an asset.")
        assign_policy(asset_id, policy_id, g.user["id"])
        audit.log("retention_policy_assign", "success", target=str(asset_id),
                  detail=f"policy_id={policy_id}")
        flash("Policy assignment saved.", "ok")
    except ValidationError as e:
        _flash_error(e)
    return redirect(url_for("policies.retention_page"))


@bp.post("/retention/scan")
@roles_required(*WRITE)
@rate_limit("retention_scan", 10, 60)
def scan_page():
    s = run_scan()
    flash(f"Scan complete: {s['total']} backup(s), {s['expired']} expired, "
          f"{s['expiring_soon']} expiring within {EXPIRING_SOON_DAYS} days, "
          f"{s['below_policy']} below policy.", "ok")
    return redirect(url_for("policies.retention_page"))


# --------------------------------------------------------------------- API
@bp.get("/api/retention/policies")
@login_required
def api_list_policies():
    return jsonify({"policies": list_policies()})


@bp.post("/api/retention/policies")
@roles_required("admin")
def api_create_policy():
    d = request.get_json(silent=True) or {}
    pid = create_policy(d.get("name"), d.get("retention_days"), d.get("description"), g.user["id"])
    audit.log("retention_policy_create", "success", target=str(pid),
              detail=f"days={d.get('retention_days')}")
    return jsonify({"id": pid}), 201


@bp.patch("/api/retention/policies/<int:policy_id>")
@roles_required("admin")
def api_update_policy(policy_id):
    d = request.get_json(silent=True) or {}
    update_policy(policy_id, d.get("name"), d.get("retention_days"), d.get("description"))
    audit.log("retention_policy_update", "success", target=str(policy_id),
              detail=f"days={d.get('retention_days')}")
    return jsonify({"ok": True})


@bp.delete("/api/retention/policies/<int:policy_id>")
@roles_required("admin")
def api_delete_policy(policy_id):
    delete_policy(policy_id)
    audit.log("retention_policy_delete", "success", target=str(policy_id))
    return jsonify({"ok": True})


@bp.put("/api/retention/assignments/<int:asset_id>")
@roles_required(*WRITE)
def api_assign_policy(asset_id):
    d = request.get_json(silent=True) or {}
    policy_id = _optional_id(d.get("policy_id"), "Policy")
    assign_policy(asset_id, policy_id, g.user["id"])
    audit.log("retention_policy_assign", "success", target=str(asset_id),
              detail=f"policy_id={policy_id}")
    return jsonify({"ok": True})


@bp.get("/api/retention/expiry")
@login_required
def api_expiry():
    return jsonify(expiry_overview(request.args.get("state") or None))


@bp.post("/api/retention/scan")
@roles_required(*WRITE)
@rate_limit("retention_scan", 10, 60)
def api_scan():
    return jsonify(run_scan())
