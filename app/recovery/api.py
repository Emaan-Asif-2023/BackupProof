"""JSON API for Member 3 features, under /api/recovery.

Uses the shared session auth, CSRF check (global before_request), role decorators,
rate limiter and append-only audit log from the core app.

| Method & path                                         | Role        |
|-------------------------------------------------------|-------------|
| GET  /api/recovery/simulations?backup_id=&status=     | operator+   |
| POST /api/recovery/simulations  {backup_id, kind}     | admin       |
| POST /api/recovery/simulations/<id>/revert            | admin       |
| POST /api/recovery/simulations/unauthorized-delete    | admin       |
|      {backup_id, scenario}                            |             |
| GET  /api/recovery/restore-tests?backup_id=&asset_id=&outcome= | any |
| POST /api/recovery/restore-tests {backup_id}          | operator+   |
| GET  /api/recovery/restore-tests/<id>                 | any         |
| GET  /api/recovery/restore-tests.csv                  | any         |
| GET  /api/recovery/objectives                         | any         |
| PUT  /api/recovery/objectives/<asset_id> {rpo_minutes, rto_minutes} | admin |
| GET  /api/recovery/report?asset_id=                   | any         |
| GET  /api/recovery/report.csv                         | any         |
"""
import csv
import io

from flask import Blueprint, Response, jsonify, request

from .. import audit, services
from ..db import get_db
from ..security import login_required, rate_limit, roles_required
from . import ensure_schema, objectives, restoration, simulation
from .common import csv_safe, ts

bp = Blueprint("recovery_api", __name__, url_prefix="/api/recovery")
WRITE = ("admin", "operator")


@bp.before_request
def _schema():
    ensure_schema()


@bp.errorhandler(services.ValidationError)
def _validation(exc):
    audit.log("request_rejected", "failure", target=request.path, detail=exc.code)
    return jsonify({"error": {"code": exc.code, "message": exc.message}}), exc.status


def _json():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise services.ValidationError("invalid_json", "A JSON object body is required.")
    return data


def _csv_response(name, columns, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(columns)
    for r in rows:
        w.writerow([csv_safe(r.get(c)) for c in columns])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---------------- simulations ----------------
@bp.get("/simulations")
@roles_required(*WRITE)
def simulations():
    return jsonify({
        "simulations": simulation.list_simulations(request.args.get("backup_id"),
                                                   request.args.get("status")),
        "kinds": simulation.CORRUPTION_KINDS,
        "scenarios": simulation.DELETE_SCENARIOS,
    })


@bp.post("/simulations")
@roles_required("admin")
@rate_limit("simulation", 20, 60)
def run_simulation():
    d = _json()
    result = simulation.run_corruption(str(d.get("backup_id", "")), str(d.get("kind", "")))
    return jsonify(result), 201


@bp.post("/simulations/<sim_id>/revert")
@roles_required("admin")
@rate_limit("simulation", 20, 60)
def revert_simulation(sim_id):
    return jsonify(simulation.revert(sim_id)), 200


@bp.post("/simulations/unauthorized-delete")
@roles_required("admin")
@rate_limit("simulation", 20, 60)
def unauthorized_delete():
    d = _json()
    result = simulation.run_unauthorized_delete(str(d.get("backup_id", "")),
                                                str(d.get("scenario", "")))
    return jsonify(result), 201


# ---------------- restore tests ----------------
@bp.get("/restore-tests")
@login_required
def restore_tests():
    return jsonify({"restore_tests": restoration.list_restore_tests(
        request.args.get("backup_id"), request.args.get("asset_id"), request.args.get("outcome"))})


@bp.get("/restore-tests.csv")
@login_required
def restore_tests_csv():
    rows = restoration.list_restore_tests(request.args.get("backup_id"),
                                          request.args.get("asset_id"),
                                          request.args.get("outcome"), limit=500)
    cols = ["public_id", "started_at", "asset_name", "backup_filename", "backup_public_id",
            "outcome", "reason", "hash_match", "size_match", "structure_check",
            "structure_detail", "records_found", "duration_ms", "expected_sha256",
            "actual_sha256", "created_by"]
    audit.log("restore_tests_export", "success", detail=f"rows={len(rows)}")
    return _csv_response(f"restore_tests_{ts()[:10]}.csv", cols, rows)


@bp.post("/restore-tests")
@roles_required(*WRITE)
@rate_limit("restore_test", 20, 60)
def run_restore_test():
    d = _json()
    return jsonify(restoration.run_restore_test(str(d.get("backup_id", "")))), 201


@bp.get("/restore-tests/<test_id>")
@login_required
def restore_test(test_id):
    row = restoration.get_restore_test(test_id)
    if row is None:
        return jsonify({"error": {"code": "not_found", "message": "Restore test not found."}}), 404
    return jsonify(row)


# ---------------- objectives & report ----------------
@bp.get("/objectives")
@login_required
def list_objectives():
    rows = get_db().execute(
        "SELECT o.asset_id, a.name AS asset_name, o.rpo_minutes, o.rto_minutes, o.updated_by,"
        " o.updated_at FROM recovery_objectives o JOIN assets a ON a.id = o.asset_id"
        " ORDER BY a.name").fetchall()
    return jsonify({"objectives": [dict(r) for r in rows]})


@bp.put("/objectives/<int:asset_id>")
@roles_required("admin")
def put_objective(asset_id):
    d = _json()
    return jsonify(objectives.set_objective(asset_id, d.get("rpo_minutes"), d.get("rto_minutes")))


@bp.get("/report")
@login_required
def report():
    return jsonify(objectives.build_report(request.args.get("asset_id")))


@bp.get("/report.csv")
@login_required
def report_csv():
    rep = objectives.build_report(request.args.get("asset_id"))
    audit.log("rpo_rto_report_export", "success", detail=f"assets={len(rep['assets'])}")
    return _csv_response(f"rpo_rto_report_{ts()[:10]}.csv", objectives.REPORT_COLUMNS, rep["assets"])
