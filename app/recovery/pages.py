"""Server-rendered pages for Member 3 (under /recovery). Same rules as the JSON API."""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .. import audit, services
from ..security import login_required, rate_limit, roles_required
from . import ensure_schema, objectives, restoration, simulation

bp = Blueprint("recovery", __name__, url_prefix="/recovery",
               template_folder="templates", static_folder="static")
WRITE = ("admin", "operator")


@bp.before_request
def _schema():
    ensure_schema()


def _fail(e):
    audit.log("request_rejected", "failure", target=request.path, detail=e.code)
    flash(e.message, "error")


def _backups():
    return services.search_backups(limit=500)


# ---------------- RPO / RTO overview ----------------
@bp.get("/")
@login_required
def overview():
    try:
        report = objectives.build_report(request.args.get("asset_id"))
    except services.ValidationError as e:
        _fail(e)
        report = objectives.build_report()
    return render_template("recovery/overview.html", report=report,
                           assets=services.list_assets(), asset_id=request.args.get("asset_id", ""))


@bp.post("/objectives/<int:asset_id>")
@roles_required("admin")
def set_objective(asset_id):
    try:
        objectives.set_objective(asset_id, request.form.get("rpo_minutes"),
                                 request.form.get("rto_minutes"))
        flash("Recovery objectives saved.", "ok")
    except services.ValidationError as e:
        _fail(e)
    return redirect(url_for("recovery.overview"))


# ---------------- restore testing ----------------
@bp.get("/restore")
@login_required
def restore():
    args = request.args
    try:
        tests = restoration.list_restore_tests(args.get("backup_id") or None,
                                               args.get("asset_id") or None,
                                               args.get("outcome") or None)
    except services.ValidationError as e:
        _fail(e)
        tests = restoration.list_restore_tests()
    return render_template("recovery/restore.html", backups=_backups(), tests=tests,
                           assets=services.list_assets(), asset_id=args.get("asset_id", ""),
                           outcome=args.get("outcome", ""))


@bp.post("/restore/<backup_id>")
@roles_required(*WRITE)
@rate_limit("restore_test", 20, 60)
def run_restore(backup_id):
    try:
        t = restoration.run_restore_test(backup_id)
        flash(f"Restore test {t['outcome']}: {t['reason']}", "ok" if t["outcome"] == "passed" else "error")
        return redirect(url_for("recovery.restore_detail", test_id=t["public_id"]))
    except services.ValidationError as e:
        _fail(e)
    return redirect(url_for("recovery.restore"))


@bp.get("/restore-tests/<test_id>")
@login_required
def restore_detail(test_id):
    try:
        t = restoration.get_restore_test(test_id)
    except services.ValidationError:
        t = None
    if t is None:
        from ..security import error_response
        return error_response(404, "not_found", "Restore test not found.")
    return render_template("recovery/restore_detail.html", t=t)


# ---------------- simulations ----------------
@bp.get("/simulations")
@roles_required(*WRITE)
def simulations():
    try:
        sims = simulation.list_simulations(status=request.args.get("status") or None)
    except services.ValidationError as e:
        _fail(e)
        sims = simulation.list_simulations()
    return render_template("recovery/simulations.html", sims=sims, backups=_backups(),
                           kinds=simulation.CORRUPTION_KINDS, scenarios=simulation.DELETE_SCENARIOS,
                           status=request.args.get("status", ""))


@bp.post("/simulations")
@roles_required("admin")
@rate_limit("simulation", 20, 60)
def run_simulation():
    try:
        s = simulation.run_corruption(request.form.get("backup_id", ""), request.form.get("kind", ""))
        flash(f"Simulation applied to {s['backup_filename']}: {s['detail']}. "
              "Run integrity verification or a restore test to see it detected.", "ok")
    except services.ValidationError as e:
        _fail(e)
    return redirect(url_for("recovery.simulations"))


@bp.post("/simulations/<sim_id>/revert")
@roles_required("admin")
@rate_limit("simulation", 20, 60)
def revert_simulation(sim_id):
    try:
        simulation.revert(sim_id)
        flash("Original backup file restored from the safety vault and verified.", "ok")
    except services.ValidationError as e:
        _fail(e)
    return redirect(url_for("recovery.simulations"))


@bp.post("/simulations/unauthorized-delete")
@roles_required("admin")
@rate_limit("simulation", 20, 60)
def unauthorized_delete():
    try:
        s = simulation.run_unauthorized_delete(request.form.get("backup_id", ""),
                                               request.form.get("scenario", ""))
        flash(f"Deletion attempt {s['status'].upper()}: {s['detail']}",
              "ok" if s["status"] == "blocked" else "error")
    except services.ValidationError as e:
        _fail(e)
    return redirect(url_for("recovery.simulations"))
