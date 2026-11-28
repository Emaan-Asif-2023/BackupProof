"""Member 3 – RPO / RTO calculation and reporting."""
import csv
import io
from datetime import datetime, timedelta, timezone

import pytest

from app.recovery.objectives import asset_report
from tests.recovery_helpers import audit_rows, set_created_at, upload

REPORT = "/api/recovery/report"
OBJ = "/api/recovery/objectives"
RT = "/api/recovery/restore-tests"


def _ago(**kw):
    return (datetime.now(timezone.utc) - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row(client, asset_id):
    return client.get(f"{REPORT}?asset_id={asset_id}").get_json()["assets"][0]


def test_asset_without_backups_is_unknown(viewer, asset_id):
    r = _row(viewer, asset_id)
    assert r["rpo_status"] == "unknown" and r["rto_status"] == "unknown"
    assert r["objective_source"] == "default" and r["rpo_objective_minutes"] == 1440


def test_untested_backup_is_at_risk_then_met_after_restore(operator, asset_id):
    upload(operator, asset_id)
    r = _row(operator, asset_id)
    assert r["rpo_status"] == "at_risk" and r["verified_rpo_minutes"] is None
    assert r["current_rpo_minutes"] < 5

    pid = operator.get("/api/backups").get_json()["backups"][0]["public_id"]
    operator.post(RT, json={"backup_id": pid})
    r = _row(operator, asset_id)
    assert r["rpo_status"] == "met" and r["rto_status"] == "met"
    assert r["verified_rpo_minutes"] is not None and r["measured_rto_seconds"] is not None
    assert r["restore_tests"] == r["restore_tests_passed"] == 1


def test_old_backup_breaches_rpo(app, admin, operator, asset_id):
    pid = upload(operator, asset_id)
    set_created_at(app, pid, _ago(hours=5))
    admin.c.put(f"{OBJ}/{asset_id}", json={"rpo_minutes": 60, "rto_minutes": 30},
                headers={"X-CSRF-Token": admin.token})
    r = _row(admin, asset_id)
    assert r["rpo_status"] == "breached" and r["objective_source"] == "custom"
    assert 295 <= r["current_rpo_minutes"] <= 305


def test_failed_restore_breaches_rto(admin, operator, asset_id):
    pid = upload(operator, asset_id)
    admin.post("/api/recovery/simulations", json={"backup_id": pid, "kind": "truncate"})
    operator.post(RT, json={"backup_id": pid})
    r = _row(operator, asset_id)
    assert r["rto_status"] == "breached" and r["last_restore_outcome"] == "failed"
    assert r["rpo_status"] == "at_risk"  # newest backup is recent but not proven restorable


def test_verified_rpo_uses_newest_passing_backup(app, admin, operator, asset_id):
    old = upload(operator, asset_id, "old.csv")
    set_created_at(app, old, _ago(hours=3))
    operator.post(RT, json={"backup_id": old})
    new = upload(operator, asset_id, "new.csv")
    admin.post("/api/recovery/simulations", json={"backup_id": new, "kind": "bit_flip"})
    operator.post(RT, json={"backup_id": new})
    r = _row(operator, asset_id)
    assert r["current_rpo_minutes"] < 5
    assert 175 <= r["verified_rpo_minutes"] <= 185  # only the old backup is proven good


def test_report_calculations_unit(app):
    now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    backups = [{"public_id": "a", "created_at": "2026-11-29T00:00:00Z"},
               {"public_id": "b", "created_at": "2026-11-29T10:00:00Z"},
               {"public_id": "c", "created_at": "2026-11-28T22:00:00Z"}]
    tests = [  # newest first
        {"backup_public_id": "b", "backup_created_at": "2026-11-29T10:00:00Z", "outcome": "passed",
         "duration_ms": 90_000, "finished_at": "2026-11-29T11:00:00Z"},
        {"backup_public_id": "a", "backup_created_at": "2026-11-29T00:00:00Z", "outcome": "passed",
         "duration_ms": 30_000, "finished_at": "2026-11-29T09:00:00Z"},
    ]
    with app.app_context():
        r = asset_report({"id": 1, "name": "X"}, {"rpo_minutes": 180, "rto_minutes": 1}, backups, tests, now)
    assert r["current_rpo_minutes"] == 120 and r["verified_rpo_minutes"] == 120
    assert r["worst_gap_minutes"] == 600  # 00:00 -> 10:00
    assert r["rpo_status"] == "met"
    assert r["measured_rto_seconds"] == 90 and r["avg_rto_seconds"] == 60 and r["max_rto_seconds"] == 90
    assert r["rto_status"] == "breached"  # 90 s > 1 minute objective


def test_deleted_backup_does_not_count_as_verified(app):
    now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    tests = [{"backup_public_id": "gone", "backup_created_at": "2026-11-29T11:00:00Z",
              "outcome": "passed", "duration_ms": 5, "finished_at": "2026-11-29T11:01:00Z"}]
    backups = [{"public_id": "kept", "created_at": "2026-11-29T11:30:00Z"}]
    with app.app_context():
        r = asset_report({"id": 1, "name": "X"}, None, backups, tests, now)
    assert r["verified_rpo_minutes"] is None and r["rpo_status"] == "at_risk"


def test_set_objectives_validation_and_rbac(admin, operator, viewer, asset_id):
    def put(c, body, aid=asset_id):
        return c.c.put(f"{OBJ}/{aid}", json=body, headers={"X-CSRF-Token": c.token})

    assert put(admin, {"rpo_minutes": 120, "rto_minutes": 15}).status_code == 200
    assert put(operator, {"rpo_minutes": 120, "rto_minutes": 15}).status_code == 403
    assert put(viewer, {"rpo_minutes": 120, "rto_minutes": 15}).status_code == 403
    for bad in ({"rpo_minutes": 0, "rto_minutes": 5}, {"rpo_minutes": "abc", "rto_minutes": 5},
                {"rpo_minutes": 10, "rto_minutes": 10**7}, {"rpo_minutes": True, "rto_minutes": 5},
                {"rpo_minutes": 1.5, "rto_minutes": 5}, {}):
        assert put(admin, bad).status_code == 400, bad
    assert put(admin, {"rpo_minutes": 1, "rto_minutes": 1}, aid=9999).status_code == 404
    objs = viewer.get(OBJ).get_json()["objectives"]
    assert objs == [{"asset_id": asset_id, "asset_name": "Finance DB", "rpo_minutes": 120,
                     "rto_minutes": 15, "updated_by": "admin1", "updated_at": objs[0]["updated_at"]}]


def test_objective_update_is_audited_and_upserts(app, admin, asset_id):
    for rpo in (30, 45):
        admin.c.put(f"{OBJ}/{asset_id}", json={"rpo_minutes": rpo, "rto_minutes": 10},
                    headers={"X-CSRF-Token": admin.token})
    assert _row(admin, asset_id)["rpo_objective_minutes"] == 45
    assert len(audit_rows(app, "recovery_objective_set")) == 2


def test_objectives_removed_with_asset(admin, asset_id):
    admin.c.put(f"{OBJ}/{asset_id}", json={"rpo_minutes": 30, "rto_minutes": 10},
                headers={"X-CSRF-Token": admin.token})
    assert admin.delete(f"/api/assets/{asset_id}").status_code == 200
    assert admin.get(OBJ).get_json()["objectives"] == []


def test_report_summary_and_csv_export(app, operator, asset_id):
    upload(operator, asset_id)
    rep = operator.get(REPORT).get_json()
    assert rep["summary"]["assets"] == 1 and rep["summary"]["rpo_at_risk"] == 1
    r = operator.get(REPORT + ".csv")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    rows = list(csv.DictReader(io.StringIO(r.get_data(as_text=True))))
    assert rows[0]["asset_name"] == "Finance DB" and rows[0]["rpo_status"] == "at_risk"
    assert audit_rows(app, "rpo_rto_report_export")


def test_report_requires_login_and_valid_filter(client, viewer):
    assert client.get(REPORT).status_code == 401
    assert client.get(REPORT + ".csv").status_code == 401
    assert viewer.get(f"{REPORT}?asset_id=x").status_code == 400


def test_overview_page(admin, viewer, operator, asset_id):
    upload(operator, asset_id)
    page = viewer.get("/recovery/")
    assert page.status_code == 200 and b"Finance DB" in page.data
    assert b"Set recovery objectives" not in page.data
    assert b"Set recovery objectives" in admin.get("/recovery/").data
    r = admin.c.post(f"/recovery/objectives/{asset_id}",
                     data={"csrf_token": admin.token, "rpo_minutes": "90", "rto_minutes": "20"})
    assert r.status_code == 302
    assert _row(admin, asset_id)["rpo_objective_minutes"] == 90
    assert viewer.c.post(f"/recovery/objectives/{asset_id}",
                         data={"csrf_token": viewer.token, "rpo_minutes": "1",
                               "rto_minutes": "1"}).status_code == 403
