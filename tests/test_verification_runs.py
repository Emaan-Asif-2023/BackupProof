"""Member 2: saved verification history (append-only) and its API/page."""
import os
import sqlite3

from app import db


def _register(operator, asset_id):
    r = operator.post("/api/backups/register",
                      json={"source_file": "ok.sql", "asset_id": asset_id, "retention_days": 30})
    return r.get_json()["public_id"]


def _stored(app, pid):
    with app.app_context():
        name = db.get_db().execute("SELECT stored_filename FROM backups WHERE public_id=?",
                                   (pid,)).fetchone()[0]
    return os.path.join(app.config["STORAGE_DIR"], name)


def test_requires_login(client):
    assert client.get("/api/verification-runs").status_code == 401
    assert client.get("/verification").status_code == 302


def test_verified_run_is_saved(operator, asset_id, viewer):
    pid = _register(operator, asset_id)
    operator.post(f"/api/backups/{pid}/verify")
    d = viewer.get("/api/verification-runs").get_json()
    assert d["total"] == 1
    r = d["rows"][0]
    assert r["backup_public_id"] == pid and r["status"] == "verified" and r["verified_by"] == "op1"
    assert r["filename"] == "ok.sql" and r["expected_sha256"] == r["actual_sha256"]


def test_corrupted_run_records_both_hashes(app, operator, asset_id, admin):
    pid = _register(operator, asset_id)
    with open(_stored(app, pid), "ab") as f:
        f.write(b"tamper")
    operator.post(f"/api/backups/{pid}/verify")
    r = admin.get("/api/verification-runs?status=corrupted").get_json()["rows"][0]
    assert r["expected_sha256"] != r["actual_sha256"] and r["actual_sha256"]


def test_missing_run_has_no_actual_hash(app, operator, asset_id, admin):
    pid = _register(operator, asset_id)
    os.remove(_stored(app, pid))
    operator.post(f"/api/backups/{pid}/verify")
    r = admin.get("/api/verification-runs?status=missing").get_json()["rows"][0]
    assert r["status"] == "missing" and r["actual_sha256"] is None


def test_filters_and_pagination(app, operator, asset_id, admin):
    a, b = _register(operator, asset_id), _register(operator, asset_id)
    for _ in range(2):
        operator.post(f"/api/backups/{a}/verify")
    os.remove(_stored(app, b))
    operator.post(f"/api/backups/{b}/verify")
    assert admin.get("/api/verification-runs").get_json()["total"] == 3
    assert admin.get(f"/api/verification-runs?backup_id={a}").get_json()["total"] == 2
    assert admin.get("/api/verification-runs?status=missing").get_json()["total"] == 1
    assert admin.get("/api/verification-runs?date_from=2999-01-01").get_json()["total"] == 0
    p = admin.get("/api/verification-runs?per_page=2").get_json()
    assert len(p["rows"]) == 2 and p["pages"] == 2


def test_invalid_filters(admin):
    for qs in ("status=bogus", "backup_id=ZZZ!", "date_from=x", "per_page=0", "page=abc",
               "date_from=2026-05-01&date_to=2026-01-01"):
        assert admin.get("/api/verification-runs?" + qs).status_code == 400, qs


def test_history_survives_backup_deletion(app, operator, asset_id, admin):
    pid = _register(operator, asset_id)
    operator.post(f"/api/backups/{pid}/verify")
    with app.app_context():                       # make it past retention so it may be deleted
        c = db.get_db()
        c.execute("UPDATE backups SET created_at='2020-01-01T00:00:00Z' WHERE public_id=?", (pid,))
        c.commit()
    assert admin.delete(f"/api/backups/{pid}").status_code == 200
    d = admin.get("/api/verification-runs").get_json()
    assert d["total"] == 1 and d["rows"][0]["backup_public_id"] == pid and d["rows"][0]["filename"] is None


def test_runs_table_is_append_only(app, operator, asset_id):
    pid = _register(operator, asset_id)
    operator.post(f"/api/backups/{pid}/verify")
    with app.app_context():
        c = db.get_db()
        for sql in ("UPDATE verification_runs SET status='verified'", "DELETE FROM verification_runs"):
            try:
                c.execute(sql); c.commit(); assert False, "verification_runs was modified"
            except sqlite3.DatabaseError:
                c.rollback()


def test_page_renders(operator, asset_id, viewer):
    pid = _register(operator, asset_id)
    operator.post(f"/api/backups/{pid}/verify")
    r = viewer.get("/verification")
    assert r.status_code == 200 and b"ok.sql" in r.data and b"verified" in r.data
    assert b"must be one of" in viewer.get("/verification?status=bogus").data
