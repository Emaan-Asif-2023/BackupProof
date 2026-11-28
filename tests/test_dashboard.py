"""Member 4: dashboard page and API tests."""
import os

from app import db


def _register(operator, asset_id, name="ok.sql"):
    r = operator.post("/api/backups/register",
                      json={"source_file": name, "asset_id": asset_id, "retention_days": 30})
    assert r.status_code == 201, r.get_json()
    return r.get_json()["public_id"]


def test_dashboard_requires_login(client):
    assert client.get("/api/dashboard").status_code == 401
    r = client.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_dashboard_empty(admin):
    d = admin.get("/api/dashboard").get_json()
    assert d["totals"] == {"backups": 0, "expired": 0}
    assert d["health"] == {"verified": 0, "corrupted": 0, "missing": 0, "unverified": 0}
    assert d["verification_history"] == []


def test_unverified_then_verified(operator, asset_id):
    pid = _register(operator, asset_id)
    assert operator.get("/api/dashboard").get_json()["health"]["unverified"] == 1
    operator.post(f"/api/backups/{pid}/verify")
    d = operator.get("/api/dashboard").get_json()
    assert d["health"]["verified"] == 1 and d["health"]["unverified"] == 0
    assert d["verification_history"][0]["status"] == "verified"
    assert d["verification_history"][0]["backup_id"] == pid


def test_missing_backup_is_counted(app, operator, asset_id):
    pid = _register(operator, asset_id)
    with app.app_context():
        name = db.get_db().execute(
            "SELECT stored_filename FROM backups WHERE public_id=?", (pid,)).fetchone()[0]
    os.remove(os.path.join(app.config["STORAGE_DIR"], name))
    operator.post(f"/api/backups/{pid}/verify")
    d = operator.get("/api/dashboard").get_json()
    assert d["health"]["missing"] == 1


def test_corrupted_backup_is_counted(app, operator, asset_id):
    pid = _register(operator, asset_id)
    with app.app_context():
        name = db.get_db().execute(
            "SELECT stored_filename FROM backups WHERE public_id=?", (pid,)).fetchone()[0]
    with open(os.path.join(app.config["STORAGE_DIR"], name), "ab") as f:
        f.write(b"tampered")
    operator.post(f"/api/backups/{pid}/verify")
    d = operator.get("/api/dashboard").get_json()
    assert d["health"]["corrupted"] == 1


def test_expired_backup_is_counted(app, operator, asset_id):
    _register(operator, asset_id)
    with app.app_context():
        c = db.get_db()
        c.execute("UPDATE backups SET created_at='2020-01-01T00:00:00Z'")
        c.commit()
    assert operator.get("/api/dashboard").get_json()["totals"]["expired"] == 1


def test_alerts_visible_to_admin_only(app, client, admin, viewer):
    client.login("admin1", "wrong-password")          # creates a failure audit entry
    a = admin.get("/api/dashboard").get_json()
    assert a["alerts_24h"] >= 1
    assert any(x["action"] == "login" and x["outcome"] == "failure" for x in a["recent_alerts"])
    v = viewer.get("/api/dashboard").get_json()
    assert "recent_alerts" not in v and "alerts_24h" not in v


def test_dashboard_page_renders_for_all_roles(admin, operator, viewer):
    for c in (admin, operator, viewer):
        r = c.get("/dashboard")
        assert r.status_code == 200 and b"Dashboard" in r.data
    assert b"Security alerts" in admin.get("/dashboard").data
    assert b"Security alerts" not in viewer.get("/dashboard").data
