"""Member 4: CSV report exports (access control, filters, CSV-injection safety, auditing)."""
import csv
import io
import os

from app import audit_query, db

SEC = "/api/reports/security.csv"
VER = "/api/reports/verification.csv"
HEALTH = "/api/reports/backup-health.csv"


def _rows(resp):
    text = resp.data.decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text)))


def _register(operator, asset_id):
    r = operator.post("/api/backups/register",
                      json={"source_file": "ok.sql", "asset_id": asset_id, "retention_days": 30})
    return r.get_json()["public_id"]


def test_reports_require_login(client):
    for url in (SEC, VER, HEALTH):
        assert client.get(url).status_code == 401


def test_viewer_cannot_export(viewer):
    for url in (SEC, VER, HEALTH):
        assert viewer.get(url).status_code == 403
    assert viewer.get("/reports").status_code == 403


def test_operator_access_levels(operator):
    assert operator.get(SEC).status_code == 403          # security log is admin-only
    assert operator.get(VER).status_code == 200
    assert operator.get(HEALTH).status_code == 200
    assert operator.get("/reports").status_code == 200


def test_security_csv_format_and_filter(client, admin):
    client.login("admin1", "wrong-password")
    r = admin.get(SEC + "?outcome=failure")
    assert r.status_code == 200
    assert r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    assert r.headers["Cache-Control"] == "no-store"
    rows = _rows(r)
    assert rows[0] == ["id", "time_utc", "actor", "action", "outcome", "target", "details", "ip"]
    assert len(rows) >= 2 and all(row[4] == "failure" for row in rows[1:])


def test_invalid_filter_rejected(admin):
    for qs in ("outcome=bogus", "date_from=nope", "date_from=2026-05-01&date_to=2026-01-01"):
        r = admin.get(SEC + "?" + qs)
        assert r.status_code == 400 and r.get_json()["error"]["code"] == "invalid_filter"
    assert admin.get(VER + "?outcome=bogus").status_code == 400


def test_csv_injection_is_neutralised(client, admin):
    client.login("=HYPERLINK(\"http://x\")", "wrong-password")
    rows = _rows(admin.get(SEC + "?outcome=failure"))
    actors = [row[2] for row in rows[1:]]
    assert any(a.startswith("'=") for a in actors)
    assert not any(a.startswith("=") for a in actors)


def test_verification_report_only_verifications(operator, asset_id, admin):
    pid = _register(operator, asset_id)
    operator.post(f"/api/backups/{pid}/verify")
    rows = _rows(admin.get(VER))
    assert rows[0][:5] == ["id", "time_utc", "backup_id", "filename", "result"]
    assert len(rows) == 2
    assert rows[1][2] == pid and rows[1][3] == "ok.sql" and rows[1][4] == "verified"


def test_backup_health_report(app, operator, asset_id, admin):
    pid = _register(operator, asset_id)
    first = _rows(admin.get(HEALTH))[1]
    assert first[0] == pid and first[9] == "unverified" and first[8] == "no"
    operator.post(f"/api/backups/{pid}/verify")
    with app.app_context():
        c = db.get_db()
        c.execute("UPDATE backups SET created_at='2020-01-01T00:00:00Z'")
        c.commit()
    row = _rows(admin.get(HEALTH))[1]
    assert row[9] == "verified" and row[8] == "yes" and row[10]


def test_missing_file_shows_in_health_report(app, operator, asset_id, admin):
    pid = _register(operator, asset_id)
    with app.app_context():
        name = db.get_db().execute("SELECT stored_filename FROM backups WHERE public_id=?",
                                   (pid,)).fetchone()[0]
    os.remove(os.path.join(app.config["STORAGE_DIR"], name))
    operator.post(f"/api/backups/{pid}/verify")
    assert _rows(admin.get(HEALTH))[1][9] == "missing"


def test_exports_are_audited(admin):
    admin.get(SEC)
    admin.get(HEALTH)
    d = admin.get("/api/audit?action=report_export").get_json()
    details = " ".join(r["detail"] for r in d["rows"])
    assert d["total"] == 2 and "report=security" in details and "report=backup-health" in details


def test_row_cap_is_enforced(monkeypatch, client, admin):
    monkeypatch.setattr(audit_query, "EXPORT_LIMIT", 2)
    for _ in range(3):
        client.login("admin1", "wrong-password")
    r = admin.get(SEC)
    assert len(_rows(r)) == 3 and r.headers["X-Rows-Truncated"] == "true"


def test_reports_page_content(admin, operator):
    assert b"Security report" in admin.get("/reports").data
    assert b"Security report" not in operator.get("/reports").data
    assert b"Backup health report" in operator.get("/reports").data
