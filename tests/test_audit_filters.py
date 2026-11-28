"""Member 4: audit log search, filtering, pagination and access control."""


def _seed_events(client, operator, asset_id):
    client.login("admin1", "wrong-password")                       # login failure
    r = operator.post("/api/backups/register",
                      json={"source_file": "ok.sql", "asset_id": asset_id, "retention_days": 30})
    pid = r.get_json()["public_id"]
    operator.post(f"/api/backups/{pid}/verify")                    # verify success
    return pid


def test_audit_api_requires_admin(client, operator, viewer):
    assert client.get("/api/audit").status_code == 401
    assert operator.get("/api/audit").status_code == 403
    assert viewer.get("/api/audit").status_code == 403


def test_audit_page_requires_admin(operator):
    assert operator.get("/audit").status_code == 403


def test_filter_by_outcome(client, admin, operator, asset_id):
    _seed_events(client, operator, asset_id)
    d = admin.get("/api/audit?outcome=failure").get_json()
    assert d["total"] >= 1 and all(r["outcome"] == "failure" for r in d["rows"])


def test_filter_by_action_and_actor(client, admin, operator, asset_id):
    pid = _seed_events(client, operator, asset_id)
    d = admin.get("/api/audit?action=backup_integrity_verify&actor=op1").get_json()
    assert d["total"] == 1 and d["rows"][0]["target"] == pid


def test_search_text(client, admin, operator, asset_id):
    pid = _seed_events(client, operator, asset_id)
    d = admin.get(f"/api/audit?q={pid[:12]}").get_json()
    assert d["total"] >= 1 and all(pid[:12] in (r["target"] or "") + (r["detail"] or "") for r in d["rows"])


def test_date_range(admin, operator, asset_id, client):
    _seed_events(client, operator, asset_id)
    assert admin.get("/api/audit?date_from=2999-01-01").get_json()["total"] == 0
    assert admin.get("/api/audit?date_to=2000-01-01").get_json()["total"] == 0
    assert admin.get("/api/audit?date_from=2000-01-01&date_to=2999-12-31").get_json()["total"] >= 1


def test_pagination(client, admin, operator, asset_id):
    _seed_events(client, operator, asset_id)
    d = admin.get("/api/audit?per_page=2&page=1").get_json()
    assert len(d["rows"]) == 2 and d["pages"] >= 2
    d2 = admin.get("/api/audit?per_page=2&page=2").get_json()
    assert d["rows"][0]["id"] != d2["rows"][0]["id"]


def test_invalid_filters_rejected(admin):
    for qs in ("outcome=bogus", "date_from=not-a-date", "date_from=2026-13-40",
               "date_from=2026-02-01&date_to=2026-01-01", "per_page=0", "per_page=9999", "page=abc"):
        r = admin.get("/api/audit?" + qs)
        assert r.status_code == 400, qs
        assert r.get_json()["error"]["code"] == "invalid_filter"


def test_injection_and_wildcards_are_safe(admin):
    for q in ("' OR 1=1 --", "%", "_", "\\", "'; DROP TABLE audit_log; --"):
        r = admin.get("/api/audit", query_string={"q": q})
        assert r.status_code == 200
    assert admin.get("/api/audit").get_json()["total"] >= 0   # table still exists


def test_percent_is_literal_not_wildcard(admin):
    assert admin.get("/api/audit", query_string={"q": "%"}).get_json()["total"] == 0


def test_audit_page_renders_filters(client, admin, operator, asset_id):
    _seed_events(client, operator, asset_id)
    r = admin.get("/audit?outcome=failure")
    assert r.status_code == 200
    assert b"matching record(s)" in r.data and b"backup_integrity_verify" not in r.data.split(b"<tbody>")[1]


def test_audit_page_bad_filter_does_not_crash(admin):
    r = admin.get("/audit?outcome=bogus")
    assert r.status_code == 200 and b"outcome must be one of" in r.data


def test_audit_log_still_append_only(app):
    import sqlite3
    from app import db
    with app.app_context():
        c = db.get_db()
        c.execute("INSERT INTO audit_log (actor, action, outcome) VALUES ('t','x','success')")
        c.commit()
        for sql in ("UPDATE audit_log SET actor='z'", "DELETE FROM audit_log"):
            try:
                c.execute(sql); c.commit(); assert False, "audit log was modified"
            except sqlite3.DatabaseError:
                c.rollback()
