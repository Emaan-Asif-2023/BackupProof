"""Member 2: retention policy management, assignment, expiry detection and scan."""
from datetime import datetime, timedelta, timezone

from app import db


def _register(operator, asset_id, days=30):
    r = operator.post("/api/backups/register",
                      json={"source_file": "ok.sql", "asset_id": asset_id, "retention_days": days})
    assert r.status_code == 201, r.get_json()
    return r.get_json()["public_id"]


def _created(app, pid, days_ago):
    ts = (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with app.app_context():
        c = db.get_db()
        c.execute("UPDATE backups SET created_at=? WHERE public_id=?", (ts, pid))
        c.commit()


def _put(client, url, **kw):
    """conftest.Client has no put(); same CSRF header handling."""
    return client.c.put(url, headers=client._h(), **kw)


def _policy(admin, name="Finance 90", days=90):
    r = admin.post("/api/retention/policies", json={"name": name, "retention_days": days})
    assert r.status_code == 201, r.get_json()
    return r.get_json()["id"]


# ---------------------------------------------------------------- access control
def test_requires_login(client):
    assert client.get("/api/retention/policies").status_code == 401
    assert client.get("/api/retention/expiry").status_code == 401
    assert client.post("/api/retention/scan").status_code == 401


def test_only_admin_manages_policies(operator, viewer, admin):
    body = {"name": "P1", "retention_days": 10}
    assert operator.post("/api/retention/policies", json=body).status_code == 403
    assert viewer.post("/api/retention/policies", json=body).status_code == 403
    pid = _policy(admin)
    assert operator.patch(f"/api/retention/policies/{pid}", json={"retention_days": 5}).status_code == 403
    assert operator.delete(f"/api/retention/policies/{pid}").status_code == 403


def test_all_roles_can_read(admin, operator, viewer):
    _policy(admin)
    for c in (admin, operator, viewer):
        assert c.get("/api/retention/policies").status_code == 200
        assert c.get("/api/retention/expiry").status_code == 200


# ---------------------------------------------------------------- policy CRUD
def test_create_list_update_delete(admin):
    pid = _policy(admin, "Short", 7)
    pols = admin.get("/api/retention/policies").get_json()["policies"]
    assert [p["name"] for p in pols] == ["Short"] and pols[0]["retention_days"] == 7
    assert admin.patch(f"/api/retention/policies/{pid}",
                       json={"retention_days": 14, "description": "two weeks"}).status_code == 200
    p = admin.get("/api/retention/policies").get_json()["policies"][0]
    assert p["retention_days"] == 14 and p["description"] == "two weeks"
    assert admin.delete(f"/api/retention/policies/{pid}").status_code == 200
    assert admin.get("/api/retention/policies").get_json()["policies"] == []


def test_validation(admin):
    bad = [{"name": "", "retention_days": 10}, {"name": "ok", "retention_days": 0},
           {"name": "ok", "retention_days": 99999}, {"name": "ok", "retention_days": "abc"},
           {"name": "<script>", "retention_days": 10}, {"name": "x" * 65, "retention_days": 10},
           {"name": "ok", "retention_days": 10, "description": "d" * 201}, {}]
    for body in bad:
        r = admin.post("/api/retention/policies", json=body)
        assert r.status_code == 400, body


def test_duplicate_name_rejected_case_insensitive(admin):
    _policy(admin, "Gold", 30)
    assert admin.post("/api/retention/policies",
                      json={"name": "gold", "retention_days": 5}).status_code == 409


def test_unknown_policy_404(admin):
    assert admin.patch("/api/retention/policies/999", json={"retention_days": 5}).status_code == 404
    assert admin.delete("/api/retention/policies/999").status_code == 404


# ---------------------------------------------------------------- assignment
def test_assign_and_unassign(admin, operator, viewer, asset_id):
    pid = _policy(admin)
    assert _put(viewer, f"/api/retention/assignments/{asset_id}", json={"policy_id": pid}).status_code == 403
    assert _put(operator, f"/api/retention/assignments/{asset_id}", json={"policy_id": pid}).status_code == 200
    assert admin.get("/api/retention/policies").get_json()["policies"][0]["assets_using"] == 1
    assert _put(operator, f"/api/retention/assignments/{asset_id}", json={"policy_id": None}).status_code == 403
    assert _put(admin, f"/api/retention/assignments/{asset_id}", json={"policy_id": None}).status_code == 200
    assert admin.get("/api/retention/policies").get_json()["policies"][0]["assets_using"] == 0


def test_assign_unknown_asset_or_policy(admin, operator, asset_id):
    pid = _policy(admin)
    assert _put(operator, "/api/retention/assignments/9999", json={"policy_id": pid}).status_code == 404
    assert _put(operator, f"/api/retention/assignments/{asset_id}", json={"policy_id": 9999}).status_code == 404
    assert _put(operator, f"/api/retention/assignments/{asset_id}", json={"policy_id": "x"}).status_code == 400


def test_cannot_delete_policy_in_use(admin, operator, asset_id):
    pid = _policy(admin)
    _put(operator, f"/api/retention/assignments/{asset_id}", json={"policy_id": pid})
    r = admin.delete(f"/api/retention/policies/{pid}")
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "policy_in_use"


# ---------------------------------------------------------------- expiry detection
def test_expiry_states(app, admin, operator, asset_id):
    active = _register(operator, asset_id, 30)
    soon = _register(operator, asset_id, 30)
    expired = _register(operator, asset_id, 30)
    _created(app, soon, 27)      # 3 days left
    _created(app, expired, 31)   # 1 day past
    d = admin.get("/api/retention/expiry").get_json()
    state = {b["backup_id"]: b["state"] for b in d["backups"]}
    assert state == {active: "active", soon: "expiring_soon", expired: "expired"}
    s = d["summary"]
    assert (s["total"], s["active"], s["expiring_soon"], s["expired"]) == (3, 1, 1, 1)


def test_expiry_state_filter_and_validation(app, admin, operator, asset_id):
    _register(operator, asset_id)
    exp = _register(operator, asset_id)
    _created(app, exp, 40)
    d = admin.get("/api/retention/expiry?state=expired").get_json()
    assert [b["backup_id"] for b in d["backups"]] == [exp] and d["summary"]["total"] == 2
    assert admin.get("/api/retention/expiry?state=bogus").status_code == 400


def test_policy_compliance(admin, operator, asset_id):
    pid = _policy(admin, "Ninety", 90)
    short = _register(operator, asset_id, 30)
    assert admin.get("/api/retention/expiry").get_json()["backups"][0]["compliance"] == "no_policy"
    _put(operator, f"/api/retention/assignments/{asset_id}", json={"policy_id": pid})
    d = admin.get("/api/retention/expiry").get_json()
    row = d["backups"][0]
    assert row["backup_id"] == short and row["compliance"] == "below_policy"
    assert row["policy"] == "Ninety" and row["policy_days"] == 90 and d["summary"]["below_policy"] == 1
    long_ = _register(operator, asset_id, 120)
    rows = {b["backup_id"]: b["compliance"] for b in admin.get("/api/retention/expiry").get_json()["backups"]}
    assert rows[long_] == "compliant"


def test_scan_is_audited(admin, operator, viewer, asset_id):
    _register(operator, asset_id)
    assert viewer.post("/api/retention/scan").status_code == 403
    r = operator.post("/api/retention/scan")
    assert r.status_code == 200 and r.get_json()["total"] == 1
    log = admin.get("/api/audit?action=retention_scan").get_json()
    assert log["total"] == 1 and "total=1" in log["rows"][0]["detail"]


def test_policy_changes_are_audited(admin, operator, asset_id):
    pid = _policy(admin)
    _put(operator, f"/api/retention/assignments/{asset_id}", json={"policy_id": pid})
    actions = {r["action"] for r in admin.get("/api/audit?per_page=200").get_json()["rows"]}
    assert {"retention_policy_create", "retention_policy_assign"} <= actions


# ---------------------------------------------------------------- pages
def test_retention_page_renders_for_all_roles(admin, operator, viewer):
    for c in (admin, operator, viewer):
        r = c.get("/retention")
        assert r.status_code == 200 and b"Retention policies" in r.data
    assert b"New policy" in admin.get("/retention").data
    assert b"New policy" not in viewer.get("/retention").data
    assert b"Run expiry scan" not in viewer.get("/retention").data


def test_page_forms_work(client, admin, asset_id):
    tok = admin.get("/retention").data.decode().split('name="csrf_token" value="')[1].split('"')[0]
    r = admin.c.post("/retention/policies", data={"csrf_token": tok, "name": "FromPage",
                                                  "retention_days": "45"})
    assert r.status_code == 302
    assert admin.get("/api/retention/policies").get_json()["policies"][0]["name"] == "FromPage"
    r = admin.c.post("/retention/policies", data={"csrf_token": tok, "name": "Bad",
                                                  "retention_days": "0"}, follow_redirects=True)
    assert b"between 1 and 3650" in r.data
    assert admin.c.post("/retention/policies", data={"name": "NoCsrf", "retention_days": "5"}).status_code == 403


def test_page_bad_state_filter_does_not_crash(admin):
    r = admin.get("/retention?state=bogus")
    assert r.status_code == 200 and b"state must be one of" in r.data
