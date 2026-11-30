"""Member 3 – safe corruption, missing-file and unauthorized-deletion simulations."""
import hashlib
import os
from datetime import datetime, timedelta, timezone

import pytest

from tests.recovery_helpers import audit_rows, set_created_at, stored_path, upload

SIM = "/api/recovery/simulations"


@pytest.fixture()
def backup_id(operator, asset_id):
    return upload(operator, asset_id)


def _verify(client, pid):
    return client.post(f"/api/backups/{pid}/verify").get_json()["status"]


@pytest.mark.parametrize("kind", ["bit_flip", "truncate", "ransomware_encrypt"])
def test_corruption_is_detected_by_integrity_check_and_revertible(app, admin, backup_id, kind):
    path = stored_path(app, backup_id)
    original = open(path, "rb").read()

    r = admin.post(SIM, json={"backup_id": backup_id, "kind": kind})
    assert r.status_code == 201, r.get_json()
    sim = r.get_json()
    assert sim["status"] == "active" and sim["revertible"]
    assert sim["sha256_before"] == hashlib.sha256(original).hexdigest()
    assert sim["sha256_after"] != sim["sha256_before"]
    assert "vault_filename" not in sim  # internal path is not exposed
    assert open(path, "rb").read() == original
    assert _verify(admin, backup_id) == "corrupted"

    r = admin.post(f"{SIM}/{sim['public_id']}/revert")
    assert r.status_code == 200 and r.get_json()["status"] == "reverted"
    assert open(path, "rb").read() == original
    assert _verify(admin, backup_id) == "verified"


def test_missing_file_simulation(app, admin, backup_id):
    path = stored_path(app, backup_id)
    sim = admin.post(SIM, json={"backup_id": backup_id, "kind": "delete_file"}).get_json()
    assert os.path.exists(path)
    assert _verify(admin, backup_id) == "missing"
    admin.post(f"{SIM}/{sim['public_id']}/revert")
    assert _verify(admin, backup_id) == "verified"


def test_vault_keeps_verified_original_and_is_cleaned_after_revert(app, admin, backup_id):
    sim = admin.post(SIM, json={"backup_id": backup_id, "kind": "bit_flip"}).get_json()
    vault = app.config["SIM_VAULT_DIR"]
    files = os.listdir(vault)
    assert len(files) == 2
    original = next(f for f in files if f.endswith(".orig"))
    digest = hashlib.sha256(open(os.path.join(vault, original), "rb").read()).hexdigest()
    assert digest == sim["sha256_before"]
    admin.post(f"{SIM}/{sim['public_id']}/revert")
    assert os.listdir(vault) == []


def test_only_one_active_simulation_per_backup(admin, backup_id):
    assert admin.post(SIM, json={"backup_id": backup_id, "kind": "truncate"}).status_code == 201
    r = admin.post(SIM, json={"backup_id": backup_id, "kind": "bit_flip"})
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "simulation_active"


def test_revert_twice_rejected(admin, backup_id):
    sim = admin.post(SIM, json={"backup_id": backup_id, "kind": "truncate"}).get_json()
    assert admin.post(f"{SIM}/{sim['public_id']}/revert").status_code == 200
    assert admin.post(f"{SIM}/{sim['public_id']}/revert").status_code == 409


def test_revert_refuses_tampered_vault(app, admin, backup_id):
    sim = admin.post(SIM, json={"backup_id": backup_id, "kind": "truncate"}).get_json()
    vault = app.config["SIM_VAULT_DIR"]
    with open(os.path.join(vault, next(f for f in os.listdir(vault) if f.endswith(".orig"))), "wb") as f:
        f.write(b"attacker replaced the safety copy")
    r = admin.post(f"{SIM}/{sim['public_id']}/revert")
    assert r.status_code == 500 and r.get_json()["error"]["code"] == "vault_invalid"


def test_simulation_input_validation(admin, backup_id):
    assert admin.post(SIM, json={"backup_id": backup_id, "kind": "rm -rf"}).status_code == 400
    assert admin.post(SIM, json={"backup_id": "../../etc/passwd", "kind": "bit_flip"}).status_code == 400
    assert admin.post(SIM, json={"backup_id": "0" * 32, "kind": "bit_flip"}).status_code == 404
    assert admin.post(SIM, data="not json", content_type="text/plain").status_code == 400
    assert admin.post(f"{SIM}/{'0' * 32}/revert").status_code == 404
    assert admin.post(f"{SIM}/bad-id/revert").status_code == 400


def test_simulation_rbac(client, viewer, operator, backup_id):
    body = {"backup_id": backup_id, "kind": "bit_flip"}
    assert client.post(SIM, json=body).status_code == 401
    assert viewer.post(SIM, json=body).status_code == 403
    assert operator.post(SIM, json=body).status_code == 403
    assert viewer.get(SIM).status_code == 403
    assert operator.get(SIM).status_code == 200


def test_simulation_requires_csrf(admin, backup_id):
    r = admin.c.post(SIM, json={"backup_id": backup_id, "kind": "bit_flip"})  # no header
    assert r.status_code == 403


def test_simulation_can_be_disabled(app, admin, backup_id):
    app.config["SIMULATION_ENABLED"] = False
    r = admin.post(SIM, json={"backup_id": backup_id, "kind": "bit_flip"})
    assert r.status_code == 403 and r.get_json()["error"]["code"] == "simulation_disabled"


def test_simulations_are_audited(app, admin, backup_id):
    sim = admin.post(SIM, json={"backup_id": backup_id, "kind": "bit_flip"}).get_json()
    admin.post(f"{SIM}/{sim['public_id']}/revert")
    assert audit_rows(app, "simulation_run")[-1]["target"] == backup_id
    assert audit_rows(app, "simulation_revert")[-1]["outcome"] == "success"


def test_list_simulations_with_filter(admin, backup_id):
    admin.post(SIM, json={"backup_id": backup_id, "kind": "bit_flip"})
    data = admin.get(f"{SIM}?status=active").get_json()
    assert len(data["simulations"]) == 1 and "bit_flip" in data["kinds"]
    assert admin.get(f"{SIM}?status=reverted").get_json()["simulations"] == []
    assert admin.get(f"{SIM}?status=bogus").status_code == 400


# ---------------- unauthorized deletion ----------------
UD = SIM + "/unauthorized-delete"


@pytest.mark.parametrize("scenario,role", [("viewer_delete", "viewer"), ("operator_delete", "operator")])
def test_unauthorized_role_delete_blocked(app, admin, backup_id, scenario, role):
    r = admin.post(UD, json={"backup_id": backup_id, "scenario": scenario})
    assert r.status_code == 201
    res = r.get_json()
    assert res["status"] == "blocked" and "403" in res["detail"]
    assert admin.get(f"/api/backups/{backup_id}").status_code == 200  # still there
    denied = [a for a in audit_rows(app, "access_denied") if a["actor"] == f"simulated-{role}"]
    assert denied, "the real RBAC control should have logged the denial"


def test_admin_delete_within_retention_blocked(admin, backup_id):
    res = admin.post(UD, json={"backup_id": backup_id, "scenario": "admin_within_retention"}).get_json()
    assert res["status"] == "blocked" and "409" in res["detail"]
    assert admin.get(f"/api/backups/{backup_id}").status_code == 200


def test_admin_delete_after_retention_reported_but_not_executed(app, admin, backup_id):
    old = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    set_created_at(app, backup_id, old)
    res = admin.post(UD, json={"backup_id": backup_id, "scenario": "admin_within_retention"}).get_json()
    assert res["status"] == "allowed" and "NOT executed" in res["detail"]
    assert admin.get(f"/api/backups/{backup_id}").status_code == 200
    assert os.path.exists(stored_path(app, backup_id))


def test_audit_log_tamper_blocked(app, admin, backup_id):
    before = audit_rows(app)
    res = admin.post(UD, json={"backup_id": backup_id, "scenario": "audit_log_tamper"}).get_json()
    assert res["status"] == "blocked"
    after = audit_rows(app)
    assert after[:len(before)] == before  # no existing row changed or removed


def test_unauthorized_delete_validation_and_rbac(viewer, admin, backup_id):
    assert admin.post(UD, json={"backup_id": backup_id, "scenario": "nuke"}).status_code == 400
    assert viewer.post(UD, json={"backup_id": backup_id, "scenario": "viewer_delete"}).status_code == 403


# ---------------- pages ----------------
def test_simulation_page_flow(app, admin, backup_id):
    page = admin.get("/recovery/simulations")
    assert page.status_code == 200 and b"Safe attack simulations" in page.data
    r = admin.c.post("/recovery/simulations",
                     data={"csrf_token": admin.token, "backup_id": backup_id, "kind": "truncate"})
    assert r.status_code == 302
    assert b"Revert" in admin.get("/recovery/simulations").data


def test_simulation_page_hidden_from_viewer(viewer):
    assert viewer.get("/recovery/simulations").status_code == 403
