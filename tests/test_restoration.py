"""Member 3 – restoration testing and data-accuracy verification."""
import csv
import io
import os
import zipfile

import pytest

from app.recovery.common import csv_safe
from tests.recovery_helpers import audit_rows, stored_path, upload

RT = "/api/recovery/restore-tests"
SIM = "/api/recovery/simulations"


def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("data/customers.csv", "id,name\n1,a\n")
        z.writestr("data/orders.csv", "id,total\n1,10\n")
    return buf.getvalue()


def test_clean_backup_restores_and_matches(app, operator, asset_id):
    pid = upload(operator, asset_id)
    r = operator.post(RT, json={"backup_id": pid})
    assert r.status_code == 201, r.get_json()
    t = r.get_json()
    assert t["outcome"] == "passed"
    assert t["hash_match"] and t["size_match"]
    assert t["actual_sha256"] == t["expected_sha256"]
    assert t["structure_check"] == "ok" and t["records_found"] == 3  # header + 2 rows
    assert t["duration_ms"] >= 0 and t["asset_name"] == "Finance DB"
    assert os.listdir(app.config["RESTORE_DIR"]) == []  # sandbox cleaned up


def test_restore_never_touches_original(app, operator, asset_id):
    pid = upload(operator, asset_id)
    path = stored_path(app, pid)
    before = open(path, "rb").read()
    operator.post(RT, json={"backup_id": pid})
    assert open(path, "rb").read() == before


@pytest.mark.parametrize("kind", ["bit_flip", "truncate", "ransomware_encrypt"])
def test_restore_detects_simulated_corruption(admin, operator, asset_id, kind):
    pid = upload(operator, asset_id)
    admin.post(SIM, json={"backup_id": pid, "kind": kind})
    t = operator.post(RT, json={"backup_id": pid}).get_json()
    assert t["outcome"] == "failed" and not t["hash_match"]
    assert t["structure_check"] == "skipped"


def test_restore_detects_missing_file(admin, operator, asset_id):
    pid = upload(operator, asset_id)
    admin.post(SIM, json={"backup_id": pid, "kind": "delete_file"})
    t = operator.post(RT, json={"backup_id": pid}).get_json()
    assert t["outcome"] == "failed" and t["actual_sha256"] is None
    assert "missing" in t["reason"].lower()


def test_restore_passes_again_after_revert(admin, operator, asset_id):
    pid = upload(operator, asset_id)
    sim = admin.post(SIM, json={"backup_id": pid, "kind": "bit_flip"}).get_json()
    assert operator.post(RT, json={"backup_id": pid}).get_json()["outcome"] == "failed"
    admin.post(f"{SIM}/{sim['public_id']}/revert")
    assert operator.post(RT, json={"backup_id": pid}).get_json()["outcome"] == "passed"


def test_data_accuracy_catches_unusable_csv(operator, asset_id):
    # checksum matches its own baseline, but the data itself is not consistent
    pid = upload(operator, asset_id, "broken.csv", b"id,name\n1,alice,extra\n2\n")
    t = operator.post(RT, json={"backup_id": pid}).get_json()
    assert t["hash_match"] and t["structure_check"] == "failed" and t["outcome"] == "failed"


def test_zip_archive_checked(operator, asset_id):
    good = operator.post(RT, json={"backup_id": upload(operator, asset_id, "db.zip", _zip_bytes())}).get_json()
    assert good["outcome"] == "passed" and good["records_found"] == 2
    bad = operator.post(RT, json={"backup_id": upload(operator, asset_id, "b.zip", b"PK\x03\x04garbage")}).get_json()
    assert bad["outcome"] == "failed" and bad["structure_check"] == "failed"


def test_sql_and_unknown_formats(operator, asset_id):
    sql = operator.post(RT, json={"backup_id": upload(operator, asset_id, "d.sql",
                                                       b"CREATE TABLE a(x);\nINSERT INTO a VALUES(1);\n")}).get_json()
    assert sql["outcome"] == "passed" and sql["records_found"] == 2
    bak = operator.post(RT, json={"backup_id": upload(operator, asset_id, "d.bak", b"\x01\x02rawbytes")}).get_json()
    assert bak["outcome"] == "passed" and bak["structure_check"] == "not_applicable"


def test_restore_rbac(client, viewer, operator, asset_id):
    pid = upload(operator, asset_id)
    assert client.post(RT, json={"backup_id": pid}).status_code == 401
    assert viewer.post(RT, json={"backup_id": pid}).status_code == 403
    operator.post(RT, json={"backup_id": pid})
    assert len(viewer.get(RT).get_json()["restore_tests"]) == 1  # viewers may read history


def test_restore_validation(operator):
    assert operator.post(RT, json={"backup_id": "../x"}).status_code == 400
    assert operator.post(RT, json={"backup_id": "f" * 32}).status_code == 404
    assert operator.post(RT, json=["not", "an", "object"]).status_code == 400
    assert operator.get(f"{RT}/{'a' * 32}").status_code == 404
    assert operator.get(f"{RT}?outcome=maybe").status_code == 400
    assert operator.get(f"{RT}?asset_id=abc").status_code == 400


def test_history_filters_and_detail(admin, operator, asset_id):
    good = upload(operator, asset_id)
    bad = upload(operator, asset_id, "other.csv")
    admin.post(SIM, json={"backup_id": bad, "kind": "truncate"})
    operator.post(RT, json={"backup_id": good})
    t_bad = operator.post(RT, json={"backup_id": bad}).get_json()
    assert [t["outcome"] for t in operator.get(f"{RT}?outcome=failed").get_json()["restore_tests"]] == ["failed"]
    assert len(operator.get(f"{RT}?backup_id={good}").get_json()["restore_tests"]) == 1
    assert len(operator.get(f"{RT}?asset_id={asset_id}").get_json()["restore_tests"]) == 2
    assert operator.get(f"{RT}/{t_bad['public_id']}").get_json()["outcome"] == "failed"


def test_restore_csv_export(operator, asset_id):
    operator.post(RT, json={"backup_id": upload(operator, asset_id)})
    r = operator.get(RT + ".csv")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    rows = list(csv.DictReader(io.StringIO(r.get_data(as_text=True))))
    assert len(rows) == 1 and rows[0]["outcome"] == "passed"


def test_csv_formula_injection_neutralised():
    assert csv_safe("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert csv_safe("+1") == "'+1" and csv_safe("@x") == "'@x"
    assert csv_safe("safe") == "safe" and csv_safe(None) == ""


def test_restore_is_audited(app, operator, asset_id):
    pid = upload(operator, asset_id)
    operator.post(RT, json={"backup_id": pid})
    row = audit_rows(app, "restore_test")[-1]
    assert row["target"] == pid and row["outcome"] == "success" and row["actor"] == "op1"


def test_restore_pages(operator, viewer, asset_id):
    pid = upload(operator, asset_id)
    r = operator.c.post(f"/recovery/restore/{pid}", data={"csrf_token": operator.token})
    assert r.status_code == 302 and "/recovery/restore-tests/" in r.headers["Location"]
    detail = operator.get(r.headers["Location"])
    assert detail.status_code == 200 and b"passed" in detail.data
    page = viewer.get("/recovery/restore")
    assert page.status_code == 200 and b"Run restore test" not in page.data
    assert viewer.c.post(f"/recovery/restore/{pid}", data={"csrf_token": viewer.token}).status_code == 403
