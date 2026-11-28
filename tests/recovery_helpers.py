"""Shared helpers for the Member 3 (recovery) tests. conftest.py is left untouched."""
import os

from app.db import get_db


def upload(operator, asset_id, name="finance.csv", data=b"id,name\n1,alice\n2,bob\n", retention="30"):
    r = operator.upload(name, data, asset_id, retention_days=retention)
    assert r.status_code == 201, r.get_json()
    return r.get_json()["public_id"]


def stored_path(app, public_id):
    with app.app_context():
        row = get_db().execute("SELECT stored_filename FROM backups WHERE public_id = ?",
                               (public_id,)).fetchone()
    return os.path.join(app.config["STORAGE_DIR"], row["stored_filename"])


def set_created_at(app, public_id, value):
    with app.app_context():
        db = get_db()
        db.execute("UPDATE backups SET created_at = ? WHERE public_id = ?", (value, public_id))
        db.commit()


def audit_rows(app, action=None):
    with app.app_context():
        sql, params = "SELECT * FROM audit_log", []
        if action:
            sql += " WHERE action = ?"
            params.append(action)
        return [dict(r) for r in get_db().execute(sql + " ORDER BY id", params).fetchall()]
