import os
import sqlite3

from flask import current_app, g


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    schema = os.path.join(os.path.dirname(current_app.root_path), "schema.sql")
    with open(schema, encoding="utf-8") as f:
        script = f.read()
    db = get_db()
    db.executescript(script)
    columns = {r[1] for r in db.execute("PRAGMA table_info(verification_runs)")}
    for name, kind in (("rule_name", "TEXT"), ("rule_version", "TEXT"),
                       ("expected_size", "INTEGER"), ("actual_size", "INTEGER"),
                       ("duration_ms", "REAL"), ("simulation_id", "TEXT")):
        if name not in columns:
            db.execute(f"ALTER TABLE verification_runs ADD COLUMN {name} {kind}")
    db.commit()
