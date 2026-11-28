"""Member 3 – Corruption simulation, restoration testing and RPO/RTO reporting.

Registered by create_app() in app/__init__.py via recovery.init_app(app), so it runs
with the rest of the backend however the app is started.
"""
import os

import click
from flask import current_app

from ..db import get_db

_SCHEMA = os.path.join(os.path.dirname(__file__), "schema_recovery.sql")
_ready = set()  # database paths whose recovery tables are known to exist


def ensure_schema(force=False):
    """Create the Member 3 tables if needed (idempotent, cheap after the first call)."""
    path = current_app.config["DATABASE"]
    if path in _ready and not force:
        return
    with open(_SCHEMA, encoding="utf-8") as f:
        get_db().executescript(f.read())
    get_db().commit()
    _ready.add(path)


def init_app(app):
    """Register the recovery blueprints, config defaults and CLI command (idempotent)."""
    if "recovery" in app.blueprints:
        return app
    app.config.setdefault("SIMULATION_ENABLED", True)
    # Kept beside the backup storage folder (instance/ by default), never inside it.
    data_root = os.path.dirname(os.path.abspath(app.config["STORAGE_DIR"]))
    app.config.setdefault("SIM_VAULT_DIR", os.path.join(data_root, "sim_vault"))
    app.config.setdefault("RESTORE_DIR", os.path.join(data_root, "restore_sandbox"))
    app.config.setdefault("RESTORE_KEEP_FILES", False)
    app.config.setdefault("DEFAULT_RPO_MINUTES", 24 * 60)
    app.config.setdefault("DEFAULT_RTO_MINUTES", 60)

    from . import api, pages  # imported here to avoid circular imports

    app.register_blueprint(api.bp)
    app.register_blueprint(pages.bp)

    @app.cli.command("init-recovery-db")
    def init_recovery_db_cmd():
        """Create the simulation / restore-test / objectives tables."""
        ensure_schema(force=True)
        click.echo("Recovery tables initialised.")

    return app
