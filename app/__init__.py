import os
import secrets
from datetime import timedelta

import click
from flask import Flask
from werkzeug.exceptions import HTTPException

from . import api, dashboard, db, pages, policies, reports, security, services, verification_runs


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    root = os.path.dirname(app.root_path)

    app.config.from_mapping(
        DATABASE=os.path.join(app.instance_path, "backupproof.db"),
        STORAGE_DIR=os.path.join(app.instance_path, "storage"),
        SOURCE_DIR=os.path.join(root, "fixtures"),
        MAX_CONTENT_LENGTH=25 * 1024 * 1024,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,  # set True behind HTTPS
        LOGIN_MAX_ATTEMPTS=5,
        LOCKOUT_SECONDS=300,
    )

    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)

    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = (
            os.environ.get("BACKUPPROOF_SECRET_KEY")
            or _file_secret(app)
        )

    app.teardown_appcontext(db.close_db)
    app.before_request(security.load_user)
    app.before_request(security.check_csrf)
    app.after_request(security.set_security_headers)

    app.register_blueprint(api.bp)
    app.register_blueprint(pages.bp)
    app.register_blueprint(dashboard.bp)
    app.register_blueprint(reports.bp)
    app.register_blueprint(policies.bp)
    app.register_blueprint(verification_runs.bp)

    @app.context_processor
    def inject():
        return {"csrf_token": security.csrf_token}

    for code, key, msg in [
        (400, "bad_request", "The request was not valid."),
        (401, "not_authenticated", "Authentication required."),
        (403, "forbidden", "You do not have permission to do that."),
        (404, "not_found", "Not found."),
        (405, "method_not_allowed", "Method not allowed."),
        (413, "payload_too_large", "The upload is too large (limit 25 MB)."),
        (429, "rate_limited", "Too many requests. Try again later."),
    ]:
        app.register_error_handler(code, _make_handler(code, key, msg))

    @app.errorhandler(Exception)
    def _unexpected(exc):  # never leak stack traces
        if isinstance(exc, HTTPException):
            return security.error_response(
                exc.code, "http_error", "Request failed."
            )

        app.logger.exception("Unhandled error")

        return security.error_response(
            500, "internal_error", "Something went wrong."
        )

    _register_cli(app)

    # Member 3: corruption simulation, restore testing, RPO/RTO
    from . import recovery
    recovery.init_app(app)

    return app


def _make_handler(code, key, msg):
    def handler(_e):
        return security.error_response(code, key, msg)

    return handler


def _file_secret(app):
    path = os.path.join(app.instance_path, "secret.key")

    if not os.path.exists(path):
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )

        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))

    with open(path) as f:
        return f.read().strip()


def _register_cli(app):

    @app.cli.command("init-db")
    def init_db_cmd():
        """Create tables."""
        db.init_db()
        click.echo("Database initialised.")

    @app.cli.command("create-user")
    @click.argument("username")
    @click.argument(
        "role",
        type=click.Choice(["admin", "operator", "viewer"])
    )
    @click.password_option()
    def create_user_cmd(username, role, password):
        """Create a user (use this to make the first admin)."""
        db.init_db()

        try:
            services.create_user(username, password, role)

        except services.ValidationError as e:
            raise click.ClickException(e.message)

        click.echo(f"Created {role} '{username}'.")

    @app.cli.command("reset-password")
    @click.argument("username")
    @click.password_option()
    def reset_password_cmd(username, password):
        """Reset an existing user's password."""
        db.init_db()

        try:
            services.reset_password(username, password)

        except services.ValidationError as e:
            raise click.ClickException(e.message)

        click.echo(f"Password updated for '{username}'.")

    @app.cli.command("seed-demo")
    def seed_demo_cmd():
        """Create or update predefined demo accounts."""
        db.init_db()

        accounts = [
            ("admin", "admin", "scrypt:32768:8:1$CeZvweXklfoJLXBB$2e2dc76700fe58fd9a9039d8f140814bed608110a19bc3b8077e390996db6798ff7e94d6d2f44d545a718f785c1db4de61f8b02750f438f53e148432fb2ee548"),
            ("operator", "operator", "scrypt:32768:8:1$CXI4OrPSMrym7CTS$ec5cc9eb8d2a6c0c5bf7eda19708ef2318cfdf55359b7f311b2dd42ca9f6c4894560a4f9e8a65b68ba3bd8dbde10f67659835d6ec964c7f1f1595b3b3dd1b9fb"),
            ("viewer", "viewer", "scrypt:32768:8:1$a7zgvMyvNEMtdpMg$10b4cd6cb386600ee564c2f53896ecaa52a2cdf6ab9812e5eba5ed6f7c9271d86760018b9a36b856adb46739fdc428e6b91852509bde9063615ff19913c7ab5e"),
        ]

        conn = db.get_db()

        # Validate hashes and existing account roles.
        for username, role, password_hash in accounts:
            if (
                not password_hash.startswith("scrypt:")
                or password_hash.count("$") != 2
            ):
                raise click.ClickException(
                    f"Invalid password hash for '{username}'."
                )

            existing = conn.execute(
                """
                SELECT role, is_active
                FROM users
                WHERE username = ?
                """,
                (username,)
            ).fetchone()

            if existing is not None:
                if existing["role"] != role:
                    raise click.ClickException(
                        f"Unexpected role for '{username}'."
                    )

                if not existing["is_active"]:
                    raise click.ClickException(
                        f"Account '{username}' is disabled."
                    )

        try:
            for username, role, password_hash in accounts:
                conn.execute(
                    """
                    INSERT INTO users (
                        username,
                        password_hash,
                        role
                    )
                    VALUES (?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        password_hash = excluded.password_hash,
                        failed_attempts = 0,
                        locked_until = NULL
                    """,
                    (username, password_hash, role)
                )

            conn.commit()

        except Exception:
            conn.rollback()
            raise click.ClickException(
                "Demo account setup failed."
            )

        click.echo("\nBackupProof Demo Account Setup")
        click.echo("--------------------------------")
        click.echo("Admin account configured successfully.")
        click.echo("Operator account configured successfully.")
        click.echo("Viewer account configured successfully.")
        click.echo("--------------------------------")
        click.echo("Demo account setup completed.")
        click.echo("You can now log in to BackupProof.")