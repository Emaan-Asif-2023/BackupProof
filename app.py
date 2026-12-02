import os

from app import create_app, db

app = create_app()

with app.app_context():
    db.init_db()
    print("Database initialized successfully!")

def _first_run_hint(app):
    """A fresh clone has an empty database (instance/ is git-ignored), so say how to get an account."""
    with app.app_context():
        if db.get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            print("\nNo user accounts exist in this copy of the database yet. Stop the server (Ctrl+C) and run ONE of:\n"
                  "  flask --app app seed-demo                 (creates admin / operator / viewer, prints passwords once)\n"
                  "  flask --app app create-user alice admin   (your own first admin)\n")

_first_run_hint(app)

if __name__ == "__main__":
    # Default is this computer only; set BACKUPPROOF_HOST=0.0.0.0 to share your copy on the local network.
    app.run(
        host=os.environ.get("BACKUPPROOF_HOST", "127.0.0.1"),
        port=int(os.environ.get("BACKUPPROOF_PORT", "5000")),
        debug=False
    )
