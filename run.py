"""Start BackupProof (the README's `python run.py`). Same as app.py; all features,
including the Member 3 recovery module, are registered by create_app()."""
from app import create_app, db

app = create_app()

with app.app_context():
    db.init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
