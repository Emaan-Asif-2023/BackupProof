# BackupProof

A web application that answers one question: **can we trust our backups?** It catalogues backup
files, proves they are intact with SHA-256 checksums, enforces retention policies, records every
security event in an append-only audit log, safely simulates disasters, tests restoration and
reports RPO/RTO, and shows everything on a dashboard with downloadable reports.

Flask + SQLite, runs locally from VS Code, no Docker needed.

## Features

| # | Requirement | Where |
|---|-------------|-------|
| 1 | Login, logout, roles (Admin / Operator / Viewer) | `security.py`, `services.py`, `pages.py`, `api.py` |
| 2 | Backup catalogue: upload, register, manage | `/backups`, `/assets`, `/api/backups` |
| 3, 4 | SHA-256 checksums; detect verified / missing / corrupted backups | `integrity.py`, `verification_runs.py`, `/verification` |
| 5 | Retention policies and expiry detection | `retention.py`, `policies.py`, `/retention` |
| 6 | Append-only audit log | `audit.py`, `audit_query.py`, `/audit` |
| 7, 8, 9 | Safe corruption / unauthorized-delete simulation, restore tests, RPO/RTO | `app/recovery/`, `/recovery` |
| 10 | Dashboard: backup health, security alerts, verification history | `dashboard.py`, `/dashboard` |
| 11 | Search, filtering, exportable CSV reports | `audit_query.py`, `reports.py`, `/reports` |
| 12 | Secure APIs, validation, access control | everywhere (see Security decisions) |
| 13 | Persistent database | `schema.sql`, `app/recovery/schema_recovery.sql` |
| 14 | Automated tests | `tests/` (179 tests) |

## Setup (Windows PowerShell; on Linux/macOS use `source .venv/bin/activate`)

```powershell
git clone https://github.com/Emaan-Asif-2023/BackupProof.git
cd BackupProof
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

flask --app app init-db
flask --app app seed-demo            # prints random passwords for admin / operator / viewer (shown once)
# or create your own first admin:
flask --app app create-user alice admin

python run.py                        # http://127.0.0.1:5000   (python app.py does the same)
python -m pytest -q                  # run the tests
```

Stop the server with Ctrl+C before starting it again, otherwise an old copy may keep answering requests.
No user accounts are shipped in the repository: create them with `seed-demo` or `create-user`.

### Where your data lives (read this if a teammate cannot see your logins or backups)

The database is a SQLite file at `instance/backupproof.db`, and uploaded backups are stored in `instance/storage/`.
`instance/` is deliberately **not** in Git (it holds password hashes, the session secret and real backup files), so
**every computer has its own private database**. A teammate who clones the repo starts with an empty one: they must run
`seed-demo` or `create-user` themselves, and nothing you create on your laptop appears on theirs. That is expected for a
local project, not a bug. If the app starts with no users it now prints how to create one.

To work on one shared set of data, run the app on **one** computer and let the others open it in a browser:

```powershell
$env:BACKUPPROOF_HOST = "0.0.0.0"     # listen on the network instead of only this computer
python run.py                          # teammates open http://<your-ip-address>:5000 (find it with ipconfig)
```

Use this only on a trusted network for demos: it is plain HTTP. For anything longer-lived, deploy the app to a server with
HTTPS and a persistent disk (set `BACKUPPROOF_SECRET_KEY` and `SESSION_COOKIE_SECURE=True`).

## Roles (enforced on the server)

| Action                                              | Viewer | Operator | Admin |
|-----------------------------------------------------|:------:|:--------:|:-----:|
| View catalogue, assets, backup details              |   ✔    |    ✔     |   ✔   |
| View dashboard, retention, verification history     |   ✔    |    ✔     |   ✔   |
| Create assets, upload / register backups            |        |    ✔     |   ✔   |
| Verify integrity, run expiry scan, assign policies  |        |    ✔     |   ✔   |
| Verification and backup-health CSV reports          |        |    ✔     |   ✔   |
| Run restore tests, view simulation history          |        |    ✔     |   ✔   |
| Run / revert simulations, set RPO/RTO objectives    |        |          |   ✔   |
| Create / edit / delete retention policies           |        |          |   ✔   |
| Delete assets / backups, manage users               |        |          |   ✔   |
| Audit log page and security report, alert details   |        |          |   ✔   |

## Layout

```
app/__init__.py            app factory, error handlers, CLI commands
app/security.py            CSRF, rate limiter, current user, role decorators, headers
app/services.py            validation + business rules for users, assets, backups
app/api.py, app/pages.py   JSON API (/api/...) and server-rendered pages
app/audit.py               append-only audit writer (use audit.log() for every event)
app/integrity.py           SHA-256 verification: verified / missing / corrupted
app/verification_runs.py   saved verification history (table, page, API)
app/retention.py           single-backup expiry check
app/policies.py            retention policies, asset assignment, expiry overview and scan
app/dashboard.py           dashboard page and /api/dashboard
app/audit_query.py         audit search, filters, pagination, export rows
app/reports.py             CSV reports (security, verification, backup health)
app/recovery/              corruption simulation, restore testing, RPO/RTO (own tables and pages)
schema.sql                 users, assets, backups, audit_log, retention_policies,
                           asset_policies, verification_runs (+ append-only triggers)
fixtures/                  safe sample files for "register" (the approved source folder)
tests/                     automated tests
run.py, app.py             start the server
```

## JSON API

State-changing calls need the `X-CSRF-Token` header (`GET /api/csrf`; login returns a fresh one).
Errors always look like `{"error": {"code": "...", "message": "..."}}`.

| Area | Endpoints |
|------|-----------|
| Auth and users | `GET /api/csrf`, `POST /api/login`, `POST /api/logout`, `GET /api/me`, `GET/POST /api/users`, `PATCH /api/users/<id>` |
| Catalogue | `GET/POST /api/assets`, `DELETE /api/assets/<id>`, `GET /api/backups`, `POST /api/backups`, `POST /api/backups/register`, `DELETE /api/backups/<id>` |
| Integrity | `POST /api/backups/<id>/verify`, `GET /api/backups/<id>/retention`, `GET /api/backups/<id>/manifest` |
| Verification history | `GET /api/verification-runs?backup_id=&status=&date_from=&date_to=&page=&per_page=` |
| Retention | `GET/POST /api/retention/policies`, `PATCH/DELETE /api/retention/policies/<id>`, `PUT /api/retention/assignments/<asset_id>`, `GET /api/retention/expiry?state=`, `POST /api/retention/scan` |
| Audit and dashboard | `GET /api/audit?q=&actor=&action=&outcome=&date_from=&date_to=&page=&per_page=` (admin), `GET /api/dashboard` |
| Reports (CSV) | `GET /api/reports/security.csv` (admin), `/verification.csv`, `/backup-health.csv` |
| Recovery | `/api/recovery/...` (simulations, restore tests, objectives, RPO/RTO report) |

## Security decisions (for the report / threat model)

- Passwords: Werkzeug scrypt/PBKDF2 hashes, 10-128 characters with letters and digits; the login error is identical for unknown user / wrong password / locked account; a dummy hash check equalises timing.
- Lockout: 5 failed attempts (configurable) lock the account for 5 minutes; plus per-IP rate limits on login, upload, register, verify and report endpoints.
- Sessions: signed cookie, HttpOnly, SameSite=Lax, 30-minute expiry; user and role are re-read from the database on every request, so disabling a user or changing a role applies immediately; login rotates the session and CSRF token.
- CSRF: per-session token required on every non-GET request (form field or `X-CSRF-Token`).
- Authorization: `roles_required(...)` on each route; denials return a generic 403 and are written to the audit log. The last active admin cannot be removed.
- Uploads: extension allow-list, magic-byte/NUL check, 25 MB cap, empty files rejected, stored under a server-generated name (the user's filename is display-only), file mode 0600, SHA-256 computed while streaming. Register accepts only plain names listed in `fixtures/` (no path traversal).
- SQL: all queries parameterised; LIKE wildcards escaped. IDs in URLs are server-generated.
- Output: Jinja auto-escaping; CSP forbids inline scripts/styles; `nosniff`, `X-Frame-Options: DENY`, `no-store`. CSV exports neutralise spreadsheet formulas (CSV injection).
- Append-only records: the audit log and the verification history are protected by database triggers that block UPDATE and DELETE; neither stores passwords or file contents. Every report export and policy change is itself audited.
- Errors: stable error codes, no stack traces.
- Simulations never touch real backups: they work on copies in a separate vault folder and can be reverted.

## Testing

```powershell
python -m pytest -q
```

176 tests cover authentication and roles, the catalogue, integrity and retention, retention policies,
verification history, audit filters, reports, the dashboard, corruption simulation, restoration,
RPO/RTO, and a smoke test that visits every page.

## Look and feel

Retro "pastel desktop" theme: windows with title bars, a menu bar and a taskbar, hard shadows, a pixel heart
health meter on the dashboard. Everything lives in `app/static/style.css` (plus `app/recovery/static/recovery.css`).
It uses a fixed 10-colour palette (listed at the top of `style.css`) and picks text colours that meet WCAG AA contrast.
The pixel font is **Jersey 10** (SIL Open Font License 1.1, licence in `app/static/fonts/`). It is bundled locally
because the Content-Security-Policy only allows fonts, styles and scripts from this site (no CDN, no inline styles).

Interface details (all in `app/static/app.js`, no inline scripts): the Start button opens a menu of every page, the three
title-bar buttons roll the window up, make it full width, or close it to the taskbar, date fields get a pixel calendar
(they still submit `YYYY-MM-DD`), and the Add backup forms show a "copying files" window while they run. Dropdown lists
are styled in browsers that support `appearance: base-select` (Chrome 135+) and fall back to a normal list elsewhere.
The pixel cloud logo and the folder/file icons are defined once in `app/templates/_sprites.html`. Static files get their
own cache headers (the font is cached for a year) so pages no longer flash a fallback font between clicks; every other
response stays `no-store`.

## Known limitations

The in-memory rate limiter resets on restart and is per process. Set `SESSION_COOKIE_SECURE=True`
when served over HTTPS. There is no password-change screen yet.
