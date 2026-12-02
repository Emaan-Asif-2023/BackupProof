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
| 12 | Secure APIs, validation, access control | Everywhere (see Security decisions) |
| 13 | Persistent database | `schema.sql`, `app/recovery/schema_recovery.sql` |
| 14 | Automated tests | `tests/` (179 tests) |
<<<<<<< HEAD
| 15 | Predefined demo accounts and password management | `app/__init__.py`, `app/services.py` |
=======
>>>>>>> retro-theme

## Setup

### First-time installation (Windows PowerShell)

```powershell
git clone https://github.com/Emaan-Asif-2023/BackupProof.git
cd BackupProof

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt

python -m flask --app app seed-demo
python app.py
```

Open the following URL in your browser:

http://127.0.0.1:5000

On Linux/macOS, activate the virtual environment using:

```bash
source .venv/bin/activate
```

### Existing team members

If you already have BackupProof installed, stop the running server
and execute the following commands:

```powershell
git pull origin main
python -m flask --app app seed-demo
python app.py
```

If dependencies have changed, run:

```powershell
python -m pip install -r requirements.txt
```

### Default demo accounts

| Username | Role |
|----------|------|
| admin | Administrator |
| operator | Operator |
| viewer | Viewer |

The passwords are shared privately with authorized team members.

The `seed-demo` command automatically creates missing demo accounts
and updates existing demo account passwords without requiring
manual password entry.

Existing backups, assets, retention policies, verification history,
audit records and additional user accounts are preserved.

The command also resets failed login attempts and temporary
account lockouts for the three predefined accounts.

Existing disabled accounts or accounts with unexpected roles
must be resolved before demo account initialization can complete.

The command does not store or display plaintext passwords.

### Additional user management

To create an additional user:

```powershell
python -m flask --app app create-user USERNAME ROLE
```

For example:

```powershell
python -m flask --app app create-user admin2 admin
python -m flask --app app create-user operator2 operator
python -m flask --app app create-user viewer2 viewer
```

The command securely prompts for the new user's password
and password confirmation.

To reset an existing user's password:

```powershell
python -m flask --app app reset-password USERNAME
```

For example:

```powershell
python -m flask --app app reset-password admin
```

Passwords must contain 10-128 characters, including letters
and digits.

To initialize the database tables manually:

```powershell
python -m flask --app app init-db
```

### Starting and stopping the application

Start the application using:

```powershell
python app.py
```

Alternatively:

```powershell
python run.py
```

Stop the server with Ctrl+C before starting it again,
otherwise an old copy may keep answering requests.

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

```text
app/__init__.py            App factory, error handlers, CLI commands,
                           demo account initialization
app/db.py                  Database connection and initialization
app/security.py            CSRF, rate limiter, current user, role decorators, headers
app/services.py            Validation, business rules and password management
app/api.py, app/pages.py   JSON API (/api/...) and server-rendered pages
app/audit.py               Append-only audit writer (use audit.log() for every event)
app/integrity.py           SHA-256 verification: verified / missing / corrupted
app/verification_runs.py   Saved verification history (table, page, API)
app/retention.py           Single-backup expiry check
app/policies.py            Retention policies, asset assignment, expiry overview and scan
app/dashboard.py           Dashboard page and /api/dashboard
app/audit_query.py         Audit search, filters, pagination, export rows
app/reports.py             CSV reports (security, verification, backup health)
app/recovery/              Corruption simulation, restore testing, RPO/RTO
                           (own tables and pages)
schema.sql                 Users, assets, backups, audit_log, retention_policies,
                           asset_policies, verification_runs (+ append-only triggers)
fixtures/                  Safe sample files for "register" (the approved source folder)
tests/                     Automated tests
instance/                  Local database, application secret and backup storage
run.py, app.py             Start the server
```

## JSON API

State-changing calls need the `X-CSRF-Token` header
(`GET /api/csrf`; login returns a fresh one).

Errors always look like:

```json
{
    "error": {
        "code": "...",
        "message": "..."
    }
}
```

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

- Passwords: Werkzeug scrypt/PBKDF2 hashes, 10-128 characters
  with letters and digits; the login error is identical for
  unknown user / wrong password / locked account; a dummy
  hash check equalises timing.

- Lockout: 5 failed attempts (configurable) lock the account
  for 5 minutes; plus per-IP rate limits on login, upload,
  register, verify and report endpoints.

- Sessions: signed cookie, HttpOnly, SameSite=Lax, 30-minute
  expiry; user and role are re-read from the database on
  every request, so disabling a user or changing a role
  applies immediately; login rotates the session and CSRF token.

- CSRF: per-session token required on every non-GET request
  (form field or `X-CSRF-Token`).

- Authorization: `roles_required(...)` on each route;
  denials return a generic 403 and are written to the audit log.
  The last active admin cannot be removed.

- Uploads: extension allow-list, magic-byte/NUL check,
  25 MB cap, empty files rejected, stored under a
  server-generated name (the user's filename is display-only),
  file mode 0600, SHA-256 computed while streaming.
  Register accepts only plain names listed in `fixtures/`
  (no path traversal).

- SQL: all queries parameterised; LIKE wildcards escaped.
  IDs in URLs are server-generated.

- Output: Jinja auto-escaping; CSP forbids inline scripts/styles;
  `nosniff`, `X-Frame-Options: DENY`, `no-store`.
  CSV exports neutralise spreadsheet formulas (CSV injection).

- Append-only records: the audit log and the verification
  history are protected by database triggers that block
  UPDATE and DELETE; neither stores passwords or file contents.
  Every report export and policy change is itself audited.

- Errors: stable error codes, no stack traces.

- Simulations: designed to use copies in a separate vault
  folder and support reverting simulated corruption.

- Demo account initialization: the `seed-demo` CLI command
  creates or updates the predefined Admin, Operator and Viewer
  accounts using scrypt password hashes. Plaintext passwords
  are not stored in the repository.

- Password management: the `reset-password` CLI command
  allows an authorized local administrator with access to
  the application environment to reset an existing user's
  password without deleting the account or associated records.

- Local data protection: database files, stored backups and
  application secret keys should not be committed to GitHub.

- Demo credentials: predefined password hashes are intended
  only for controlled project demonstrations. They are not
  suitable for production authentication because repository
  access exposes the hashes to offline password-cracking attempts.

## Testing

Run the complete automated test suite:

```powershell
python -m pytest -q
```

179 automated tests cover authentication and roles, the catalogue,
integrity and retention, retention policies, verification history,
audit filters, reports, the dashboard, corruption simulation,
restoration, RPO/RTO, input validation, security controls,
safe failure handling and application smoke testing.

### Latest regression testing results

| Metric | Result |
|--------|--------|
| Test date | 30 November 2026 |
| Total tests | 179 |
| Passed | 179 |
| Failed | 0 |
| Pass rate | 100% |
| Execution time | 196.61 seconds |

### Manual authentication testing

| Test | Result |
|------|--------|
| Demo account initialization | Passed |
| Initialization without password prompts | Passed |
| Admin login | Passed |
| Operator login | Passed |
| Viewer login | Passed |
| Updating existing demo account passwords | Passed |

These results demonstrate successful execution of the existing
automated test suite and manual authentication checks.

A 100% test pass rate does not imply complete code coverage
or the absence of all possible security vulnerabilities.

## Look and feel

Retro "pastel desktop" theme: windows with title bars,
a menu bar and a taskbar, hard shadows, a pixel heart
health meter on the dashboard.

Everything lives in `app/static/style.css`
(plus `app/recovery/static/recovery.css`).

It uses a fixed 10-colour palette (listed at the top of
`style.css`) and picks text colours that meet WCAG AA contrast.

The pixel font is **Jersey 10** (SIL Open Font License 1.1,
licence in `app/static/fonts/`). It is bundled locally
because the Content-Security-Policy only allows fonts,
styles and scripts from this site (no CDN, no inline styles).

Interface details (all in `app/static/app.js`, no inline scripts):
the Start button opens a menu of every page, the three
title-bar buttons roll the window up, make it full width,
or close it to the taskbar, date fields get a pixel calendar
(they still submit `YYYY-MM-DD`), and the Add backup forms
show a "copying files" window while they run.

Dropdown lists are styled in browsers that support
`appearance: base-select` (Chrome 135+) and fall back
to a normal list elsewhere.

The pixel cloud logo and the folder/file icons are defined
once in `app/templates/_sprites.html`.

Static files get their own cache headers (the font is cached
for a year) so pages no longer flash a fallback font between
clicks; every other response stays `no-store`.

## Known limitations

- The in-memory rate limiter resets on restart and is
  per process.

- Set `SESSION_COOKIE_SECURE=True` when served over HTTPS.

- There is no password-change screen yet. Passwords can
  be updated through the `reset-password` CLI command.

- Password resets do not currently guarantee invalidation
  of all existing authenticated sessions.

- SQLite databases and backup files are stored locally on
  each installation and are not synchronized between team
  members.

- Predefined demo password hashes are included in the
  source code and are unsuitable for production authentication.

- Running `seed-demo` again resets the three default account
  passwords to their predefined values.

- Existing disabled demo accounts or accounts with unexpected
  roles must be resolved before `seed-demo` can complete.

- Additional user accounts created locally are not automatically
  transferred to other installations through GitHub.

- Fresh-installation demo account initialization still requires
  a separate verification test.