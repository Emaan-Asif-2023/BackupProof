BackupProof — Project Documentation
Nov 30, 2026 · @fyp
BackupProof is a secure Flask + SQLite web application that answers one question for an organisation: can we trust our backups? It catalogues backup files, proves they are intact with SHA-256 checksums, enforces retention policies, records every security-relevant event in an append-only audit log, safely simulates ransomware-style attacks, tests restoration, and reports Recovery Point and Recovery Time Objectives (RPO/RTO) on a dashboard with downloadable CSV reports.
GitHub repository: github.com/Emaan-Asif-2023/BackupProof
Group members: (add names and roll numbers)
1. Project Overview
1.1 Problem statement
Most organisations take backups, but very few can prove those backups are usable. A backup can silently rot (bit flips on disk), be truncated by an interrupted write, be encrypted by ransomware, be deleted by an insider or attacker, or simply be deleted too early. In each case the failure is usually discovered only during a real disaster, when it is too late. Meanwhile, the people responsible for backups often cannot answer basic questions such as "How much data would we lose if we failed right now?" or "How long would a restore take?"
1.2 Objectives
1.  Keep a central catalogue of backups per business asset (e.g. Finance DB, CRM export).
2.  Record a SHA-256 baseline at ingest and re-verify it on demand, classifying each backup as verified, missing or corrupted.
3.  Enforce retention policies so backups cannot be deleted before their retention period ends, and flag backups that are expired, expiring soon or below policy.
4.  Keep a tamper-proof, append-only audit trail of every login, change, denial and export.
5.  Simulate attacks safely (corruption, ransomware encryption, file deletion, unauthorised deletion, audit-log tampering) to prove the controls work.
6.  Run restore tests in an isolated sandbox and check that the restored data is accurate and readable.
7.  Calculate RPO and RTO per asset against admin-defined objectives.
8.  Present everything on a dashboard with search, filters and exportable reports, behind role-based access control.
1.3 Scope
The system runs locally (no Docker, no cloud dependency) on Windows, Linux or macOS with Python 3 and Flask. It handles backup files of these types: .zip .tar .gz .tgz .7z .bak .sql .dump .csv .txt, up to 25 MB each. It does not take backups itself; it manages, verifies and tests backups produced by other tools.
1.4 Requirements coverage
#
Requirement
Implemented in
1
Login, logout, roles (Admin / Operator / Viewer)
security.py, services.py, pages.py, api.py
2
Backup catalogue: upload, register, manage
/backups, /assets, /api/backups
3, 4
SHA-256 checksums; detect verified / missing / corrupted backups
integrity.py, verification_runs.py, /verification
5
Retention policies and expiry detection
retention.py, policies.py, /retention
6
Append-only audit log
audit.py, audit_query.py, /audit
7, 8, 9
Safe corruption / unauthorised-delete simulation, restore tests, RPO/RTO
app/recovery/, /recovery
10
Dashboard: backup health, security alerts, verification history
dashboard.py, /dashboard
11
Search, filtering, exportable CSV reports
audit_query.py, reports.py, /reports
12
Secure APIs, input validation, access control
throughout (see Section 8)
13
Persistent database
schema.sql, app/recovery/schema_recovery.sql
14
Automated tests
tests/ (176 tests, all passing)
2. Technology Stack and Architecture
BackupProof is a layered Flask application: one app factory registers feature blueprints, a shared security layer guards every request, and all data lives in one SQLite file plus a local storage folder.
Layer
Technology
Language
Python 3
Web framework
Flask 3 (blueprints, Jinja2 templates, signed sessions)
Password hashing
Werkzeug generate_password_hash / check_password_hash
Database
SQLite 3 via Python's built-in sqlite3 (no ORM, parameterised SQL)
Hashing
Python hashlib SHA-256
Front end
Server-rendered HTML, custom CSS, vanilla JavaScript (no frameworks, no CDN)
Testing
pytest 8
Version control
Git / GitHub
Requests from the browser or an API client pass the request guard first; only then do the feature blueprints call the shared core logic, which reads and writes the database and the file storage.
2.1 Project layout
Path
Responsibility
app/__init__.py
App factory, configuration, error handlers, CLI commands
app/security.py
CSRF, rate limiter, current-user loading, role decorators, security headers
app/services.py
Validation and business rules for users, assets and backups
app/api.py, app/pages.py
JSON API (/api/...) and server-rendered pages
app/audit.py
Append-only audit writer (audit.log())
app/integrity.py
SHA-256 verification (verified / missing / corrupted) and manifests
app/verification_runs.py
Saved verification history: table, page, API
app/retention.py
Single-backup expiry check
app/policies.py
Retention policies, assignment, expiry overview and scan
app/dashboard.py
Dashboard page and /api/dashboard
app/audit_query.py
Audit search, filters, pagination, export rows
app/reports.py
CSV reports: security, verification, backup health
app/recovery/
Corruption simulation, restore testing, RPO/RTO (own tables, pages, API)
app/templates/, app/static/
HTML templates, CSS, JavaScript, font and icons
schema.sql
Core tables and append-only triggers
fixtures/
Safe sample backup files for "register"
tests/
Automated pytest suite
run.py, app.py
Start the server on http://127.0.0.1:5000
3. Installation and Running
The app needs only Python 3 and two packages (Flask>=3.0, pytest>=8.0). No accounts are shipped in the repository; they are created from the command line.
1.  Clone the repository and enter it: git clone https://github.com/Emaan-Asif-2023/BackupProof.git then cd BackupProof
2.  Create and activate a virtual environment: python -m venv .venv then .venv\Scripts\Activate.ps1 (Windows) or source .venv/bin/activate (Linux/macOS)
3.  Install dependencies: pip install -r requirements.txt
4.  Create the database: flask --app app init-db
5.  Create users, either:
    ◦ flask --app app seed-demo — creates admin, operator and viewer with random passwords printed once, or
    ◦ flask --app app create-user alice admin — prompts for a password and creates your own first admin.
6.  Start the server: python run.py (or python app.py) and open http://127.0.0.1:5000
7.  Run the automated tests: python -m pytest -q
Stop the server with Ctrl+C before starting it again, otherwise an old process may keep answering requests.
3.1 Runtime data
Everything the app creates at runtime lives in the instance/ folder, which is git-ignored:
Path
Contents
instance/backupproof.db
SQLite database
instance/secret.key
Random 32-byte session-signing key (created with file mode 0600) unless BACKUPPROOF_SECRET_KEY is set
instance/storage/
Ingested backup files, stored under server-generated names
instance/sim_vault/
Verified safety copies of originals during simulations
instance/restore_sandbox/
Temporary per-test folders used by restore tests (deleted afterwards)
3.2 Configuration
Setting
Default
Purpose
MAX_CONTENT_LENGTH
25 MB
Upload size cap
PERMANENT_SESSION_LIFETIME
30 minutes
Session expiry
LOGIN_MAX_ATTEMPTS
5
Failed logins before lockout
LOCKOUT_SECONDS
300
Lockout duration
SESSION_COOKIE_SECURE
False
Set True when served over HTTPS
SIMULATION_ENABLED
True
Master switch for attack simulations
RESTORE_KEEP_FILES
False
Keep restored sandbox files for inspection
DEFAULT_RPO_MINUTES
1440 (24 h)
RPO objective when an asset has none
DEFAULT_RTO_MINUTES
60
RTO objective when an asset has none
SOURCE_DIR
fixtures/
Approved folder for "register existing file"
4. User Roles and Access Control
Three roles are enforced on the server by a roles_required(...) decorator on every route; hiding a button in the UI is never the only protection. Every denial returns a generic HTTP 403 and is written to the audit log. The role is re-read from the database on every request, so a role change or deactivation applies immediately.
Action
Viewer
Operator
Admin
View catalogue, assets, backup details
Yes
Yes
Yes
View dashboard, retention, verification history
Yes
Yes
Yes
View restore tests, RPO/RTO report
Yes
Yes
Yes
Create assets, upload / register backups
No
Yes
Yes
Verify integrity, run expiry scan, assign policies
No
Yes
Yes
Download verification and backup-health CSV reports
No
Yes
Yes
Run restore tests, view simulation history
No
Yes
Yes
Run / revert simulations, set RPO/RTO objectives
No
No
Yes
Create / edit / delete retention policies
No
No
Yes
Delete assets and backups, manage users
No
No
Yes
Audit log page, security report, security alert details
No
No
Yes
A safeguard prevents the system from being locked out: the last active admin cannot be demoted or deactivated (HTTP 409 last_admin).
5. Features and Modules
5.1 Authentication and user management
• Login / logout through a form (/login) or JSON (POST /api/login). On success the session is cleared and re-issued (session-fixation protection) and a fresh CSRF token is generated.
• Password rules: 10–128 characters, must contain both letters and digits. Passwords are stored only as Werkzeug salted hashes.
• Uniform error: unknown user, wrong password, inactive and locked accounts all return the same message, "Invalid username or password." A dummy hash check runs for unknown users so response timing does not reveal which usernames exist.
• Account lockout: after 5 failed attempts the account is locked for 5 minutes. A per-IP rate limit (20 logins per minute) also applies.
• User administration (/admin/users, admin only): create users, change roles, activate/deactivate. Usernames are 3–32 characters of letters, digits, ., _, -.
• CLI commands: init-db, create-user <name> <role>, seed-demo, init-recovery-db.
5.2 Backup catalogue
• Assets (/assets) represent the systems being backed up, e.g. "Finance DB". Names are unique, 2–64 safe characters; description up to 500 characters. An asset with backups cannot be deleted.
• Upload (/backups/new): an operator selects an asset, a retention period (1–3650 days, default 30) and notes, then uploads the file. The server:
    1.  checks the extension against an allow-list;
    2.  reads the first 16 bytes and checks magic bytes (PK for ZIP, 1F 8B for GZIP/TGZ, 7z\xBC\xAF for 7z) or, for text types, that there are no NUL bytes;
    3.  rejects empty files;
    4.  streams the file to disk under a random UUID name (the user's filename is kept for display only), computing the SHA-256 while writing;
    5.  sets file mode 0600 and records size, hash, uploader and timestamp.
• Register an existing file: instead of uploading, an operator chooses a file from the approved fixtures/ folder. Only names that actually appear in that folder's listing are accepted, so path traversal (../../etc/passwd) is impossible. Sample fixtures included: finance_db_2026-11-01.sql, customers_export.csv, config_snapshot.txt.
• Browse and search (/backups): search by filename, asset name or SHA-256, filter by asset. Each backup has a detail page (/backups/<public_id>) showing metadata, retention state and verification actions. Backups are addressed by a random 32-hex public_id, never by a sequential number.
• Delete (admin only) is refused with HTTP 409 retention_active while the backup is still within its retention period.
5.3 Integrity verification (SHA-256)
When a backup is ingested its SHA-256 and size become the baseline. Pressing Verify (operator or admin, 30 per minute per IP) re-reads the stored file in 1 MB chunks and classifies it:
Result
Condition
verified
File exists, SHA-256 and size both match the baseline
corrupted
File exists but its SHA-256 or size differs from the baseline
missing
File is absent, is not a regular file, or is a symbolic link
Every run is written to the append-only verification_runs table and to the audit log. The Verification history page (/verification) lists all runs with filters for backup id, status and date range, paginated. A JSON checksum manifest (/api/backups/<id>/manifest) can be downloaded for each backup.
5.4 Retention policies and expiry detection
• A backup's expiry date = creation time + its retention_days.
• Admins create named retention policies (e.g. "Finance 90 days") as a minimum retention period, and operators assign one policy per asset.
• The Retention page (/retention) shows every backup with its state and compliance:
    ◦ State: active, expiring_soon (within 7 days), or expired.
    ◦ Compliance: compliant (retention ≥ policy), below_policy, or no_policy.
• An expiry scan button (rate-limited to 10 per minute) recomputes the totals and records them in the audit log.
• Policies in use cannot be deleted (HTTP 409 policy_in_use).
5.5 Append-only audit log
audit.log() is called for every significant event: logins (success and failure), logouts, CSRF rejections, rate-limit hits, access denials, validation rejections, asset/backup/user changes, verifications, retention checks, policy changes, simulations, restore tests and report exports. Each row stores time (UTC), actor, action, target, outcome (success, failure, denied), detail (capped at 500 characters) and client IP. Passwords, tokens and file contents are never logged.
SQLite triggers make the table append-only: any UPDATE or DELETE on audit_log aborts with "audit_log is append-only". The admin-only Audit log page (/audit) supports free-text search, filters by actor, action, outcome and date range, and pagination (up to 200 rows per page).
5.6 Dashboard
The dashboard (/dashboard, all roles) summarises:
• Backup health: count of backups whose latest verification was verified, corrupted, missing, or never verified, shown with a pixel-heart health meter.
• Totals: number of backups and number past retention.
• Verification history: the 10 most recent verification runs.
• Security alerts (admin only): count of failure/denied events in the last 24 hours plus the 10 most recent alerts with actor, action and IP. These are hidden from non-admins because they contain usernames and IP addresses.
The same data is available as JSON from /api/dashboard.
5.7 Reports and export
The Reports page (/reports) offers three CSV downloads, each rate-limited (20 per minute), capped at 10,000 rows, and itself recorded in the audit log:
Report
Who
Contents
Security report
Admin
Filtered audit log: id, time, actor, action, outcome, target, details, IP
Verification report
Operator, Admin
Every integrity check: backup, filename, result, run by, IP
Backup health report
Operator, Admin
One row per backup: asset, size, baseline SHA-256, created, retention, expiry, expired flag, latest verification result and time
CSV cells that start with = + - @, tab or carriage return are prefixed with ' so spreadsheets do not execute them as formulas (CSV injection protection). A UTF-8 BOM is added so Excel opens the file correctly. The recovery module adds two more CSVs: restore tests and the RPO/RTO report.
5.8 Safe attack simulation
The Simulations page (/recovery/simulations, admin to run, operator to view) lets an admin prove that detection and protection controls actually work, without ever risking real data.
Corruption simulations damage a stored backup file in one of four ways:
Kind
What it does
Real-world threat modelled
bit_flip
Inverts up to 8 random bytes
Silent bit-rot or tampering
truncate
Cuts the file in half
Interrupted write or partial overwrite
ransomware_encrypt
XORs every byte with a random key and prepends a lock marker
Ransomware encryption
delete_file
Removes the stored file
Attacker deletes the backup file
After a simulation, running Verify on the backup shows corrupted or missing, demonstrating detection.
Safety rules built into the simulator:
1.  Before anything is touched, a byte-for-byte copy of the original is written to a private vault folder (instance/sim_vault/) and its SHA-256 is checked against the original. If the copy does not verify, the simulation is aborted.
2.  Damaged content is written atomically (temp file + rename). If anything fails half way, the original is restored from the vault.
3.  Only one active simulation per backup is allowed, so an original can never be overwritten twice.
4.  Revert copies the vaulted original back, re-hashes it, and only marks the simulation reverted if the hash matches.
5.  Only server-generated file names inside the storage folder are ever opened; a safe_join helper rejects anything path-like and checks the resolved path stays inside the folder.
6.  The whole feature can be switched off with SIMULATION_ENABLED=False.
Unauthorised-deletion simulations test the access-control and retention controls by calling the application's real delete endpoint with a simulated attacker identity:
Scenario
Expected result
viewer_delete — a Viewer tries to delete a backup
Blocked by role check (HTTP 403)
operator_delete — an Operator tries to delete a backup
Blocked by role check (HTTP 403)
admin_within_retention — an Admin deletes before retention expires
Blocked by retention lock (HTTP 409)
audit_log_tamper — attacker tries to UPDATE and DELETE audit rows
Blocked by append-only triggers
Each run is recorded as blocked (control worked), allowed (exposure found) or failed. If retention has already expired for the admin scenario, the delete is not executed; the exposure is reported instead. The tamper probe always rolls back, even if a trigger were missing.
5.9 Restore testing and data-accuracy checks
A restore test (/recovery/restore, operator or admin, 20 per minute) proves a backup can actually be recovered:
1.  The stored file is copied into a fresh, server-named folder inside instance/restore_sandbox/ — never over the original.
2.  The restored copy is re-hashed from disk and its SHA-256 and size compared with the ingest baseline.
3.  If they match, a format-specific readability check runs on the restored data (table below).
4.  The elapsed time is measured in milliseconds and stored; it becomes the measured RTO.
5.  The sandbox folder is deleted afterwards (unless RESTORE_KEEP_FILES is set).
Type
Check performed
.csv
Parses as UTF-8 CSV, at least one row, consistent column count; reports rows × columns
.sql
UTF-8 text with at least one statement; reports statement count
.txt
UTF-8 text without NUL bytes; reports line count
.zip
Opens and passes the CRC check on every member
.tar, .tgz / .tar.gz
Opens and lists members
.gz
Fully decompresses the stream
Others (.7z, .bak, .dump)
Not applicable; hash and size only
A test passes only if the hash matches, the size matches, and the structure check is ok or not_applicable. Every test is saved in restore_tests with its reason, records found and duration, viewable on a detail page and exportable as CSV.
5.10 RPO and RTO reporting
Admins set an RPO objective (maximum acceptable data loss) and an RTO objective (maximum acceptable recovery time), in minutes, per asset on the Recovery overview (/recovery). Assets without objectives use the defaults (24 h RPO, 60 min RTO). For each asset the report calculates:
Metric
Definition
Current RPO exposure
Time since the newest backup
Verified RPO
Time since the newest backup that passed a restore test — the data loss you can actually prove you would survive
Worst gap
Largest interval between consecutive backups, including newest → now
Measured RTO
Duration of the latest restore test (plus average and maximum of passed tests)
Status rules:
• RPO met — verified RPO is within the objective. At risk — the newest backup is within the objective but has not been proven restorable. Breached — even the newest backup is older than the objective. Unknown — no backups.
• RTO met — the latest restore test passed within the objective. Breached — it failed or took longer. Unknown — never tested.
The report is available on screen, as JSON (/api/recovery/report) and as CSV (/api/recovery/report.csv).
6. Database Design
BackupProof uses a single SQLite file with foreign keys enabled on every connection. The core schema is in schema.sql; the recovery module keeps its own tables in app/recovery/schema_recovery.sql so the shared schema stays untouched. All timestamps are stored as ISO-8601 UTC strings (YYYY-MM-DDTHH:MM:SSZ). The database contains 10 tables:
Table
Purpose
Key columns and constraints
users
Accounts
username unique (case-insensitive); password_hash; role CHECK in admin/operator/viewer; is_active; failed_attempts; locked_until
assets
Systems being backed up
name unique (case-insensitive); description; created_by → users
backups
Backup catalogue
public_id unique random id used in URLs; asset_id → assets (ON DELETE RESTRICT); original_filename (display only); stored_filename unique server name; size_bytes > 0; sha256 length 64 (baseline); source upload/register; retention_days 1–3650
audit_log
Security event trail
ts, actor, action, target, outcome CHECK success/failure/denied, detail, ip — append-only
retention_policies
Named minimum retention periods
name unique; retention_days 1–3650
asset_policies
One policy per asset
asset_id PK → assets (CASCADE); policy_id → retention_policies (RESTRICT)
verification_runs
Every integrity check
backup_public_id; status CHECK verified/missing/corrupted; expected and actual SHA-256; verified_by — append-only
simulation_runs
Attack simulations
kind (bit_flip, truncate, ransomware_encrypt, delete_file, unauthorized_delete); scenario; status (active, reverted, blocked, allowed, failed); hashes before/after; vault file name
restore_tests
Restore test results
expected/actual SHA-256 and size; hash_match, size_match; structure_check; records_found; outcome passed/failed; duration_ms
recovery_objectives
RPO/RTO targets per asset
asset_id PK → assets (CASCADE); rpo_minutes, rto_minutes 1–525,600
6.1 Design decisions
• Append-only by trigger, not by convention. audit_log and verification_runs each have BEFORE UPDATE and BEFORE DELETE triggers that call RAISE(ABORT, '... is append-only'). Even a bug or a direct SQL statement in the app cannot rewrite history.
• History survives deletion. verification_runs, simulation_runs and restore_tests reference backups by public_id text with no foreign key, so deleting a backup never deletes or blocks its history.
• Two names per file. original_filename is shown to users; stored_filename (a UUID + extension) is the only name used on disk. User input never becomes a file path.
• Database-level validation. CHECK constraints mirror the application rules (roles, statuses, ranges, hash length), so invalid data is rejected even if application validation were bypassed.
• Indexes on backups(asset_id), backups(created_at), verification_runs(backup_public_id), simulation_runs(backup_public_id), restore_tests(backup_public_id) and restore_tests(asset_id) keep lookups fast.
7. JSON API Reference
Every page feature is also available as a JSON API under /api/. The API uses the same session cookie as the web pages. Every state-changing request (POST, PUT, PATCH, DELETE) must send the CSRF token in the X-CSRF-Token header; get it from GET /api/csrf (login also returns a fresh one). Errors always have the same shape: {"error": {"code": "...", "message": "..."}}.
Method and path
Role
Purpose
GET /api/csrf
Anyone
Get a CSRF token
POST /api/login
Anyone (20/min per IP)
Log in with {username, password}
POST /api/logout
Logged in
Log out
GET /api/me
Logged in
Current username and role
GET /api/users, POST /api/users
Admin
List / create users
PATCH /api/users/<id>
Admin
Change role or active flag
GET /api/assets
Logged in
List assets
POST /api/assets
Operator+
Create asset
DELETE /api/assets/<id>
Admin
Delete asset (only if it has no backups)
GET /api/backups?q=&asset_id=
Logged in
Search backups
GET /api/backups/<public_id>
Logged in
Backup details
POST /api/backups
Operator+ (rate-limited)
Upload a backup (multipart)
POST /api/backups/register
Operator+ (rate-limited)
Register a file from fixtures/
DELETE /api/backups/<public_id>
Admin
Delete (refused while retention is active)
POST /api/backups/<public_id>/verify
Operator+ (30/min)
Run SHA-256 verification
GET /api/backups/<public_id>/retention
Logged in (30/min)
Retention status and expiry date
GET /api/backups/<public_id>/manifest
Logged in (30/min)
Checksum manifest
GET /api/verification-runs?backup_id=&status=&date_from=&date_to=&page=&per_page=
Logged in
Verification history
GET /api/retention/policies, POST
Logged in / Admin
List / create policies
PATCH, DELETE /api/retention/policies/<id>
Admin
Edit / delete policy
PUT /api/retention/assignments/<asset_id>
Operator+
Assign or clear an asset's policy
GET /api/retention/expiry?state=
Logged in
Expiry overview
POST /api/retention/scan
Operator+ (10/min)
Run expiry scan
GET /api/audit?q=&actor=&action=&outcome=&date_from=&date_to=&page=&per_page=
Admin
Search audit log
GET /api/dashboard
Logged in
Dashboard data (alerts only for admins)
GET /api/reports/security.csv
Admin (20/min)
Security report
GET /api/reports/verification.csv
Operator+ (20/min)
Verification report
GET /api/reports/backup-health.csv
Operator+ (20/min)
Backup health report
GET /api/recovery/simulations?backup_id=&status=
Operator+
Simulation history
POST /api/recovery/simulations
Admin
Run corruption simulation {backup_id, kind}
POST /api/recovery/simulations/<id>/revert
Admin
Revert a simulation
POST /api/recovery/simulations/unauthorized-delete
Admin
Run deletion scenario {backup_id, scenario}
GET /api/recovery/restore-tests?backup_id=&asset_id=&outcome=
Logged in
List restore tests
POST /api/recovery/restore-tests
Operator+ (20/min)
Run restore test {backup_id}
GET /api/recovery/restore-tests/<id>
Logged in
One restore test
GET /api/recovery/restore-tests.csv
Logged in
Restore tests CSV
GET /api/recovery/objectives
Logged in
RPO/RTO objectives
PUT /api/recovery/objectives/<asset_id>
Admin
Set {rpo_minutes, rto_minutes}
GET /api/recovery/report?asset_id=, /report.csv
Logged in
RPO/RTO report (JSON / CSV)
Common HTTP status codes: 400 invalid input, 401 not logged in, 403 forbidden or CSRF failure, 404 not found, 409 conflict (e.g. retention active, last admin, simulation already active), 413 upload over 25 MB, 415 wrong file type or contents, 429 rate limited, 500 generic internal error (no stack trace).
8. Security Design and Threat Model
Security is applied in layers: every request passes through user loading, CSRF checking and role checks before any business logic runs, and every response gets security headers. The table maps each threat to the control that stops it.
Threat
Control in BackupProof
Password guessing / brute force
Account lockout after 5 failures for 5 minutes; per-IP rate limit of 20 logins per minute; strong password rules
Username enumeration
Identical error for unknown user, wrong password, inactive and locked accounts; dummy hash check equalises response time
Stolen password database
Salted, slow Werkzeug password hashes (scrypt/PBKDF2); plain passwords never stored or logged
Session hijacking / fixation
Signed cookie, HttpOnly, SameSite=Lax, 30-minute lifetime; session cleared and CSRF token rotated at login; Secure flag available for HTTPS
Stale privileges
User and role re-read from the database on every request, so deactivation or demotion applies instantly
Cross-Site Request Forgery (CSRF)
Per-session random token required on every non-GET request (form field or X-CSRF-Token header), compared in constant time with hmac.compare_digest
Privilege escalation / broken access control
roles_required(...) on every route, enforced server-side; denials are generic 403s and are audited; last active admin cannot be removed
Insecure Direct Object Reference
Backups, simulations and restore tests are addressed by random 128-bit hex ids, validated by regex before use
SQL injection
All queries parameterised; LIKE wildcards (%, _, \) escaped in searches; filter values validated (dates, enums, integer ranges)
Cross-Site Scripting (XSS)
Jinja2 auto-escaping; Content-Security-Policy default-src 'self'; script-src 'self'; style-src 'self' forbids inline scripts and styles
Clickjacking
X-Frame-Options: DENY and CSP frame-ancestors 'none'
MIME sniffing / caching of sensitive pages
X-Content-Type-Options: nosniff; Cache-Control: no-store on all dynamic responses; Referrer-Policy: same-origin
Malicious file upload
Extension allow-list; magic-byte check for binary types; NUL-byte check for text types; 25 MB limit; empty files rejected; server-generated storage names; file mode 0600
Path traversal
User filenames never used as paths; register only accepts names present in the approved folder; safe_join resolves real paths and rejects anything outside the storage folder; symlinks treated as missing
Backup tampering / corruption / ransomware
SHA-256 baseline at ingest, on-demand verification, restore tests that re-hash the restored copy
Premature or malicious backup deletion
Admin-only delete plus a retention lock (HTTP 409 until retention expires)
Covering tracks (log tampering)
Audit log and verification history protected by SQL triggers that abort any UPDATE or DELETE
CSV / formula injection in exports
Cells starting with = + - @, tab or CR are prefixed with '
Denial of service on heavy endpoints
Sliding-window rate limits on login, upload, register, verify, retention check, manifest, scan, restore test and report endpoints; export row cap of 10,000
Information leakage through errors
Stable error codes and generic messages; no stack traces returned; unexpected errors logged server-side only
Secret key exposure
Random 32-byte key generated on first run into instance/secret.key (mode 0600, git-ignored) or taken from BACKUPPROOF_SECRET_KEY
Danger from the simulation feature itself
Admin-only, can be disabled, verified vault copy before any change, atomic writes, one active simulation per backup, fully revertible
8.1 Request lifecycle
1.  load_user reads user_id from the signed session and reloads the user from the database; inactive users are logged out.
2.  check_csrf rejects any non-GET request without a valid token (audited as csrf_rejected).
3.  The route's roles_required / login_required decorator checks authentication and role (denials audited as access_denied).
4.  Optional rate_limit decorator checks the per-IP window (audited as rate_limited).
5.  Business logic in services.py (or the feature module) validates every input and raises a ValidationError with a stable code.
6.  The action is recorded with audit.log().
7.  set_security_headers adds CSP, frame, sniffing, referrer and cache headers to the response.
9. Testing
The project has an automated pytest suite of 176 tests, all passing (176 passed on a full run of python -m pytest -q, about 6 minutes, most of it spent on deliberately slow password hashing). Each test gets a fresh temporary database and storage folder from fixtures in tests/conftest.py, so tests never touch real data and can run in any order.
Test file
Test functions
What it covers
test_auth.py
21
Login/logout, password rules, lockout, identical error messages, CSRF, role enforcement, last-admin guard, user management
test_catalogue.py
20
Assets, upload validation (extensions, magic bytes, empty files, size), register from fixtures, path traversal attempts, search, delete rules
test_simulation.py
19
Every corruption kind, vault copy and revert, one-active-simulation rule, unauthorised-delete scenarios, audit-tamper probe, disable switch
test_retention_policies.py
18
Policy create/edit/delete, assignment, expiry states, compliance, scan, permissions
test_restoration.py
15
Restore tests for each file format, hash/size mismatch, missing files, sandbox clean-up, timing
test_audit_filters.py
13
Audit search, filters, date validation, pagination, admin-only access, append-only triggers
test_rpo_rto.py
13
Objectives validation, RPO/RTO calculations and status rules, report and CSV
test_reports.py
12
Three CSV reports, role restrictions, filters, CSV-injection neutralisation, export auditing
test_retention.py
11
Single-backup expiry check, retention lock on delete
test_integrity.py
10
Verified / corrupted / missing detection, manifest, verification recorded
test_verification_runs.py
9
Verification history page and API, filters, append-only protection
test_dashboard.py
8
Health counts, verification history, alert details hidden from non-admins
test_smoke.py
2
Visits every page to catch template or routing errors
Some test functions are parametrised (run once per input), which is why 171 functions produce 176 test results.
9.1 Manual test scenario (used for the demo video)
1.  Run seed-demo, log in as admin, create an asset "Finance DB".
2.  Register finance_db_2026-11-01.sql from fixtures and Verify it — result: verified.
3.  On Simulations, run ransomware_encrypt on that backup, then Verify again — result: corrupted; the dashboard health meter drops.
4.  Run a restore test — it fails because the hash no longer matches.
5.  Revert the simulation, verify again (verified) and re-run the restore test — it passes and shows the SQL statement count and duration.
6.  Run the viewer_delete and audit_log_tamper scenarios — both show blocked.
7.  Try to delete the backup as admin — refused because retention is still active.
8.  Open Recovery to see RPO/RTO status, then Audit log and Reports to show the full trail and download CSVs.
9.  Log in as viewer and show that action buttons and admin pages are refused with 403.
10. User Interface
The interface uses a retro "pastel desktop" theme: each page is a window with a title bar, there is a menu bar and a taskbar, and the dashboard shows backup health as a pixel-heart meter. Design details:
• A fixed 10-colour palette (defined at the top of app/static/style.css) with text colours chosen to meet WCAG AA contrast.
• The pixel font Jersey 10 (SIL Open Font License 1.1) is bundled locally, because the Content-Security-Policy only allows fonts, styles and scripts from the app's own origin (no CDN).
• All behaviour is in app/static/app.js with no inline scripts: the Start button opens a menu of every page; the three title-bar buttons roll the window up, make it full width or minimise it to the taskbar; date fields get a pixel calendar picker (still submitting YYYY-MM-DD); upload forms show a "copying files" window while they run.
• Dropdowns are styled in browsers that support appearance: base-select (Chrome 135+) and fall back to normal lists elsewhere.
• Static files have their own cache headers (the font is cached for a year) so pages do not flash a fallback font; all dynamic pages stay no-store.
Pages: Login, Dashboard, Assets, Backups (list, add, detail), Verification history, Retention, Recovery overview (RPO/RTO), Restore tests, Simulations, Reports, Audit log, User administration.
11. Known Limitations and Future Work
Limitation
Possible improvement
The rate limiter is in memory, per process, and resets on restart
Move it to a shared store such as Redis
SESSION_COOKIE_SECURE is off by default for local HTTP use
Enable it and serve over HTTPS in deployment
No password-change screen
Add self-service password change and reset
No multi-factor authentication
Add TOTP-based MFA for admins
Verification and restore tests are run manually
Add scheduled automatic verification and restore tests with email alerts
SQLite suits a single server
Move to PostgreSQL for multi-user production deployments
Upload size limited to 25 MB
Support chunked uploads or registering files from external storage (e.g. S3)
Audit log is append-only inside the database but the database file itself could be replaced by someone with server access
Hash-chain audit rows or ship them to an external write-once log
12. Conclusion
BackupProof turns "we have backups" into evidence that backups are intact, retained, restorable and within recovery objectives. It combines SHA-256 integrity verification, retention enforcement, tamper-proof auditing, safe attack simulation, sandboxed restore testing and RPO/RTO reporting in one role-based web application. Security was built in at every layer — authentication, authorisation, CSRF, input and file validation, safe file handling, security headers and append-only records — and is backed by 176 passing automated tests.