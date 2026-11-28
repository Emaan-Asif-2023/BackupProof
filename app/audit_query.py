"""Member 4: read-only search/filter over the append-only audit log (never writes or deletes)."""
import re
from datetime import datetime

from .db import get_db

OUTCOMES = ("success", "failure", "denied")
DEFAULT_PER_PAGE = 50
EXPORT_LIMIT = 10000
MAX_PER_PAGE = 200
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class FilterError(ValueError):
    """Raised when a filter value is invalid."""


def _clean(value, max_len=100):
    return (value or "").strip()[:max_len]


def _date(value, name):
    value = _clean(value, 10)
    if not value:
        return ""
    if not _DATE_RE.match(value):
        raise FilterError(f"{name} must be a date in YYYY-MM-DD format.")
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise FilterError(f"{name} is not a valid date.")
    return value


def _int(value, default, low, high, name):
    if value in (None, ""):
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise FilterError(f"{name} must be a number.")
    if not low <= n <= high:
        raise FilterError(f"{name} must be between {low} and {high}.")
    return n


def parse_filters(args):
    """Validate query-string values and return a clean dict (raises FilterError)."""
    f = {
        "q": _clean(args.get("q")),
        "actor": _clean(args.get("actor"), 64),
        "action": _clean(args.get("action"), 64),
        "outcome": _clean(args.get("outcome"), 16),
        "date_from": _date(args.get("date_from"), "date_from"),
        "date_to": _date(args.get("date_to"), "date_to"),
    }
    if f["outcome"] and f["outcome"] not in OUTCOMES:
        raise FilterError("outcome must be one of: " + ", ".join(OUTCOMES) + ".")
    if f["date_from"] and f["date_to"] and f["date_from"] > f["date_to"]:
        raise FilterError("date_from must not be after date_to.")
    return f


def _escape_like(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where(f):
    clauses, params = [], []
    if f["q"]:
        like = f"%{_escape_like(f['q'])}%"
        clauses.append("(actor LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' "
                       "OR target LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')")
        params += [like] * 4
    if f["actor"]:
        clauses.append("actor = ?"); params.append(f["actor"])
    if f["action"]:
        clauses.append("action = ?"); params.append(f["action"])
    if f["outcome"]:
        clauses.append("outcome = ?"); params.append(f["outcome"])
    if f["date_from"]:
        clauses.append("ts >= ?"); params.append(f["date_from"] + "T00:00:00Z")
    if f["date_to"]:
        clauses.append("ts <= ?"); params.append(f["date_to"] + "T23:59:59Z")
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def search_audit(args):
    """Return {rows, total, page, pages, per_page, filters}. Raises FilterError on bad input."""
    f = parse_filters(args)
    per_page = _int(args.get("per_page"), DEFAULT_PER_PAGE, 1, MAX_PER_PAGE, "per_page")
    page = _int(args.get("page"), 1, 1, 1_000_000, "page")
    where, params = _where(f)
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM audit_log" + where, params).fetchone()[0]
    pages = max(1, -(-total // per_page))
    rows = db.execute(
        "SELECT id, ts, actor, action, outcome, target, detail, ip FROM audit_log"
        + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page],
    ).fetchall()
    return {"rows": [dict(r) for r in rows], "total": total, "page": page,
            "pages": pages, "per_page": per_page, "filters": f}


def distinct_actions():
    rows = get_db().execute("SELECT DISTINCT action FROM audit_log ORDER BY action").fetchall()
    return [r[0] for r in rows]


def export_rows(args, force_action=None, limit=None):
    """All rows matching the filters (no paging), newest first, capped for safety.

    Returns (rows, truncated, filters). Read-only.
    """
    limit = EXPORT_LIMIT if limit is None else limit
    f = parse_filters(args)
    if force_action:
        f["action"] = force_action
    where, params = _where(f)
    rows = get_db().execute(
        "SELECT id, ts, actor, action, outcome, target, detail, ip FROM audit_log"
        + where + " ORDER BY id DESC LIMIT ?", params + [limit + 1],
    ).fetchall()
    return [dict(r) for r in rows[:limit]], len(rows) > limit, f
