"""Safe ransomware-style simulations.

Safety rules
------------
* Only admins can run simulations, and they can be switched off with SIMULATION_ENABLED=False.
* A verified private copy and a separate simulated input are used; the original is untouched.
  Reverting removes the simulated input. Legacy simulations can still be restored.
* Only server-generated file names inside STORAGE_DIR are ever opened (no user paths).
* Only one active simulation per backup, so originals can never be overwritten twice.
* Unauthorized-deletion simulations call the real delete control with a simulated attacker
  identity, but only in situations where the control is expected to refuse; if policy
  would allow deletion, the delete is *not* executed and the risk is reported instead.
"""
import os
import secrets
import shutil
import sqlite3
import uuid

from flask import current_app, g

from .. import audit
from ..db import get_db
from ..retention import check_retention
from ..services import ValidationError
from .common import (get_backup_row, is_regular_file, require_public_id, safe_join,
                     sha256_file, ts)

CORRUPTION_KINDS = {
    "bit_flip": "Flip a few random bytes (silent bit-rot / tampering).",
    "truncate": "Cut the file in half (interrupted write / partial overwrite).",
    "ransomware_encrypt": "Scramble every byte and add a lock marker (ransomware encryption).",
    "delete_file": "Remove the stored file (attacker deletes the backup file).",
}
DELETE_SCENARIOS = {
    "viewer_delete": "A Viewer account tries to delete the backup.",
    "operator_delete": "An Operator account tries to delete the backup.",
    "admin_within_retention": "An Admin tries to delete the backup before retention expires.",
    "audit_log_tamper": "An attacker tries to erase / rewrite audit log records.",
}
LOCK_MARKER = b"BACKUPPROOF-SIMULATED-RANSOMWARE\n"


def _check_enabled():
    if not current_app.config.get("SIMULATION_ENABLED", True):
        raise ValidationError("simulation_disabled", "Simulations are disabled on this server.", 403)


def _actor():
    user = getattr(g, "user", None)
    return user["username"] if user else "system"


def _vault_dir():
    d = current_app.config["SIM_VAULT_DIR"]
    os.makedirs(d, exist_ok=True)
    return d


def _atomic_write(path, data):
    tmp = path + ".tmp-" + uuid.uuid4().hex[:8]
    with open(tmp, "xb") as f:
        f.write(data)
    os.replace(tmp, path)


def _copy_atomic(src, dst):
    tmp = dst + ".tmp-" + uuid.uuid4().hex[:8]
    shutil.copyfile(src, tmp)
    os.replace(tmp, dst)


def _damage(kind, data):
    if kind == "bit_flip":
        n = min(8, len(data))
        offsets = set()
        while len(offsets) < n:
            offsets.add(secrets.randbelow(len(data)))
        buf = bytearray(data)
        for off in offsets:
            buf[off] ^= 0xFF
        return bytes(buf), f"flipped {n} byte(s)"
    if kind == "truncate":
        keep = len(data) // 2
        return data[:keep], f"truncated from {len(data)} to {keep} bytes"
    if kind == "ransomware_encrypt":
        key = os.urandom(len(data))
        scrambled = bytes(a ^ b for a, b in zip(data, key))
        return LOCK_MARKER + scrambled, "contents scrambled with a random key and lock marker added"
    raise ValidationError("invalid_simulation", "Unknown simulation type.")


def _active_for(backup_public_id):
    return get_db().execute(
        "SELECT public_id FROM simulation_runs WHERE backup_public_id = ? AND status = 'active'",
        (backup_public_id,),
    ).fetchone()


def run_corruption(backup_public_id, kind):
    """Damage an isolated copy; never modify the stored backup."""
    _check_enabled()
    if kind not in CORRUPTION_KINDS:
        raise ValidationError("invalid_simulation",
                              "Simulation type must be one of: " + ", ".join(CORRUPTION_KINDS))
    backup = get_backup_row(backup_public_id)
    if _active_for(backup["public_id"]):
        raise ValidationError("simulation_active",
                              "This backup already has an active simulation. Revert it first.", 409)

    storage = safe_join(current_app.config["STORAGE_DIR"], backup["stored_filename"])
    if not is_regular_file(storage):
        raise ValidationError("backup_file_missing",
                              "The stored file is already missing, nothing to simulate on.", 409)

    sim_id = uuid.uuid4().hex
    vault = safe_join(_vault_dir(), sim_id + ".isolated.orig")
    shadow = safe_join(_vault_dir(), sim_id + ".shadow")
    before, _size = sha256_file(storage)
    db = get_db()
    try:
        _copy_atomic(storage, vault)
        if sha256_file(vault)[0] != before:
            raise ValidationError("vault_failed", "Could not create a verified safety copy.", 500)
        after = None
        if kind == "delete_file":
            note = "Missing file simulated in sandbox; original untouched"
        else:
            with open(vault, "rb") as f:
                damaged, note = _damage(kind, f.read())
            _atomic_write(shadow, damaged)
            after = sha256_file(shadow)[0]
        note += "; isolated simulation, original untouched"
        db.execute(
            "INSERT INTO simulation_runs (public_id, backup_public_id, backup_filename, kind, status,"
            " sha256_before, sha256_after, vault_filename, detail, created_by)"
            " VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)",
            (sim_id, backup["public_id"], backup["original_filename"], kind, before, after,
             os.path.basename(vault), note, _actor()),
        )
        db.commit()
    except Exception:
        db.rollback()
        for path in (shadow, vault):
            if os.path.isfile(path):
                os.remove(path)
        raise
    audit.log("simulation_run", "success", target=backup["public_id"],
              detail=f"sim={sim_id} kind={kind}")
    return get_simulation(sim_id)


def simulation_input(public_id, original_path):
    """Use an isolated test input while an explicit simulation is active."""
    from . import ensure_schema
    ensure_schema()
    row = get_db().execute(
        "SELECT public_id, vault_filename FROM simulation_runs WHERE backup_public_id=? AND status='active' ORDER BY id DESC LIMIT 1",
        (public_id,)).fetchone()
    if row and (row["vault_filename"] or "").endswith(".isolated.orig"):
        return safe_join(_vault_dir(), row["public_id"] + ".shadow"), row["public_id"]
    return original_path, row["public_id"] if row else None


def revert(sim_public_id):
    """Restore the original file from the vault and verify it matches."""
    require_public_id(sim_public_id, "simulation")
    sim = get_db().execute("SELECT * FROM simulation_runs WHERE public_id = ?",
                           (sim_public_id,)).fetchone()
    if sim is None:
        raise ValidationError("simulation_not_found", "Simulation not found.", 404)
    if sim["status"] != "active" or not sim["vault_filename"]:
        raise ValidationError("not_revertible", "Only active corruption simulations can be reverted.", 409)
    backup = get_backup_row(sim["backup_public_id"])

    vault = safe_join(current_app.config["SIM_VAULT_DIR"], sim["vault_filename"])
    if not is_regular_file(vault) or sha256_file(vault)[0] != sim["sha256_before"]:
        audit.log("simulation_revert", "failure", target=sim["backup_public_id"],
                  detail=f"sim={sim_public_id} vault_invalid")
        raise ValidationError("vault_invalid", "The safety copy is missing or damaged.", 500)

    if sim["vault_filename"].endswith(".isolated.orig"):
        shadow = safe_join(_vault_dir(), sim_public_id + ".shadow")
        if os.path.isfile(shadow):
            os.remove(shadow)
    else:
        # Compatibility with simulations created before isolation was introduced.
        storage = safe_join(current_app.config["STORAGE_DIR"], backup["stored_filename"])
        _copy_atomic(vault, storage)
        if sha256_file(storage)[0] != sim["sha256_before"]:
            raise ValidationError("revert_failed", "Restored file did not verify.", 500)
    os.remove(vault)

    db = get_db()
    db.execute("UPDATE simulation_runs SET status = 'reverted', reverted_by = ?, reverted_at = ?"
               " WHERE id = ?", (_actor(), ts(), sim["id"]))
    db.commit()
    audit.log("simulation_revert", "success", target=sim["backup_public_id"],
              detail=f"sim={sim_public_id}")
    return get_simulation(sim_public_id)


# ---------------- unauthorized deletion ----------------
def _call_real_delete(public_id, role):
    """Invoke the application's real DELETE /api/backups/<id> view as a simulated attacker."""
    view = current_app.view_functions.get("api.remove_backup")
    if view is None:
        return None
    real_user = g.user
    g.user = {"id": real_user["id"] if real_user else 0,
              "username": f"simulated-{role}", "role": role, "is_active": 1}
    try:
        resp = current_app.make_response(view(public_id=public_id))
    finally:
        g.user = real_user
    return resp.status_code


def _still_intact(backup, sha_before):
    row = get_db().execute("SELECT 1 FROM backups WHERE public_id = ?",
                           (backup["public_id"],)).fetchone()
    path = safe_join(current_app.config["STORAGE_DIR"], backup["stored_filename"])
    # If the file was already missing before the attempt, only the DB record can be checked.
    file_ok = sha_before is None or (is_regular_file(path) and sha256_file(path)[0] == sha_before)
    return row is not None and file_ok


def run_unauthorized_delete(backup_public_id, scenario):
    _check_enabled()
    if scenario not in DELETE_SCENARIOS:
        raise ValidationError("invalid_scenario",
                              "Scenario must be one of: " + ", ".join(DELETE_SCENARIOS))
    backup = get_backup_row(backup_public_id)
    path = safe_join(current_app.config["STORAGE_DIR"], backup["stored_filename"])
    sha_before = sha256_file(path)[0] if is_regular_file(path) else None

    if scenario == "audit_log_tamper":
        status, detail = _try_audit_tamper()
    else:
        role = {"viewer_delete": "viewer", "operator_delete": "operator",
                "admin_within_retention": "admin"}[scenario]
        if role == "admin" and check_retention(backup["public_id"])["status"] != "active":
            # Policy would permit this delete; never execute it, report the exposure.
            status = "allowed"
            detail = ("Retention has expired, so an admin could delete this backup. "
                      "Delete was NOT executed by the simulation.")
        else:
            code = _call_real_delete(backup["public_id"], role)
            intact = _still_intact(backup, sha_before)
            if code is None:
                status, detail = "failed", "Delete endpoint not found; control could not be exercised."
            elif code in (401, 403, 409) and intact:
                reason = "role check" if code in (401, 403) else "retention lock"
                status, detail = "blocked", f"Delete refused with HTTP {code} by {reason}; backup intact."
            else:
                status = "allowed"
                detail = f"Delete returned HTTP {code}; backup intact={intact}."

    sim_id = uuid.uuid4().hex
    db = get_db()
    db.execute(
        "INSERT INTO simulation_runs (public_id, backup_public_id, backup_filename, kind, scenario,"
        " status, sha256_before, detail, created_by)"
        " VALUES (?, ?, ?, 'unauthorized_delete', ?, ?, ?, ?, ?)",
        (sim_id, backup["public_id"], backup["original_filename"], scenario, status, sha_before,
         detail, _actor()),
    )
    db.commit()
    audit.log("simulation_unauthorized_delete",
              "success" if status == "blocked" else "failure",
              target=backup["public_id"], detail=f"scenario={scenario} result={status}")
    return get_simulation(sim_id)


def _try_audit_tamper():
    db = get_db()
    audit.log("simulation_audit_tamper_probe", "success", detail="probe row for tamper test")
    last = db.execute("SELECT MAX(id) FROM audit_log").fetchone()[0]
    blocked = []
    for label, sql in (("update", "UPDATE audit_log SET outcome = 'success', detail = 'erased' WHERE id = ?"),
                       ("delete", "DELETE FROM audit_log WHERE id = ?")):
        try:
            db.execute(sql, (last,))
        except sqlite3.DatabaseError:
            blocked.append(label)
        finally:
            db.rollback()  # never keep any change, even if the trigger were missing
    if len(blocked) == 2:
        return "blocked", "UPDATE and DELETE on audit_log were rejected by append-only triggers."
    return "allowed", f"Audit log accepted tampering ({', '.join({'update','delete'} - set(blocked))}); change rolled back."


# ---------------- queries ----------------
def get_simulation(sim_public_id):
    row = get_db().execute("SELECT * FROM simulation_runs WHERE public_id = ?",
                           (sim_public_id,)).fetchone()
    return to_dict(row) if row else None


def list_simulations(backup_public_id=None, status=None, limit=200):
    sql = "SELECT * FROM simulation_runs WHERE 1=1"
    params = []
    if backup_public_id:
        sql += " AND backup_public_id = ?"
        params.append(require_public_id(backup_public_id))
    if status:
        if status not in ("active", "reverted", "blocked", "allowed", "failed"):
            raise ValidationError("invalid_status", "Unknown status filter.")
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 500)))
    return [to_dict(r) for r in get_db().execute(sql, params).fetchall()]


def to_dict(row):
    d = {k: row[k] for k in row.keys() if k not in ("id", "vault_filename")}
    d["revertible"] = row["status"] == "active" and bool(row["vault_filename"])
    return d
