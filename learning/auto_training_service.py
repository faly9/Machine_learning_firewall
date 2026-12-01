"""Controlled, traceable retraining from administrator feedback."""
import json
import logging
import os
import shutil
import tempfile
import threading
import time
from datetime import datetime, timezone

from storage.db import connect
from learning.auto_trainer import train
from learning.auto_trainer import MODEL_PATH
from learning.dataset_manager import get_successful_block_samples
from learning.alert_client import (
    get_automation_settings,
    sync_blocked_events,
    sync_blocked_ip_history,
)

CHECK_INTERVAL_SECONDS = max(60, int(os.getenv("LEARNING_CHECK_INTERVAL_SECONDS", "3600")))
MIN_NEW_BLOCKED_EXAMPLES = max(1, int(os.getenv("LEARNING_MINIMUM_EXAMPLES", "5")))
BLOCK_HISTORY_SYNC_SECONDS = max(10, int(os.getenv("BLOCK_HISTORY_SYNC_SECONDS", "30")))


def _initialize():
    con = connect()
    try:
        con.execute("CREATE TABLE IF NOT EXISTS learning_state (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        con.execute("""
            CREATE TABLE IF NOT EXISTS training_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL,
                finished_at TEXT, new_examples INTEGER NOT NULL DEFAULT 0,
                training_examples INTEGER, classes TEXT, status TEXT NOT NULL,
                result TEXT, error TEXT
            )
        """)
        con.commit()
    finally:
        con.close()


def _state(name, default=None):
    _initialize()
    con = connect()
    try:
        row = con.execute("SELECT value FROM learning_state WHERE name = ?", (name,)).fetchone()
        return row["value"] if row else default
    finally:
        con.close()


def _set_state(name, value):
    con = connect()
    try:
        con.execute("INSERT INTO learning_state(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (name, str(value)))
        con.commit()
    finally:
        con.close()


def get_training_status():
    _initialize()
    con = connect()
    try:
        last = con.execute("SELECT * FROM training_runs ORDER BY id DESC LIMIT 1").fetchone()
        last_id = int(_state("last_block_id", "0"))
        samples = get_successful_block_samples()
        eligible_ids = [s["block_id"] for s in samples if s.get("block_id") is not None]
        pending = sum(fid > last_id for fid in eligible_ids)
        return {
            "status": last["status"] if last else _state("service_status", "waiting"),
            "last_run": dict(last) if last else None,
            "new_usable_examples": pending,
            "minimum_examples": int(_state("minimum_examples", MIN_NEW_BLOCKED_EXAMPLES)),
            "eligible_blocks": len(samples),
        }
    finally:
        con.close()


def run_training_once(detectors, min_new=None):
    """One cycle used by the daemon and deterministic verification."""
    _initialize()
    settings = get_automation_settings()
    if settings is None:
        _set_state("service_status", "unavailable")
        return {"status": "unavailable", "new_examples": 0}
    if min_new is None:
        min_new = int((settings or {}).get("learning_threshold", MIN_NEW_BLOCKED_EXAMPLES))
    imported = sync_blocked_events()
    logging.info("[AUTO-LEARNING] Blocages réussis synchronisés : %s.", imported)
    last_id = int(_state("last_block_id", "0"))
    samples = get_successful_block_samples()
    new = [s for s in samples if s.get("block_id") is not None and s["block_id"] > last_id]
    _set_state("new_usable_examples", len(new))
    _set_state("eligible_blocks", len(samples))
    _set_state("minimum_examples", min_new)
    if settings and not settings.get("learning_enabled", True):
        _set_state("service_status", "disabled")
        return {"status": "disabled", "new_examples": len(new)}
    _set_state("service_status", "waiting" if len(new) < min_new else "ready")
    logging.info("[AUTO-LEARNING] Blocages exploitables nouveaux : %s/%s (total admissible : %s).", len(new), min_new, len(samples))
    max_id = max((s["block_id"] for s in new), default=last_id)
    if len(new) < min_new:
        return {"status": "waiting", "new_examples": len(new), "minimum_examples": min_new}

    started = datetime.now(timezone.utc).isoformat()
    con = connect()
    try:
        cur = con.execute("INSERT INTO training_runs(started_at,new_examples,status) VALUES(?,?,?)", (started, len(new), "running"))
        run_id = cur.lastrowid
        con.commit()
    finally:
        con.close()

    backup_path = None
    old_detector = {
        "rf": getattr(detectors, "rf", None),
        "features": getattr(detectors, "features", None),
        "classes": getattr(detectors, "classes", None),
    }
    try:
        if MODEL_PATH.exists():
            handle, backup_path = tempfile.mkstemp(prefix="rf_previous_", suffix=".joblib", dir=MODEL_PATH.parent)
            os.close(handle)
            shutil.copy2(MODEL_PATH, backup_path)
        success = train()
        if not success:
            status, detail = "rejected", "Le modèle candidat n'a pas satisfait les critères d'évaluation."
        else:
            detectors.reload_model()
            status, detail = "success", "Modèle entraîné et rechargé."
        con = connect()
        try:
            con.execute("UPDATE training_runs SET finished_at=?, training_examples=?, classes=?, status=?, result=? WHERE id=?",
                        (datetime.now(timezone.utc).isoformat(), len(samples), json.dumps(sorted({s['label'] for s in samples})), status, detail, run_id))
            con.execute("INSERT INTO learning_state(name,value) VALUES('service_status',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (status,))
            if status == "success":
                con.execute("INSERT INTO learning_state(name,value) VALUES('last_block_id',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (str(max_id),))
                con.execute("INSERT INTO learning_state(name,value) VALUES('new_usable_examples','0') ON CONFLICT(name) DO UPDATE SET value='0'")
            con.commit()
        finally:
            con.close()
        if backup_path and os.path.exists(backup_path):
            os.unlink(backup_path)
            backup_path = None
        return {"status": status, "new_examples": len(new), "result": detail}
    except Exception as exc:
        if backup_path and os.path.exists(backup_path):
            os.replace(backup_path, MODEL_PATH)
            backup_path = None
        for name, value in old_detector.items():
            if value is not None:
                setattr(detectors, name, value)
        con = connect()
        try:
            con.execute("UPDATE training_runs SET finished_at=?, status='failed', error=? WHERE id=?",
                        (datetime.now(timezone.utc).isoformat(), str(exc)[:1000], run_id))
            con.commit()
        finally:
            con.close()
        _set_state("service_status", "failed")
        raise


def training_worker(detectors):
    logging.info("[AUTO-LEARNING] Service démarré.")
    while True:
        try:
            result = run_training_once(detectors)
            logging.info("[AUTO-LEARNING] %s", result)
        except Exception:
            logging.exception("[AUTO-LEARNING] Erreur du service.")
        settings = get_automation_settings()
        try:
            interval = int((settings or {}).get("learning_window_minutes", CHECK_INTERVAL_SECONDS // 60)) * 60
        except (TypeError, ValueError):
            interval = CHECK_INTERVAL_SECONDS
        time.sleep(max(60, interval))


def blocked_ip_history_worker():
    """Keep the non-ML block memory fresh independently of training cadence."""
    logging.info("[BLOCK-MEMORY] Synchronisation périodique activée (%ss).", BLOCK_HISTORY_SYNC_SECONDS)
    while True:
        try:
            sync_blocked_ip_history()
        except Exception:
            logging.exception("[BLOCK-MEMORY] Erreur de synchronisation de l'historique.")
        time.sleep(BLOCK_HISTORY_SYNC_SECONDS)


def start_auto_training(detectors):
    history_thread = getattr(start_auto_training, "_history_thread", None)
    if history_thread is None or not history_thread.is_alive():
        history_thread = threading.Thread(
            target=blocked_ip_history_worker,
            name="blocked-ip-history-worker",
            daemon=True,
        )
        history_thread.start()
        start_auto_training._history_thread = history_thread
    existing = getattr(start_auto_training, "_thread", None)
    if existing is not None and existing.is_alive():
        logging.info("[AUTO-LEARNING] Service déjà actif.")
        return existing
    thread = threading.Thread(target=training_worker, args=(detectors,), name="auto-training-worker", daemon=True)
    thread.start()
    start_auto_training._thread = thread
    return thread
