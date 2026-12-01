"""Récupération des statistiques du moteur IA pour l'interface Sentinel."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import joblib

from config import DB_PATH, MODEL_PATH


PROJECT_DIR = Path(__file__).resolve().parent.parent


def resolve_path(path):
    """Résout un chemin relatif depuis la racine du projet."""
    path = Path(path)
    return path if path.is_absolute() else PROJECT_DIR / path


DATABASE = resolve_path(DB_PATH)
MODEL_FILE = resolve_path(MODEL_PATH)


def get_connection():
    """Ouvre une connexion SQLite avec accès aux colonnes par leur nom."""
    connection = sqlite3.connect(str(DATABASE), timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def get_model_information():
    """Récupère les informations du modèle Random Forest actif."""
    if not MODEL_FILE.exists():
        return {
            "available": False,
            "model_path": str(MODEL_FILE),
            "error": "Fichier du modèle introuvable.",
        }

    try:
        saved = joblib.load(MODEL_FILE)

        # Le projet sauvegarde le modèle dans un dictionnaire.
        if isinstance(saved, dict):
            model = saved.get("model")
            features = saved.get("features", [])
            classes = saved.get("classes", [])
            accuracy = saved.get("accuracy")
            macro_f1 = saved.get("macro_f1")
            training_samples = saved.get("training_samples")
            test_samples = saved.get("test_samples")
        else:
            # Compatibilité avec un ancien fichier contenant directement
            # un modèle sklearn.
            model = saved
            features = getattr(model, "feature_names_in_", [])
            classes = getattr(model, "classes_", [])
            accuracy = None
            macro_f1 = None
            training_samples = None
            test_samples = None

        if model is None:
            raise ValueError("Le fichier ne contient pas de modèle valide.")

        return {
            "available": True,
            "model_path": str(MODEL_FILE),
            "model_type": type(model).__name__,
            "features_count": len(features),
            "classes": [str(value) for value in classes],
            "accuracy": accuracy,
            "macro_f1": macro_f1,
            "training_samples": training_samples,
            "test_samples": test_samples,
            "last_modified": datetime.fromtimestamp(
                MODEL_FILE.stat().st_mtime, tz=timezone.utc
            ).isoformat(),
            "error": None,
        }

    except Exception as error:
        return {
            "available": False,
            "model_path": str(MODEL_FILE),
            "error": str(error),
        }


def get_database_statistics():
    """Récupère les statistiques des événements et validations humaines."""
    connection = get_connection()

    try:
        total_events = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        total_feedback = connection.execute(
            "SELECT COUNT(*) FROM event_feedback"
        ).fetchone()[0]

        feedback_distribution = connection.execute("""
            SELECT validated_label, COUNT(*) AS total
            FROM event_feedback
            GROUP BY validated_label
            ORDER BY total DESC
        """).fetchall()

        detection_distribution = connection.execute("""
            SELECT COALESCE(detection_type, 'ML') AS detection_type,
                   COUNT(*) AS total
            FROM events
            GROUP BY detection_type
        """).fetchall()

        decision_distribution = connection.execute("""
            SELECT COALESCE(decision, 'UNKNOWN') AS decision,
                   COUNT(*) AS total
            FROM events
            GROUP BY decision
        """).fetchall()

        pending_feedback = connection.execute("""
            SELECT COUNT(*)
            FROM events e
            LEFT JOIN event_feedback f ON f.event_id = e.id
            WHERE f.event_id IS NULL
        """).fetchone()[0]

        return {
            "total_events": total_events,
            "validated_events": total_feedback,
            "pending_validation": pending_feedback,
            "feedback_distribution": [
                {"label": row["validated_label"], "count": row["total"]}
                for row in feedback_distribution
            ],
            "detection_distribution": [
                {"type": row["detection_type"], "count": row["total"]}
                for row in detection_distribution
            ],
            "decision_distribution": [
                {"decision": row["decision"], "count": row["total"]}
                for row in decision_distribution
            ],
        }

    finally:
        connection.close()


def get_recent_events(limit=50):
    """Retourne les événements récents avec leur validation humaine."""
    limit = max(1, min(int(limit), 200))
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT
                e.id,
                e.ts,
                e.src_ip,
                e.dst_ip,
                e.decision,
                e.rf_label,
                e.anomaly_score,
                e.risk_score,
                e.risk_reason,
                e.detection_type,
                e.features_json,
                f.validated_label,
                f.comment,
                f.validated_at
            FROM events e
            LEFT JOIN event_feedback f ON f.event_id = e.id
            ORDER BY e.id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        events = []

        for row in rows:
            item = dict(row)

            # Les caractéristiques sont conservées sous forme JSON
            # dans SQLite. On les convertit en objet pour l'API.
            try:
                item["features"] = json.loads(
                    item.pop("features_json") or "{}"
                )
            except (TypeError, json.JSONDecodeError):
                item["features"] = {}

            events.append(item)

        return events

    finally:
        connection.close()


def get_ai_monitoring():
    """Construit le tableau de bord de supervision IA."""
    model = get_model_information()
    database = get_database_statistics()

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "database": database,
        "training_service": {
            "status": "not_instrumented",
            "message": (
                "L'état du service d'entraînement doit être transmis "
                "par auto_training_service.py."
            ),
        },
    }
    """Récupération des statistiques du moteur IA pour l'interface Sentinel."""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import joblib

from config import DB_PATH, MODEL_PATH


PROJECT_DIR = Path(__file__).resolve().parent.parent


def resolve_path(path):
    """Résout un chemin relatif depuis la racine du projet."""
    path = Path(path)
    return path if path.is_absolute() else PROJECT_DIR / path


DATABASE = resolve_path(DB_PATH)
MODEL_FILE = resolve_path(MODEL_PATH)


def get_connection():
    """Ouvre une connexion SQLite avec accès aux colonnes par leur nom."""
    connection = sqlite3.connect(str(DATABASE), timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def get_model_information():
    """Récupère les informations du modèle Random Forest actif."""
    if not MODEL_FILE.exists():
        return {
            "available": False,
            "model_path": str(MODEL_FILE),
            "error": "Fichier du modèle introuvable.",
        }

    try:
        saved = joblib.load(MODEL_FILE)

        # Le projet sauvegarde le modèle dans un dictionnaire.
        if isinstance(saved, dict):
            model = saved.get("model")
            features = saved.get("features", [])
            classes = saved.get("classes", [])
            accuracy = saved.get("accuracy")
            macro_f1 = saved.get("macro_f1")
            training_samples = saved.get("training_samples")
            test_samples = saved.get("test_samples")
        else:
            # Compatibilité avec un ancien fichier contenant directement
            # un modèle sklearn.
            model = saved
            features = getattr(model, "feature_names_in_", [])
            classes = getattr(model, "classes_", [])
            accuracy = None
            macro_f1 = None
            training_samples = None
            test_samples = None

        if model is None:
            raise ValueError("Le fichier ne contient pas de modèle valide.")

        return {
            "available": True,
            "model_path": str(MODEL_FILE),
            "model_type": type(model).__name__,
            "features_count": len(features),
            "classes": [str(value) for value in classes],
            "accuracy": accuracy,
            "macro_f1": macro_f1,
            "training_samples": training_samples,
            "test_samples": test_samples,
            "last_modified": datetime.fromtimestamp(
                MODEL_FILE.stat().st_mtime, tz=timezone.utc
            ).isoformat(),
            "error": None,
        }

    except Exception as error:
        return {
            "available": False,
            "model_path": str(MODEL_FILE),
            "error": str(error),
        }


def get_database_statistics():
    """Récupère les statistiques des événements et validations humaines."""
    connection = get_connection()

    try:
        total_events = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        total_feedback = connection.execute(
            "SELECT COUNT(*) FROM event_feedback"
        ).fetchone()[0]

        feedback_distribution = connection.execute("""
            SELECT validated_label, COUNT(*) AS total
            FROM event_feedback
            GROUP BY validated_label
            ORDER BY total DESC
        """).fetchall()

        detection_distribution = connection.execute("""
            SELECT COALESCE(detection_type, 'ML') AS detection_type,
                   COUNT(*) AS total
            FROM events
            GROUP BY detection_type
        """).fetchall()

        decision_distribution = connection.execute("""
            SELECT COALESCE(decision, 'UNKNOWN') AS decision,
                   COUNT(*) AS total
            FROM events
            GROUP BY decision
        """).fetchall()

        pending_feedback = connection.execute("""
            SELECT COUNT(*)
            FROM events e
            LEFT JOIN event_feedback f ON f.event_id = e.id
            WHERE f.event_id IS NULL
        """).fetchone()[0]

        return {
            "total_events": total_events,
            "validated_events": total_feedback,
            "pending_validation": pending_feedback,
            "feedback_distribution": [
                {"label": row["validated_label"], "count": row["total"]}
                for row in feedback_distribution
            ],
            "detection_distribution": [
                {"type": row["detection_type"], "count": row["total"]}
                for row in detection_distribution
            ],
            "decision_distribution": [
                {"decision": row["decision"], "count": row["total"]}
                for row in decision_distribution
            ],
        }

    finally:
        connection.close()


def get_recent_events(limit=50):
    """Retourne les événements récents avec leur validation humaine."""
    limit = max(1, min(int(limit), 200))
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT
                e.id,
                e.ts,
                e.src_ip,
                e.dst_ip,
                e.decision,
                e.rf_label,
                e.anomaly_score,
                e.risk_score,
                e.risk_reason,
                e.detection_type,
                e.features_json,
                f.validated_label,
                f.comment,
                f.validated_at
            FROM events e
            LEFT JOIN event_feedback f ON f.event_id = e.id
            ORDER BY e.id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        events = []

        for row in rows:
            item = dict(row)

            # Les caractéristiques sont conservées sous forme JSON
            # dans SQLite. On les convertit en objet pour l'API.
            try:
                item["features"] = json.loads(
                    item.pop("features_json") or "{}"
                )
            except (TypeError, json.JSONDecodeError):
                item["features"] = {}

            events.append(item)

        return events

    finally:
        connection.close()


def get_ai_monitoring():
    """Construit le tableau de bord de supervision IA."""
    model = get_model_information()
    database = get_database_statistics()

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "database": database,
        "training_service": {
            "status": "not_instrumented",
            "message": (
                "L'état du service d'entraînement doit être transmis "
                "par auto_training_service.py."
            ),
        },
    }
