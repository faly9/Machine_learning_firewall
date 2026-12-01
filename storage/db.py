
import json
import logging
import math
import sqlite3
from pathlib import Path

from config import DB_PATH

logger = logging.getLogger(__name__)


# Les classes reconnues par le Random Forest
VALID_LABELS = {
    "BENIGN",
    "BOTNET",
    "DDOS",
    "DOS",
    "FTP_BRUTE_FORCE",
    "INFILTRATION",
    "PORTSCAN",
    "SSH_BRUTE_FORCE",
    "WEB_ATTACK",
    "PORTSCAN_BEHAVIOR",
}


def connect():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)

    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row

    con.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts DATETIME DEFAULT CURRENT_TIMESTAMP,
            src_ip TEXT NOT NULL,
            duration REAL,
            packets REAL,
            bytes REAL,
            protocol_tcp REAL,
            protocol_udp REAL,
            protocol_icmp REAL,
            syn_packets REAL,
            unique_dst_ports REAL,
            failed_estimate REAL,
            true_label TEXT,
            decision TEXT NOT NULL,
            rf_label TEXT,
            anomaly_score REAL,
            detail TEXT
        )
    """)

    # Ajouter les nouvelles colonnes sans supprimer les anciennes données.
    existing = {
        row["name"]
        for row in con.execute("PRAGMA table_info(events)")
    }

    migrations = {
        "features_json": "TEXT",
        "detection_type": "TEXT DEFAULT 'ML'",
        "dst_ip": "TEXT",
        "risk_score": "REAL",
        "risk_reason": "TEXT",
        "external_alert_id": "INTEGER",
    }

    for column, sql_type in migrations.items():
        if column not in existing:
            con.execute(
                f"ALTER TABLE events ADD COLUMN {column} {sql_type}"
            )

    # Les validations humaines sont séparées des prédictions automatiques.
    con.execute("""
        CREATE TABLE IF NOT EXISTS event_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL UNIQUE,
            validated_label TEXT NOT NULL,
            comment TEXT,
            validated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(event_id) REFERENCES events(id)
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS imported_feedback (
            external_alert_id INTEGER PRIMARY KEY,
            event_id INTEGER NOT NULL UNIQUE,
            imported_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(event_id) REFERENCES events(id)
        )
    """)

    # Les décisions Sentinel sont conservées séparément des événements
    # d'apprentissage: seul un blocage vérifié peut créer une ligne ici.
    con.execute("""
        CREATE TABLE IF NOT EXISTS successful_blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL UNIQUE,
            external_alert_id INTEGER NOT NULL UNIQUE,
            source_ip TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            risk_score REAL NOT NULL,
            features_json TEXT NOT NULL,
            block_type TEXT NOT NULL CHECK(block_type IN ('AUTO', 'MANUAL')),
            block_status TEXT NOT NULL CHECK(block_status = 'SUCCESS'),
            blocked_at TEXT NOT NULL,
            block_reference TEXT NOT NULL UNIQUE,
            imported_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(event_id) REFERENCES events(id)
        )
    """)

    # Historique de blocage, séparé des exemples d'entraînement à 23 valeurs.
    con.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ip_history (
            external_alert_id INTEGER PRIMARY KEY,
            ip_address TEXT NOT NULL,
            attack_type TEXT,
            blocked_at TEXT,
            block_result TEXT,
            imported_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    con.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_src_ip_ts
        ON events(src_ip, ts)
    """)

    con.commit()
    return con


def add_event(
    src_ip,
    decision,
    rf_label,
    anomaly_score,
    features=None,
    detail="",
    detection_type="ML",
    dst_ip=None,
    risk_score=None,
    risk_reason=None,
):
    features = features or {}

    # Les 23 caractéristiques sont conservées intégralement en JSON.
    features_json = json.dumps(
        features,
        ensure_ascii=False,
        allow_nan=False,
    )

    # Compatibilité avec les anciennes colonnes de la base.
    legacy_values = {
        "duration": features.get("Flow Duration"),
        "packets": (
            (features.get("Total Fwd Packets") or 0)
            + (features.get("Total Backward Packets") or 0)
        ),
        "bytes": (
            (features.get("Total Length of Fwd Packets") or 0)
            + (features.get("Total Length of Bwd Packets") or 0)
        ),
        "syn_packets": features.get("SYN Flag Count"),
    }

    con = connect()

    columns = {
        row["name"]
        for row in con.execute("PRAGMA table_info(events)")
    }

    values = {
        "src_ip": src_ip,
        "decision": decision,
        "rf_label": rf_label,
        "anomaly_score": anomaly_score,
        "detail": detail,
        "features_json": features_json,
        "detection_type": detection_type,
        "dst_ip": dst_ip,
        "risk_score": risk_score,
        "risk_reason": risk_reason,
        **legacy_values,
    }

    selected = [
        (name, value)
        for name, value in values.items()
        if name in columns
    ]

    names = ", ".join(name for name, _ in selected)
    placeholders = ", ".join("?" for _ in selected)

    con.execute(
        f"INSERT INTO events ({names}) VALUES ({placeholders})",
        [value for _, value in selected],
    )

    event_id = con.execute(
        "SELECT last_insert_rowid()"
    ).fetchone()[0]

    con.commit()
    con.close()

    return event_id


def add_feedback(event_id, label, comment=""):
    label = label.strip().upper()
    if label not in VALID_LABELS:
        raise ValueError(f"Classe invalide : {label}")
    con = connect()
    try:
        if not con.execute("SELECT id FROM events WHERE id = ?", (event_id,)).fetchone():
            raise ValueError(f"Événement {event_id} introuvable")
        con.execute("""
            INSERT INTO event_feedback (event_id, validated_label, comment)
            VALUES (?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                validated_label = excluded.validated_label,
                comment = excluded.comment,
                validated_at = CURRENT_TIMESTAMP
        """, (event_id, label, comment))
        con.commit()
    finally:
        con.close()


def import_blocked_ip_history(records):
    """Store blocked-IP history without requiring model features."""
    import ipaddress

    imported = 0
    con = connect()
    try:
        for record in records:
            if not isinstance(record, dict):
                continue
            try:
                alert_id = int(record.get("external_alert_id"))
                address = str(ipaddress.IPv4Address(record.get("ip_address")))
            except (TypeError, ValueError):
                continue
            if alert_id <= 0:
                continue
            cursor = con.execute("""
                INSERT OR IGNORE INTO blocked_ip_history
                    (external_alert_id, ip_address, attack_type, blocked_at, block_result)
                VALUES (?, ?, ?, ?, ?)
            """, (
                alert_id, address,
                str(record.get("attack_type") or "UNKNOWN").strip().upper(),
                str(record.get("blocked_at") or ""),
                str(record.get("block_result") or ""),
            ))
            imported += cursor.rowcount == 1
        con.commit()
        return imported
    finally:
        con.close()


def was_previously_blocked(ip):
    """Return whether Sentinel has a successful block record for this IP."""
    con = connect()
    try:
        return con.execute(
            "SELECT 1 FROM blocked_ip_history WHERE ip_address=? LIMIT 1",
            (str(ip),),
        ).fetchone() is not None
    finally:
        con.close()


def import_successful_block(
    alert_id, event_id, source_ip, attack_type, risk_score, features,
    block_type, blocked_at, block_reference,
):
    """Import one verified block only when it matches a complete local event."""
    from learning.dataset_manager import FEATURES, _clean_features

    if not event_id or not alert_id or block_type not in {"AUTO", "MANUAL"}:
        logger.warning("Blocage Sentinel ignoré: identifiant ou type de blocage invalide")
        return False
    try:
        event_id = int(event_id)
        alert_id = int(alert_id)
    except (TypeError, ValueError):
        logger.warning("Blocage Sentinel ignoré: identifiant d'événement/alerte invalide")
        return False
    label = str(attack_type or "").strip().upper()
    if label == "PORTSCAN_BEHAVIOR":
        label = "PORTSCAN"
    if label not in VALID_LABELS - {"BENIGN", "PORTSCAN_BEHAVIOR"}:
        logger.warning("Blocage Sentinel ignoré: classe d'attaque invalide (%s)", label)
        return False
    try:
        score = float(risk_score)
        if not math.isfinite(score) or not 0 <= score <= 100:
            return False
        clean = _clean_features(features)
        if clean is None or list(clean) != FEATURES:
            logger.warning("Blocage Sentinel ignoré: 23 caractéristiques absentes ou invalides (alerte=%s)", alert_id)
            return False
    except (TypeError, ValueError):
        logger.warning("Blocage Sentinel ignoré: score de risque invalide (alerte=%s)", alert_id)
        return False
    if not blocked_at or not block_reference:
        logger.warning("Blocage Sentinel ignoré: date ou référence de blocage absente (alerte=%s)", alert_id)
        return False

    con = connect()
    try:
        event = con.execute(
            "SELECT src_ip, rf_label, risk_score, features_json FROM events WHERE id=?",
            (int(event_id),),
        ).fetchone()
        if not event:
            logger.warning("Blocage Sentinel ignoré: event_id=%s absent de la base du moteur", event_id)
            return False
        event_label = str(event["rf_label"] or "").strip().upper()
        if event_label == "PORTSCAN_BEHAVIOR":
            event_label = "PORTSCAN"
        if str(event["src_ip"]) != str(source_ip) or event_label != label:
            logger.warning("Blocage Sentinel ignoré: IP/classe ne correspond pas à l'événement %s", event_id)
            return False
        try:
            event_features = _clean_features(json.loads(event["features_json"] or "{}"))
        except (TypeError, json.JSONDecodeError):
            event_features = None
        if event_features is None or event_features != clean:
            logger.warning("Blocage Sentinel ignoré: caractéristiques absentes ou différentes pour l'événement %s", event_id)
            return False
        event_score = event["risk_score"]
        if event_score is not None and not math.isclose(float(event_score), score, rel_tol=0, abs_tol=0.01):
            logger.warning("Blocage Sentinel ignoré: score différent pour l'événement %s", event_id)
            return False
        cursor = con.execute("""
            INSERT OR IGNORE INTO successful_blocks (
                event_id, external_alert_id, source_ip, attack_type,
                risk_score, features_json, block_type, block_status,
                blocked_at, block_reference
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'SUCCESS', ?, ?)
        """, (
            int(event_id), int(alert_id), str(source_ip), label, score,
            json.dumps(clean, ensure_ascii=False, allow_nan=False),
            block_type, str(blocked_at), str(block_reference),
        ))
        con.commit()
        return cursor.rowcount == 1
    finally:
        con.close()

def recent_events(limit=100):
    con = connect()

    rows = con.execute("""
        SELECT
            e.*,
            f.validated_label,
            f.comment AS validation_comment
        FROM events e
        LEFT JOIN event_feedback f ON f.event_id = e.id
        ORDER BY e.id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    con.close()
    return [dict(row) for row in rows]


def get_ip_history(src_ip, minutes=5):
    con = connect()

    rows = con.execute("""
        SELECT id, ts, decision, rf_label, detection_type
        FROM events
        WHERE src_ip = ?
          AND ts >= datetime('now', ?)
        ORDER BY id DESC
    """, (src_ip, f"-{int(minutes)} minutes")).fetchall()

    con.close()
    return [dict(row) for row in rows]

def update_event_risk(event_id, risk_score, risk_reason):
    con = connect()

    try:
        con.execute("""
            UPDATE events
            SET risk_score = ?,
                risk_reason = ?
            WHERE id = ?
        """, (
            risk_score,
            risk_reason,
            event_id
        ))

        con.commit()

    finally:
        con.close()
