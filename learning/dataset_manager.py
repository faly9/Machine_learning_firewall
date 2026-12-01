import json
import math

import pandas as pd

from storage.db import connect


# Labels after in-memory normalization to the estimator's classes.
RF_LABELS = {
    "BENIGN",
    "BOTNET",
    "DDOS",
    "DOS",
    "FTP_BRUTE_FORCE",
    "INFILTRATION",
    "PORTSCAN",
    "SSH_BRUTE_FORCE",
    "WEB_ATTACK",
}
LABEL_ALIASES = {"PORTSCAN_BEHAVIOR": "PORTSCAN"}

FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "FIN Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Packet Length Mean",
    "Fwd Packet Length Max",
    "Bwd Packet Length Max",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
]

NEGATIVE_SENTINELS = {
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
}


def _clean_features(raw_features):
    """Vérifie et remet les 23 caractéristiques dans le bon ordre."""

    if not isinstance(raw_features, dict):
        return None

    if any(name not in raw_features for name in FEATURES):
        return None

    clean = {}

    for name in FEATURES:
        if isinstance(raw_features[name], bool) or not isinstance(raw_features[name], (int, float)):
            return None
        try:
            value = float(raw_features[name])
        except (TypeError, ValueError):
            return None

        if not math.isfinite(value):
            return None

        if value < 0:
            if not (name in NEGATIVE_SENTINELS and value == -1):
                return None

        clean[name] = value

    return clean


def get_successful_block_samples():
    """
    Compatibilité historique: ne retourne désormais que les blocages
    réussis possédant un label d'attaque et les 23 caractéristiques.
    """

    connection = connect()

    try:
        rows = connection.execute("""
            SELECT
                e.id AS event_id,
                b.id AS block_id,
                b.features_json,
                b.attack_type AS validated_label,
                b.block_status,
                b.block_type,
                b.source_ip,
                e.src_ip
            FROM events AS e
            INNER JOIN successful_blocks AS b
                ON b.event_id = e.id
            WHERE b.block_status = 'SUCCESS'
              AND b.features_json IS NOT NULL
              AND b.attack_type != 'BENIGN'
              AND UPPER(COALESCE(e.decision, '')) NOT LIKE '%TEST%'
              AND UPPER(COALESCE(e.detection_type, '')) NOT LIKE '%TEST%'
              AND UPPER(COALESCE(e.detail, '')) NOT LIKE '%TEST%'
              AND UPPER(COALESCE(e.detection_type, '')) NOT LIKE '%DEMO%'
            ORDER BY e.id
        """).fetchall()

    finally:
        connection.close()

    samples = []
    skipped = 0

    for row in rows:
        label = str(row["validated_label"]).strip().upper()
        label = LABEL_ALIASES.get(label, label)

        # Les labels historiques non representes par le modele sont exclus.
        if label not in RF_LABELS:
            skipped += 1
            continue

        try:
            raw_features = json.loads(row["features_json"])
        except (TypeError, json.JSONDecodeError):
            skipped += 1
            continue

        features = _clean_features(raw_features)

        if features is None:
            skipped += 1
            continue

        if str(row["source_ip"]) != str(row["src_ip"]):
            skipped += 1
            continue

        samples.append({
            "event_id": row["event_id"],
            "block_id": row["block_id"],
            "label": label,
            "features": features,
        })

    print(
        f"[DATASET] Échantillons valides : {len(samples)}"
    )
    print(
        f"[DATASET] Échantillons ignorés : {skipped}"
    )

    return samples


def get_validated_samples():
    """Backward-compatible name; results are successful blocks only."""
    return get_successful_block_samples()


def get_successful_block_dataframe():
    """Retourne les blocages réussis vérifiés prêts pour scikit-learn."""

    samples = get_successful_block_samples()

    if not samples:
        return pd.DataFrame(columns=FEATURES), pd.Series(dtype=str)

    X = pd.DataFrame(
        [sample["features"] for sample in samples],
        columns=FEATURES,
    )

    y = pd.Series(
        [sample["label"] for sample in samples],
        name="Label",
        dtype=str,
    )

    return X, y


def get_validated_dataframe():
    """Ancien nom conservé pour compatibilité; seules les règles de blocage comptent."""
    return get_successful_block_dataframe()
