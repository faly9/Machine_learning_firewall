import json
import math

import pandas as pd

from storage.db import connect


# Labels after in-memory normalization to the estimator's classes.
RF_LABELS = {
    "BENIGN",
    "BRUTE_FORCE",
    "DDOS",
    "DOS",
    "PORTSCAN",
    "WEB_ATTACK",
}

LABEL_ALIASES = {
    "NORMAL": "BENIGN",
    "0": "BENIGN",
    "FTP_BRUTE_FORCE": "BRUTE_FORCE",
    "SSH_BRUTE_FORCE": "BRUTE_FORCE",
    "PORTSCAN_BEHAVIOR": "PORTSCAN",
}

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


def get_validated_samples():
    """
    Récupère uniquement les événements qui possèdent
    une étiquette validée et les 23 caractéristiques.
    """

    connection = connect()

    try:
        rows = connection.execute("""
            SELECT
                e.id,
                e.features_json,
                f.id AS feedback_id,
                f.validated_label,
                e.decision,
                e.detection_type,
                e.detail
            FROM events AS e
            INNER JOIN event_feedback AS f
                ON f.event_id = e.id
            WHERE e.features_json IS NOT NULL
              AND UPPER(COALESCE(e.decision, '')) NOT LIKE '%TEST%'
              AND UPPER(COALESCE(e.detection_type, '')) NOT LIKE '%TEST%'
              AND UPPER(COALESCE(e.detail, '')) NOT LIKE '%TEST%'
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

        samples.append({
            "event_id": row["id"],
            "feedback_id": row["feedback_id"],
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


def get_validated_dataframe():
    """Retourne X et y prêts pour scikit-learn."""

    samples = get_validated_samples()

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
