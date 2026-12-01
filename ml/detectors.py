
from pathlib import Path
import math
import threading
from collections.abc import Mapping

import joblib
import pandas as pd
from river import anomaly


# ============================================================
# CONFIGURATION DU MODELE RANDOM FOREST
# ============================================================

from config import MODEL_PATH as CONFIG_MODEL_PATH

PROJECT_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = Path(CONFIG_MODEL_PATH)

if not MODEL_PATH.is_absolute():
    MODEL_PATH = PROJECT_DIR / MODEL_PATH
    

# Les 23 caractéristiques utilisées pendant l'entraînement.
EXPECTED_FEATURES = [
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
    "min_seg_size_forward"
]


# ============================================================
# NORMALISATION POUR HALFSAPCETREES
# ============================================================

CAPS = {
    "Destination Port": 65535.0,
    "Flow Duration": 120_000_000.0,
    "Total Fwd Packets": 10000.0,
    "Total Backward Packets": 10000.0,
    "Total Length of Fwd Packets": 10_000_000.0,
    "Total Length of Bwd Packets": 10_000_000.0,
    "Flow Bytes/s": 1_000_000_000.0,
    "Flow Packets/s": 1_000_000.0,
    "SYN Flag Count": 10000.0,
    "ACK Flag Count": 10000.0,
    "RST Flag Count": 10000.0,
    "FIN Flag Count": 10000.0,
    "Down/Up Ratio": 100.0,
    "Average Packet Size": 65535.0,
    "Packet Length Mean": 65535.0,
    "Fwd Packet Length Max": 65535.0,
    "Bwd Packet Length Max": 65535.0,
    "Flow IAT Mean": 120_000_000.0,
    "Flow IAT Std": 120_000_000.0,
    "Init_Win_bytes_forward": 65535.0,
    "Init_Win_bytes_backward": 65535.0,
    "act_data_pkt_fwd": 10000.0,
    "min_seg_size_forward": 1500.0
}


NEGATIVE_SENTINEL_FEATURES = {
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward"
}


# ============================================================
# DETECTEURS
# ============================================================

class Detectors:

    @staticmethod
    def _load_model(path):
        data = joblib.load(path)
        if isinstance(data, dict):
            model = data.get("model")
            features = list(data.get("features", []))
            classes = [str(value) for value in data.get("classes", [])]
            metadata = data
        else:
            model = data
            features = [str(name) for name in getattr(model, "feature_names_in_", [])]
            classes = [str(value) for value in getattr(model, "classes_", [])]
            metadata = {"model": model, "features": features, "classes": classes}
        if model is None or not callable(getattr(model, "predict", None)):
            raise ValueError("Le modèle sauvegardé ne fournit pas predict().")
        if features != EXPECTED_FEATURES:
            raise ValueError("Le modèle doit utiliser les 23 caractéristiques dans leur ordre attendu.")
        if getattr(model, "n_features_in_", None) != len(EXPECTED_FEATURES):
            raise ValueError("Nombre incorrect de caractéristiques dans le Random Forest.")
        model_features = [str(name) for name in getattr(model, "feature_names_in_", [])]
        if model_features and model_features != EXPECTED_FEATURES:
            raise ValueError("Les noms ou l'ordre des caractéristiques ne correspondent pas au modèle.")
        model_classes = [str(value) for value in getattr(model, "classes_", [])]
        if not classes or not model_classes or classes != model_classes:
            raise ValueError("Les classes sauvegardées ne correspondent pas au Random Forest.")
        if hasattr(model, "n_jobs"):
            model.n_jobs = 1
        return model, features, classes, metadata

    def __init__(self):
        if not MODEL_PATH.exists():
            raise FileNotFoundError(f"Modele Random Forest introuvable : {MODEL_PATH}")

        self._model_lock = threading.RLock()
        self.rf, self.features, self.classes, metadata = self._load_model(MODEL_PATH)

        print("=" * 55)
        print("RANDOM FOREST CHARGE")
        print("=" * 55)
        print(f"Modele : {MODEL_PATH.name}")
        print(f"Caracteristiques : {len(self.features)}")
        print(f"Nombre de classes : {len(self.classes)}")
        print(f"Accuracy enregistree : {metadata.get('accuracy')}")
        print("\nClasses reconnues :")
        for classe in self.classes:
            print(f" - {classe}")

        self.hst = anomaly.HalfSpaceTrees(
            n_trees=25,
            height=8,
            window_size=250,
            seed=42,
        )
        self.hst_seen = 0

    # ========================================================
    # PREPARATION DES 23 CARACTERISTIQUES
    # ========================================================

    def prepare_features(self, features):

        if not isinstance(features, Mapping):
            raise TypeError("Features must be provided as a mapping.")

        missing = [
            name for name in self.features
            if name not in features
        ]

        if missing:
            raise ValueError(
                f"Caractéristiques manquantes : {missing}"
            )

        result = {}

        for name in self.features:

            try:
                value = float(features[name])

            except (TypeError, ValueError):
                raise ValueError(
                    f"Valeur non numérique pour {name}: {features[name]}"
                )

            if not math.isfinite(value):
                raise ValueError(
                    f"Valeur invalide pour {name}: {value}"
                )

            if value < 0:

                if (
                    name in NEGATIVE_SENTINEL_FEATURES
                    and value == -1
                ):
                    pass

                else:
                    raise ValueError(
                        f"Valeur négative interdite pour {name}: {value}"
                    )

            result[name] = value

        return result

    # ========================================================
    # CLASSIFICATION RANDOM FOREST
    # ========================================================

    def classify(self, features):

        clean = self.prepare_features(features)

        # Respecter exactement l'ordre du modèle entraîné
        x = pd.DataFrame(
            [[clean[name] for name in self.features]],
            columns=self.features
        )

        with self._model_lock:
            prediction = self.rf.predict(x)[0]

        return str(prediction)

    # ========================================================
    # NORMALISATION POUR LE DETECTEUR D'ANOMALIES
    # ========================================================

    def normalize(self, features):

        clean = self.prepare_features(features)

        normalized = {}

        for name in self.features:

            value = clean[name]

            if value == -1:
                normalized[name] = 0.0
                continue

            normalized[name] = min(
                1.0,
                value / CAPS[name]
            )

        return normalized

    # ========================================================
    # DETECTION D'ANOMALIES HALFSAPCETREES
    # ========================================================

    def anomaly_score(self, features):

        x = self.normalize(features)

        return float(self.hst.score_one(x))

    def learn_normal(self, features):
        """Update anomaly baseline only after a benign, low-anomaly flow."""
        self.hst.learn_one(self.normalize(features))
        self.hst_seen += 1

    # ========================================================
    # RECHARGEMENT DU RANDOM FOREST
    # ========================================================

    def reload_model(self):
        new_rf, new_features, new_classes, _ = self._load_model(MODEL_PATH)
        with self._model_lock:
            self.rf, self.features, self.classes = new_rf, new_features, new_classes
        print("[AUTO-LEARNING] Random Forest reloaded successfully.")
