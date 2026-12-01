import os
import tempfile
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score, classification_report

from config import MODEL_PATH as CONFIG_MODEL_PATH
from learning.dataset_manager import (
    FEATURES,
    LABEL_ALIASES,
    RF_LABELS,
    get_successful_block_dataframe,
)


PROJECT_DIR = Path(__file__).resolve().parent.parent

# Même fichier de modèle que celui utilisé par Detectors.
MODEL_PATH = Path(CONFIG_MODEL_PATH)

if not MODEL_PATH.is_absolute():
    MODEL_PATH = PROJECT_DIR / MODEL_PATH


# Dataset initial de 23 caractéristiques.
# Tu pourras définir un autre chemin dans le fichier .env.
BASE_DATASET_PATH = Path(
    os.getenv(
        "TRAINING_DATASET",
        str(PROJECT_DIR / "data" / "combined_dataset_balanced.csv")
    )
)

MIN_SAMPLES_PER_CLASS = 10
MAX_ALLOWED_ACCURACY_DROP = 0.01
MAX_ALLOWED_F1_DROP = 0.01


def load_initial_dataset():
    """Charge le dataset initial et vérifie ses colonnes."""

    if not BASE_DATASET_PATH.exists():
        print(
            "[ATTENTION] Dataset initial introuvable :",
            BASE_DATASET_PATH
        )
        return pd.DataFrame(columns=FEATURES), pd.Series(dtype=str)

    print("[1] Chargement du dataset initial...")

    df = pd.read_csv(BASE_DATASET_PATH, low_memory=False)

    if "Label" not in df.columns:
        raise ValueError(
            "Le dataset initial doit posséder une colonne Label."
        )

    missing = [name for name in FEATURES if name not in df.columns]

    if missing:
        raise ValueError(
            "Caractéristiques absentes du dataset initial : "
            + ", ".join(missing)
        )

    X = df[FEATURES].copy()

    for column in FEATURES:
        X[column] = pd.to_numeric(
            X[column],
            errors="coerce"
        )

    y = df["Label"].astype(str).str.strip().str.upper()

    # Normalize in memory to the active model's supported classes.
    y = y.replace(LABEL_ALIASES)

    data = X.copy()
    data["Label"] = y

    data = data.replace(
        [float("inf"), -float("inf")],
        float("nan")
    )

    data = data.dropna()

    valid_rows = pd.Series(True, index=data.index)

    for column in FEATURES:
        valid_rows &= data[column] >= 0

    # Les deux valeurs -1 sont des sentinelles légitimes
    # pour les fenêtres TCP initiales.
    for column in (
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
    ):
        valid_rows |= (
            data[column].eq(-1)
            & data.drop(columns=["Label"]).ge(0).all(axis=1)
        )

    data = data.loc[
        data["Label"].isin(RF_LABELS)
    ].copy()

    # Vérification des valeurs négatives non autorisées.
    for column in FEATURES:
        if column not in {
            "Init_Win_bytes_forward",
            "Init_Win_bytes_backward",
        }:
            data = data[data[column] >= 0]

    for column in (
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
    ):
        data = data[data[column] >= -1]

    X = data[FEATURES].astype(float)
    y = data["Label"].astype(str)

    print("[DATASET INITIAL] Exemples conservés :", len(X))

    return X, y


def load_blocked_dataset():
    """Récupère les exemples de blocages réussis vérifiés dans SQLite."""

    print("[2] Chargement des blocages réussis...")

    X, y = get_successful_block_dataframe()

    print("[SQLITE] Blocages exploitables :", len(X))

    return X, y


def load_combined_dataset():
    """Fusionne le dataset initial et les événements validés."""

    X_initial, y_initial = load_initial_dataset()
    X_blocks, y_blocks = load_blocked_dataset()

    X = pd.concat(
        [X_initial, X_blocks],
        ignore_index=True
    )

    y = pd.concat(
        [y_initial, y_blocks],
        ignore_index=True
    )

    if X.empty:
        raise RuntimeError(
            "Aucune donnée d'entraînement disponible."
        )

    # Dernière vérification numérique.
    X = X.replace(
        [float("inf"), -float("inf")],
        float("nan")
    )

    valid = X.notna().all(axis=1) & y.notna()

    X = X.loc[valid].astype(float)
    y = y.loc[valid].astype(str)

    print("\n[DATASET FINAL] Répartition des classes :")
    print(y.value_counts())

    return X, y


def load_current_model():
    """Load the active RF, accepting the original estimator and wrapped candidates."""
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Active model not found: {MODEL_PATH}")
    saved = joblib.load(MODEL_PATH)
    if isinstance(saved, dict):
        data = saved
    else:
        data = {
            "model": saved,
            "features": list(getattr(saved, "feature_names_in_", [])),
            "classes": list(getattr(saved, "classes_", [])),
        }
    if not all(key in data for key in ("model", "features", "classes")):
        raise ValueError("Active model file has no usable estimator metadata.")
    if list(data["features"]) != FEATURES:
        raise ValueError("Active model does not match the expected 23 features/order.")
    if getattr(data["model"], "n_features_in_", None) != len(FEATURES):
        raise ValueError("Active estimator has the wrong feature count.")
    model_classes = [str(value) for value in getattr(data["model"], "classes_", [])]
    saved_classes = [str(value) for value in data["classes"]]
    if not model_classes or model_classes != saved_classes:
        raise ValueError("Saved model classes do not match the estimator.")
    data["classes"] = model_classes
    return data

def evaluate_model(model, X_test, y_test, name):
    """Calcule les métriques sur le même jeu de test."""

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    macro_f1 = f1_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0
    )

    print(f"\n--- Évaluation : {name} ---")
    print(f"Accuracy : {accuracy:.5f}")
    print(f"Macro F1 : {macro_f1:.5f}")

    print(
        classification_report(
            y_test,
            predictions,
            zero_division=0
        )
    )

    return {
        "accuracy": float(accuracy),
        "macro_f1": float(macro_f1),
    }


def save_candidate_atomically(model_data):
    """Sauvegarde puis remplace le modèle sans fichier partiel."""

    MODEL_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    fd, temporary_path = tempfile.mkstemp(
        prefix="random_forest_candidate_",
        suffix=".joblib",
        dir=MODEL_PATH.parent
    )

    os.close(fd)

    try:
        joblib.dump(model_data, temporary_path)

        # Vérifier que le fichier temporaire est relisible.
        check = joblib.load(temporary_path)

        if list(check["features"]) != FEATURES:
            raise ValueError(
                "Le modèle candidat ne possède pas les bonnes "
                "caractéristiques."
            )

        os.replace(temporary_path, MODEL_PATH)

    finally:
        if os.path.exists(temporary_path):
            os.unlink(temporary_path)


def train():
    print("=" * 65)
    print("AUTO-APPRENTISSAGE DU SMART FIREWALL")
    print("=" * 65)

    # 1. Charger le modèle actuellement utilisé.
    current_data = load_current_model()
    current_model = current_data["model"]
    expected_classes = set(current_data["classes"])
    # 2. Construire le dataset.
    X, y = load_combined_dataset()

    if set(y.unique()) != expected_classes:
        raise RuntimeError(
            "Les classes du dataset ne correspondent pas "
            "aux classes du modèle actuel.\n"
            f"Attendues : {sorted(expected_classes)}\n"
            f"Présentes : {sorted(set(y.unique()))}"
        )

    if y.nunique() < 2:
        raise RuntimeError(
            "Il faut au moins deux classes pour entraîner."
        )

    counts = y.value_counts()

    insufficient = counts[
        counts < MIN_SAMPLES_PER_CLASS
    ]

    if not insufficient.empty:
        raise RuntimeError(
            "Certaines classes ont moins de "
            f"{MIN_SAMPLES_PER_CLASS} exemples :\n"
            + insufficient.to_string()
        )

    # 3. Séparer entraînement et test.
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\n[3] Entraînement du nouveau Random Forest...")

    candidate = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=1
    )

    candidate.fit(X_train, y_train)

    # 4. Comparer ancien et nouveau modèles sur le même test.
    print("\n[4] Comparaison des modèles...")

    old_metrics = evaluate_model(
        current_model,
        X_test,
        y_test,
        "MODÈLE ACTUEL"
    )

    new_metrics = evaluate_model(
        candidate,
        X_test,
        y_test,
        "NOUVEAU MODÈLE"
    )

    accuracy_ok = (
        new_metrics["accuracy"]
        >= old_metrics["accuracy"] - MAX_ALLOWED_ACCURACY_DROP
    )

    f1_ok = (
        new_metrics["macro_f1"]
        >= old_metrics["macro_f1"] - MAX_ALLOWED_F1_DROP
    )

    if not accuracy_ok or not f1_ok:
        print("\n[REFUS] Le nouveau modèle n'est pas suffisamment fiable.")
        print("[REFUS] Le modèle actif est conservé.")
        return False

    # 5. Préparer le format attendu par ml/detectors.py.
    candidate_data = {
        "model": candidate,
        "features": FEATURES,
        "classes": list(candidate.classes_),
        "accuracy": new_metrics["accuracy"],
        "macro_f1": new_metrics["macro_f1"],
        "training_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "source": "dataset_initial_plus_validated_sqlite",
    }

    # 6. Remplacement atomique.
    print("\n[5] Validation réussie. Installation du modèle...")

    save_candidate_atomically(candidate_data)

    print("[SUCCÈS] Nouveau modèle enregistré :", MODEL_PATH)
    print("[INFO] Le service d'auto-apprentissage recharge le modèle actif après installation.")

    return True


if __name__ == "__main__":
    try:
        train()
    except Exception as exc:
        print(f"\n[ERREUR] Réentraînement interrompu : {exc}")
        raise
