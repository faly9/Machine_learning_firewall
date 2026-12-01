
import json
import os
import urllib.request
from pathlib import Path

from dotenv import load_dotenv


# Chemin du projet intelligent-firewall
PROJECT_DIR = Path(__file__).resolve().parent.parent

# Charger les variables du fichier .env
load_dotenv(PROJECT_DIR / ".env")

# Configuration API (après le chargement du .env)
API_URL = os.getenv(
    "SMART_FW_API_URL",
    "http://127.0.0.1:8000"
).rstrip("/")

API_KEY = os.getenv("SMART_FW_API_KEY", "")

# Fichier de sortie
OUTPUT = (
    PROJECT_DIR
    / "data"
    / "admin_feedback.jsonl"
)


def export_feedback():

    if not API_KEY:
        raise RuntimeError(
            "SMART_FW_API_KEY non configurée. Vérifie le fichier .env"
        )

    url = API_URL + "/api/v1/ai/learning/feedback"

    request = urllib.request.Request(
        url,
        headers={
            "X-API-Key": API_KEY
        }
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=10
        ) as response:

            records = json.loads(
                response.read().decode("utf-8")
            )

    except Exception as exc:
        raise RuntimeError(
            f"Erreur lors de la récupération des feedbacks : {exc}"
        ) from exc

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with OUTPUT.open(
        "w",
        encoding="utf-8"
    ) as file:

        for record in records:

            item = {
                "alert_id": record["alert_id"],
                "features": record["features"],
                "label": record["confirmed_label"],
                "predicted_label": record["predicted_label"]
            }

            file.write(
                json.dumps(item, ensure_ascii=False) + "\n"
            )

    print(f"{len(records)} retours exportés.")
    print(f"Fichier : {OUTPUT}")


if __name__ == "__main__":
    export_feedback()
