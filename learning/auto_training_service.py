import threading
import time

from storage.db import connect
from learning.auto_trainer import train


CHECK_INTERVAL_SECONDS = 3600
MIN_NEW_VALIDATED_EVENTS = 50


def get_training_state():
    connection = connect()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS learning_state (
                name TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        row = connection.execute("""
            SELECT value
            FROM learning_state
            WHERE name = 'last_feedback_id'
        """).fetchone()

        connection.commit()

        return int(row["value"]) if row else 0

    finally:
        connection.close()


def get_feedback_progress(last_id):
    connection = connect()

    try:
        row = connection.execute("""
            SELECT
                COUNT(*) AS total,
                COALESCE(MAX(id), 0) AS max_id
            FROM event_feedback
            WHERE id > ?
        """, (last_id,)).fetchone()

        return int(row["total"]), int(row["max_id"])

    finally:
        connection.close()


def save_training_state(last_id):
    connection = connect()

    try:
        connection.execute("""
            INSERT INTO learning_state (name, value)
            VALUES ('last_feedback_id', ?)
            ON CONFLICT(name)
            DO UPDATE SET value = excluded.value
        """, (str(last_id),))

        connection.commit()

    finally:
        connection.close()


def training_worker(detectors):
    print("[AUTO-LEARNING] Service démarré.")

    while True:
        try:
            last_id = get_training_state()

            new_count, current_max_id = get_feedback_progress(
                last_id
            )

            print(
                "[AUTO-LEARNING] Nouveaux événements validés :",
                new_count
            )

            if new_count >= MIN_NEW_VALIDATED_EVENTS:

                print(
                    "[AUTO-LEARNING] Seuil atteint. "
                    "Démarrage du réentraînement."
                )

                success = train()

                if success:
                    # Recharger le nouveau Random Forest
                    # dans le détecteur déjà actif.
                    detectors.reload_model()

                    save_training_state(current_max_id)

                    print(
                        "[AUTO-LEARNING] Nouveau modèle chargé."
                    )

                else:
                    print(
                        "[AUTO-LEARNING] Modèle refusé. "
                        "L'ancien modèle reste actif."
                    )

            else:
                print(
                    "[AUTO-LEARNING] En attente de nouvelles "
                    "validations."
                )

        except Exception:
            import logging
            logging.exception(
                "[AUTO-LEARNING] Erreur du service."
            )

        time.sleep(CHECK_INTERVAL_SECONDS)


def start_auto_training(detectors):
    thread = threading.Thread(
        target=training_worker,
        args=(detectors,),
        name="auto-training-worker",
        daemon=True
    )

    thread.start()

    return thread
