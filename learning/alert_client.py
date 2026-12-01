
import json
import logging
import os
import urllib.request
import urllib.error
from ipaddress import ip_address

logger = logging.getLogger(__name__)

API_URL = os.getenv(
    "SMART_FW_API_URL",
    "http://127.0.0.1:8000"
).rstrip("/")

API_KEY = os.getenv("SMART_FW_API_KEY", "")

ALERT_ENDPOINT = f"{API_URL}/api/v1/ai/alerts"
FEEDBACK_ENDPOINT = f"{API_URL}/api/v1/ai/learning/feedback"
AUTOMATION_ENDPOINT = f"{API_URL}/api/v1/ai/automation"


def get_automation_settings():
    if not API_KEY:
        return None
    request = urllib.request.Request(AUTOMATION_ENDPOINT, headers={"X-API-Key": API_KEY})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
        return payload.get("settings") if isinstance(payload, dict) else None
    except Exception:
        logger.exception("Impossible de récupérer les réglages Sentinel")
        return None


def sync_feedback():
    """Pull administrator decisions into the engine database exactly once."""
    if not API_KEY:
        logger.warning("SMART_FW_API_KEY absent; synchronisation du feedback suspendue")
        return 0
    from storage.db import import_external_feedback

    request = urllib.request.Request(FEEDBACK_ENDPOINT, headers={"X-API-Key": API_KEY})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            records = json.loads(response.read().decode("utf-8"))
        if not isinstance(records, list):
            raise ValueError("Réponse feedback invalide")
        imported = 0
        for record in records:
            if not isinstance(record, dict) or not record.get("alert_id"):
                continue
            event_id = import_external_feedback(
                alert_id=record["alert_id"],
                source_ip=record.get("ip_address"),
                predicted_label=record.get("predicted_label"),
                label=record.get("confirmed_label", ""),
                features=record.get("features"),
                comment=record.get("comment") or "",
            )
            imported += event_id is not None
        return imported
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
        logger.exception("Échec de la synchronisation des feedbacks Sentinel")
        return 0


def send_alert(
    source_ip,
    risk_score,
    attack_type,
    reason,
    features=None,
    blockable=True,
):
    """
    Transmet une proposition de blocage à FastAPI.

    Aucun blocage réseau n'est effectué ici.
    """

    try:
        is_collective = str(source_ip).upper() == "MULTIPLE"
        if is_collective:
            if str(attack_type).upper() != "DDOS" or blockable is not False:
                logger.warning("Une alerte MULTIPLE doit être un DDoS collectif non bloquable")
                return False
            normalized_ip = "MULTIPLE"
        else:
            ip = ip_address(source_ip)
            if ip.version != 4:
                logger.warning("IPv4 uniquement : %s", source_ip)
                return False
            normalized_ip = str(ip)

        if not API_KEY:
            logger.error("SMART_FW_API_KEY non configurée")
            return False

        payload = {
            "ip_address": normalized_ip,
            "risk_score": int(risk_score),
            "attack_type": str(attack_type),
            "reason": str(reason),
            "features": features or {},
            "source": "intelligent-firewall",
            "blockable": bool(blockable and not is_collective),
        }

        data = json.dumps(payload).encode("utf-8")

        request = urllib.request.Request(
            ALERT_ENDPOINT,
            data=data,
            headers={
                "Content-Type": "application/json",
                "X-API-Key": API_KEY
            },
            method="POST"
        )

        with urllib.request.urlopen(
            request,
            timeout=5
        ) as response:

            result = json.loads(
                response.read().decode("utf-8")
            )

            logger.info(
                "Alerte transmise : IP=%s, ID=%s",
                source_ip,
                result.get("id")
            )

            return True

    except (ValueError, TypeError):
        logger.exception("Données d'alerte invalides")
        return False

    except urllib.error.HTTPError as exc:
        logger.error(
            "Erreur API HTTP : %s",
            exc.code
        )
        return False

    except Exception:
        logger.exception(
            "Impossible de transmettre l'alerte"
        )
        return False
