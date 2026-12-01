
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
BLOCKED_EVENTS_ENDPOINT = f"{API_URL}/api/v1/ai/learning/feedback"
BLOCKED_IPS_ENDPOINT = f"{API_URL}/api/v1/ai/learning/blocked-ips"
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


def sync_blocked_events():
    """Import verified Sentinel blocks, never administrative decisions alone."""
    if not API_KEY:
        logger.warning("SMART_FW_API_KEY absent; synchronisation du feedback suspendue")
        return 0
    from storage.db import import_successful_block

    request = urllib.request.Request(BLOCKED_EVENTS_ENDPOINT, headers={"X-API-Key": API_KEY})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            records = json.loads(response.read().decode("utf-8"))
        if not isinstance(records, list):
            raise ValueError("Réponse feedback invalide")
        imported = 0
        for record in records:
            if not isinstance(record, dict) or not record.get("alert_id"):
                continue
            if str(record.get("alert_status", "")).lower() != "blocked":
                continue
            if record.get("block_status") != "SUCCESS":
                continue
            if str(record.get("block_type", "")).upper() not in {"AUTO", "MANUAL"}:
                continue
            event_id = import_successful_block(
                alert_id=record.get("external_alert_id", record["alert_id"]),
                event_id=record.get("event_id"),
                source_ip=record.get("ip_address"),
                attack_type=record.get("attack_type"),
                risk_score=record.get("risk_score"),
                features=record.get("features"),
                block_type=record.get("block_type"),
                blocked_at=record.get("blocked_at"),
                block_reference=record.get("block_reference"),
            )
            imported += event_id is True
        logger.info("[AUTO-LEARNING] Blocages Sentinel exploitables importés: %s", imported)
        return imported
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
        logger.exception("Échec de la synchronisation des feedbacks Sentinel")
        return 0


def sync_blocked_ip_history():
    """Sync Sentinel block history separately from 23-feature training data."""
    if not API_KEY:
        logger.warning("SMART_FW_API_KEY absent; mémoire des IP bloquées suspendue")
        return 0
    from storage.db import import_blocked_ip_history

    request = urllib.request.Request(BLOCKED_IPS_ENDPOINT, headers={"X-API-Key": API_KEY})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            records = json.loads(response.read().decode("utf-8"))
        if not isinstance(records, list):
            raise ValueError("Réponse historique des blocages invalide")
        imported = import_blocked_ip_history(records)
        logger.info("[BLOCK-MEMORY] Historique des IP bloquées synchronisé : %s nouveau(x)", imported)
        return imported
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
        logger.exception("Échec de la synchronisation de l'historique des IP bloquées")
        return 0


def send_alert(
    source_ip,
    risk_score,
    attack_type,
    reason,
    features=None,
    blockable=True,
    event_id=None,
    previously_blocked=False,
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
            "event_id": event_id,
            "previously_blocked": bool(previously_blocked),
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
