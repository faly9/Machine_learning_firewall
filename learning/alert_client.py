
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


def send_alert(
    source_ip,
    risk_score,
    attack_type,
    reason,
    features=None
):
    """
    Transmet une proposition de blocage à FastAPI.

    Aucun blocage réseau n'est effectué ici.
    """

    try:
        ip = ip_address(source_ip)

        if ip.version != 4:
            logger.warning("IPv4 uniquement : %s", source_ip)
            return False

        if not API_KEY:
            logger.error("SMART_FW_API_KEY non configurée")
            return False

        payload = {
            "ip_address": str(ip),
            "risk_score": int(risk_score),
            "attack_type": str(attack_type),
            "reason": str(reason),
            "features": features or {},
            "source": "intelligent-firewall"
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
