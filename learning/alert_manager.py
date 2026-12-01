
from learning.alert_client import send_alert


RISK_THRESHOLD = 80


def evaluate_and_report(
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
    Signale les IP présentant un risque élevé.

    Important :
    Cette fonction ne bloque jamais directement une IP.
    """

    is_collective_ddos = (
        str(source_ip).upper() == "MULTIPLE"
        and str(attack_type).upper() == "DDOS"
        and blockable is False
    )

    if risk_score is None and is_collective_ddos:
        risk_score = 100

    if previously_blocked:
        if risk_score is None or risk_score < RISK_THRESHOLD:
            risk_score = 100
        if str(attack_type).upper() in {"BENIGN", "NORMAL", "UNKNOWN", "0", ""}:
            attack_type = "PREVIOUSLY_BLOCKED_IP"
        reason = (
            "Adresse déjà bloquée auparavant; nouveau trafic observé. "
            + str(reason or "")
        )

    if risk_score is None or risk_score < RISK_THRESHOLD:
        return False

    if attack_type in ("BENIGN", "NORMAL", "UNKNOWN"):
        return False

    return send_alert(
        source_ip=source_ip,
        risk_score=risk_score,
        attack_type=attack_type,
        reason=reason,
        features=features,
        blockable=blockable,
        event_id=event_id,
        previously_blocked=previously_blocked,
    )
