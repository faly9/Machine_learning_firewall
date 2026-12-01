"""Routes de supervision du moteur IA."""

from fastapi import APIRouter, HTTPException, Query

from learning.monitoring import (
    get_ai_monitoring,
    get_recent_events,
)

router = APIRouter(prefix="/ai", tags=["AI Monitoring"])


@router.get("/monitoring")
def ai_monitoring():
    """État du modèle et statistiques de la base de données."""
    try:
        return get_ai_monitoring()
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Erreur de supervision IA : {error}",
        )


@router.get("/events")
def ai_events(limit: int = Query(default=50, ge=1, le=200)):
    """Événements récents et validations humaines."""
    try:
        return {
            "count": limit,
            "events": get_recent_events(limit),
        }
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Impossible de récupérer les événements : {error}",
        )
