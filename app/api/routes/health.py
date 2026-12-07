from fastapi import APIRouter, Depends, Response, status
from app.services.health import HealthService
from app.dependencies.services import get_health_service
from app.schemas.health import HealthCheckResponse
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/health", tags=["Health"])

# Kubernetes-style probes, mounted at the root (unversioned) by app.main
probes_router = APIRouter(tags=["Health"])


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=HealthCheckResponse,
    summary="Health check",
    description="**Check the health status of the service and its dependencies.**",
)
async def health_check(health_service: HealthService = Depends(get_health_service)) -> HealthCheckResponse:
    """Return service health summary."""
    return await health_service.check_health()


@probes_router.get(
    "/livez",
    summary="Liveness probe",
    description="**The process is up and serving requests.** Never touches dependencies, so a database outage "
    "does not make the orchestrator restart healthy pods.",
)
async def livez() -> dict:
    return {"status": "ok"}


@probes_router.get(
    "/readyz",
    summary="Readiness probe",
    description="**The instance can serve traffic** (database reachable). Returns 503 otherwise.",
    responses={503: {"description": "A dependency is unavailable"}},
)
async def readyz(response: Response, health_service: HealthService = Depends(get_health_service)) -> dict:
    try:
        health = await health_service.check_health()
        ready = health.status == "healthy"
        checks = {name: check.status for name, check in health.checks.items()}
    except Exception:
        logger.warning("Readiness check failed", exc_info=True)
        ready, checks = False, {"database": "unhealthy"}

    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {"status": "ready" if ready else "not_ready", "checks": checks}
