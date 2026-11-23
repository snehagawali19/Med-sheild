from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live")
async def live() -> dict:
    """The process is up and serving HTTP."""
    return {"status": "ok"}


@router.get("/ready")
async def ready(request: Request) -> JSONResponse:
    """All dependencies needed to serve traffic are available."""
    state = request.app.state
    db_ok = False
    engine = getattr(state, "engine", None)
    if engine is not None:
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            db_ok = False

    checks: dict[str, bool] = {
        "startup_complete": getattr(state, "started", False),
        "detector_loaded": getattr(state, "detector", None) is not None,
        "upstream_configured": getattr(state, "upstream", None) is not None,
        "database_reachable": db_ok,
        "audit_configured": getattr(state, "audit", None) is not None,
        "policies_loaded": getattr(state, "policies", None) is not None,
    }
    is_ready = all(checks.values())
    return JSONResponse(
        status_code=200 if is_ready else 503,
        content={"status": "ready" if is_ready else "not_ready", "checks": checks},
    )
