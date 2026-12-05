import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from medshield.api.middleware import register_middleware
from medshield.api.routes import audit as audit_routes
from medshield.api.routes import detect, health, proxy
from medshield.api.routes import policies as policy_routes
from medshield.api.routes import ui as ui_routes
from medshield.core.config import Settings, get_settings
from medshield.core.errors import DetectorUnavailableError, register_error_handlers
from medshield.core.logging import configure_logging
from medshield.db.session import create_engine_from_url, create_tables, session_factory_for
from medshield.services.audit_service import AuditService
from medshield.services.detector import PIIDetector
from medshield.services.key_service import KeyService
from medshield.services.policy_service import PolicyService
from medshield.services.upstream import UpstreamClient, UpstreamConfigError

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    detector: PIIDetector | None = None,
    upstream: UpstreamClient | None = None,
    audit: AuditService | None = None,
) -> FastAPI:
    """Dependencies can be injected: tests load the spaCy model once per session
    and point the upstream client at a recording fake provider."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    engine = create_engine_from_url(settings.database_url)
    sessions = session_factory_for(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # On failure, stay up so /health/ready can report the problem; every request
        # that needs the missing piece is rejected with 503.
        try:
            await create_tables(engine)
        except Exception:
            logger.exception("Database schema could not be created")
        if app.state.detector is None:
            try:
                app.state.detector = PIIDetector(settings.spacy_model)
            except DetectorUnavailableError as exc:
                logger.error("Detector failed to initialise: %s", exc.message)
        if app.state.upstream is None:
            try:
                app.state.upstream = UpstreamClient(settings)
            except UpstreamConfigError as exc:
                logger.error("Upstream client not configured: %s", exc)
        if app.state.audit is None:
            hmac_key = settings.audit_hmac_key.get_secret_value() if settings.audit_hmac_key else ""
            if hmac_key:
                app.state.audit = AuditService(sessions, hmac_key, settings.audit_hmac_key_version)
            else:
                logger.warning("AUDIT_HMAC_KEY is not set; audit writes will be rejected")
        if app.state.keys is None:
            app.state.keys = KeyService(sessions)
        if app.state.policies is None:
            app.state.policies = PolicyService(sessions)
            try:
                await app.state.policies.seed_default()
            except Exception:
                logger.exception("Default redaction policy could not be seeded")
                app.state.policies = None

        app.state.started = True
        logger.info("MedShield started")
        yield
        app.state.started = False
        if app.state.upstream is not None:
            await app.state.upstream.aclose()
        await engine.dispose()
        logger.info("MedShield stopped")

    public_docs = settings.app_env != "production"
    app = FastAPI(
        title="MedShield",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if public_docs else None,
        redoc_url="/redoc" if public_docs else None,
        openapi_url="/openapi.json" if public_docs else None,
    )
    app.state.settings = settings
    app.state.started = False
    app.state.detector = detector
    app.state.upstream = upstream
    app.state.audit = audit
    app.state.keys = None
    app.state.policies = None
    app.state.engine = engine

    register_error_handlers(app)
    register_middleware(app, settings.max_request_bytes)
    app.include_router(health.router)
    app.include_router(proxy.router)
    app.include_router(detect.router)
    app.include_router(audit_routes.router)
    app.include_router(policy_routes.router)
    app.include_router(ui_routes.router)
    app.mount("/ui", StaticFiles(directory=ui_routes.WEB_DIR), name="ui")
    return app


app = create_app()
