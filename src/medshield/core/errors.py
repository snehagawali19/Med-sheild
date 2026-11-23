import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from medshield.core.logging import request_id_var

logger = logging.getLogger(__name__)


class MedShieldError(Exception):
    """Base error. `message` is returned to the client, so it must never contain
    prompt text, secrets or upstream payloads."""

    status_code = 500
    code = "internal_error"
    headers: dict[str, str] | None = None

    def __init__(self, message: str = "Internal server error"):
        super().__init__(message)
        self.message = message


class PayloadTooLargeError(MedShieldError):
    status_code = 413
    code = "payload_too_large"


class DetectorUnavailableError(MedShieldError):
    """Raised when PII detection cannot run. Requests must be rejected, never
    forwarded unredacted."""

    status_code = 503
    code = "detector_unavailable"


class AuthenticationError(MedShieldError):
    status_code = 401
    code = "unauthorized"
    headers = {"WWW-Authenticate": "Bearer"}


class ForbiddenError(MedShieldError):
    status_code = 403
    code = "forbidden"


class UnsupportedContentError(MedShieldError):
    """Content MedShield cannot scan. Rejected rather than forwarded unscanned."""

    status_code = 400
    code = "unsupported_content"


class UpstreamUnavailableError(MedShieldError):
    status_code = 503
    code = "upstream_unavailable"


class UpstreamError(MedShieldError):
    """The provider failed or answered with something unusable. The provider's
    own error body is never passed through: it may echo prompt text."""

    status_code = 502
    code = "upstream_error"


class UpstreamTimeoutError(MedShieldError):
    status_code = 504
    code = "upstream_timeout"


class AuditUnavailableError(MedShieldError):
    """The audit record could not be written. Successful LLM responses must not
    be returned without an audit trail."""

    status_code = 503
    code = "audit_unavailable"


class PolicyUnavailableError(MedShieldError):
    """No usable redaction policy. Requests must be rejected, never forwarded
    unredacted."""

    status_code = 503
    code = "policy_unavailable"


class NotFoundError(MedShieldError):
    status_code = 404
    code = "not_found"


def error_body(code: str, message: str) -> dict:
    return {"error": {"code": code, "message": message, "request_id": request_id_var.get()}}


async def _medshield_error_handler(_: Request, exc: MedShieldError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content=error_body(exc.code, exc.message),
        headers=exc.headers,
    )


async def _validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    # Report where validation failed, not the offending input values.
    fields = [".".join(str(p) for p in err["loc"]) for err in exc.errors()]
    return JSONResponse(
        status_code=422,
        content=error_body("validation_error", f"Invalid request fields: {', '.join(fields)}"),
    )


async def _unhandled_error_handler(_: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception", exc_info=exc)
    return JSONResponse(
        status_code=500, content=error_body("internal_error", "Internal server error")
    )


def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(MedShieldError, _medshield_error_handler)
    app.add_exception_handler(RequestValidationError, _validation_error_handler)
    app.add_exception_handler(Exception, _unhandled_error_handler)
