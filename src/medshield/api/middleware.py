import logging
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from medshield.core.errors import error_body
from medshield.core.logging import request_id_var

logger = logging.getLogger("medshield.access")


def register_middleware(app: FastAPI, max_request_bytes: int) -> None:
    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        request_id_var.set(request_id)
        start = time.perf_counter()

        content_length = request.headers.get("content-length")
        declared = int(content_length) if content_length and content_length.isdigit() else 0
        if declared > max_request_bytes:
            response = JSONResponse(
                status_code=413,
                content=error_body(
                    "payload_too_large", f"Request body exceeds {max_request_bytes} bytes"
                ),
            )
        else:
            # Starlette caches this on the request so downstream handlers can read it.
            body = await request.body()
            if len(body) > max_request_bytes:
                response = JSONResponse(
                    status_code=413,
                    content=error_body(
                        "payload_too_large", f"Request body exceeds {max_request_bytes} bytes"
                    ),
                )
            else:
                response = await call_next(request)

        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        # Tokenize restores originals to the caller; do not let browsers or proxies cache them.
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        logger.info(
            "request completed",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response
