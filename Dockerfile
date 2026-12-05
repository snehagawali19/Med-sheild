# Image = locked application + NLP model. Never .env or API keys.
# Python 3.12 matches pyproject. Slim keeps the spaCy image smaller than full Debian.
FROM python:3.12-slim-bookworm

# Same uv the lockfile was produced with, so `uv sync --frozen` is reproducible.
COPY --from=ghcr.io/astral-sh/uv:0.13.5 /uv /usr/local/bin/uv

WORKDIR /app

RUN useradd --create-home --uid 1000 medshield \
    && chown medshield:medshield /app

COPY --chown=medshield:medshield pyproject.toml uv.lock README.md ./
COPY --chown=medshield:medshield src ./src

USER medshield

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

# --frozen: refuse to resolve if the lockfile is stale.
# --no-dev: pytest/ruff stay off the runtime image.
# --no-editable: install the package, not a host bind mount.
RUN uv sync --frozen --no-dev --no-editable

EXPOSE 8000

# Uvicorn shuts down on SIGTERM; Compose sends that on `docker compose stop`.
STOPSIGNAL SIGTERM

# Liveness only. /health/ready waits on spaCy and would restart a still-booting container.
HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/live')"

# 0.0.0.0: traffic from the Compose network / published port. 127.0.0.1 would drop it.
CMD ["uvicorn", "medshield.main:app", "--host", "0.0.0.0", "--port", "8000"]
