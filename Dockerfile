# Reproducible image: locked deps, no .env, non-root user.
FROM python:3.12-slim-bookworm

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

RUN uv sync --frozen --no-dev --no-editable

EXPOSE 8000

CMD ["uvicorn", "medshield.main:app", "--host", "0.0.0.0", "--port", "8000"]
