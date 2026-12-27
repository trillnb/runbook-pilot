FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    RUNBOOKPILOT_MODE=replay \
    RUNBOOKPILOT_LLM_PROVIDER=replay \
    RUNBOOKPILOT_ENABLE_WRITES=false \
    FASTEMBED_CACHE_PATH=/app/.fastembed_cache

WORKDIR /app

RUN pip install --no-cache-dir uv \
    && useradd --create-home --uid 10001 runbookpilot

COPY pyproject.toml uv.lock LICENSE README.md ./
COPY src ./src
COPY policies ./policies
COPY data ./data
COPY evals ./evals

RUN uv sync --frozen --no-dev \
    && mkdir -p /app/artifacts /app/data/runbook_proposals /app/.fastembed_cache \
    && chown -R runbookpilot:runbookpilot /app

USER runbookpilot

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"]

CMD ["uv", "run", "--no-sync", "runbookpilot", "serve", "--host", "0.0.0.0", "--port", "8080", "--offline-embed"]
