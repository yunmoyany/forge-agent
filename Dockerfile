# Multi-stage production Dockerfile for ForgeAgent v0.36.0
FROM python:3.12-slim AS builder

WORKDIR /app
RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock README.md ./
COPY forge_agent ./forge_agent
COPY skills ./skills
COPY examples ./examples

RUN uv venv /opt/venv && \
    VIRTUAL_ENV=/opt/venv uv pip install --no-cache .

FROM python:3.12-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends git nodejs ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m -u 10001 forge

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FORGE_DB_PATH="/data/forge.db"

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY forge_agent ./forge_agent
COPY skills ./skills
COPY examples ./examples
COPY .env.example ./

RUN mkdir -p /data && chown -R forge:forge /app /data
USER forge
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["forge", "serve", "--host", "0.0.0.0", "--port", "8000"]
