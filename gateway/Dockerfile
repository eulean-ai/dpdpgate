# DPDP Gate gateway. Base images pinned by digest; Python deps pinned by uv.lock.
#   docker build -t dpdpgate .               core image (regex + check-digit detectors)
#   docker build --target ner -t dpdpgate:ner .   adds person-name detection (pinned ONNX model)
# Both include the postgres extra (psycopg, small). With DPDPGATE_DATABASE_URL set the container
# runs `dpdpgate db migrate` before the server (Postgres mode, docs/POSTGRES.md).
FROM ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 AS uv

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project --extra postgres
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --extra postgres

FROM build AS build-ner
RUN uv sync --frozen --no-dev --no-editable --extra ner --extra postgres \
 && /app/.venv/bin/dpdpgate models fetch --dir /models/names

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
RUN groupadd --system --gid 10001 dpdpgate \
 && useradd --system --uid 10001 --gid dpdpgate --no-create-home --shell /usr/sbin/nologin dpdpgate
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    WORKERS=1 \
    DPDPGATE_CONFIG_PATH=/etc/dpdpgate/gateway.yaml
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/healthz',timeout=2)"]
CMD ["sh", "-c", "if [ -n \"$DPDPGATE_DATABASE_URL\" ]; then dpdpgate db migrate || exit 1; fi; exec uvicorn dpdpgate.app:main_app --factory --host 0.0.0.0 --port \"$PORT\" --workers \"$WORKERS\" --loop uvloop --http httptools --no-access-log --no-server-header --limit-concurrency 4000 --timeout-keep-alive 30"]

FROM runtime AS ner
COPY --from=build-ner --chown=root:root /app/.venv /app/.venv
COPY --from=build-ner --chown=root:root /models /opt/dpdpgate/models
# Model is loaded (and its sha256 checked) at startup; it is used only by policies with pack 'names'.
ENV DPDPGATE_NER_MODEL_DIR=/opt/dpdpgate/models/names \
    ORT_DISABLE_TELEMETRY=1

# Default target: core image.
FROM runtime AS core
COPY --from=build --chown=root:root /app/.venv /app/.venv
