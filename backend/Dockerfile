# syntax=docker/dockerfile:1.7
# Build context: repository root  (docker build -f backend/Dockerfile .)

FROM node:26-alpine AS dashboard
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APISHIELD_ENV=production \
    APISHIELD_DATABASE_URL=sqlite:////data/apishield.db
RUN groupadd --system apishield && useradd --system --gid apishield --home /app apishield \
    && mkdir -p /app /data && chown apishield:apishield /data
WORKDIR /app
COPY backend/pyproject.toml backend/README.md ./
COPY backend/src ./src
COPY --from=dashboard /build/dist ./src/apishield/static
RUN pip install ".[postgres,redis]" && rm -rf /root/.cache
USER apishield
EXPOSE 8000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"
CMD ["uvicorn", "apishield.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"]
