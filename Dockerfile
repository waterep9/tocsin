FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TOCSIN_DB=/data/tocsin.db

WORKDIR /app

# 纯 Python 包体量小，单层直接安装（会把 static/index.html 一并打包）
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 tocsin \
    && mkdir -p /data \
    && chown -R tocsin:tocsin /app /data

USER tocsin

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=3s --start-period=8s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"

# 首次启动可用：docker compose run --rm tocsin seed
CMD ["tocsin", "serve", "--host", "0.0.0.0", "--port", "8080"]
