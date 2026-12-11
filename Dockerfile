FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SKILLFORGE_HOST=0.0.0.0 \
    SKILLFORGE_PORT=8765 \
    SKILLFORGE_SANDBOX_ROOT=/tmp/skillforge_sandbox

RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash skillforge

WORKDIR /app
COPY pyproject.toml README.md LICENSE SECURITY.md ./
COPY rules ./rules
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && mkdir -p /tmp/skillforge_sandbox \
    && chown -R skillforge:skillforge /app /tmp/skillforge_sandbox

USER skillforge
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=3)" || exit 1

CMD ["skillforge", "serve", "--host", "0.0.0.0", "--port", "8765"]
