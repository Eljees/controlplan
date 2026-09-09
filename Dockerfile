# Sidecar only. Host venv still runs agentctl, hooks, and MCP stdio.
FROM python:3.12-slim-bookworm

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md LICENSE ./
COPY src/control_kernel src/control_kernel
COPY src/agentd src/agentd
COPY src/agentctl src/agentctl
COPY adapters adapters

RUN pip install --no-cache-dir .

EXPOSE 8745

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8745/health')"

CMD ["agentd", "serve", "--root", "/data", "--host", "0.0.0.0", "--port", "8745"]
