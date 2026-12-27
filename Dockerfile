FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server_health.py telemetry.py dashboard.py web_dashboard.py database.py alerting.py remediation.py reporting.py probes.py forecasting.py plugins.py log_watcher.py service_install.py config.yaml ./
COPY static ./static
COPY plugins ./plugins

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4).read()" || exit 1

CMD ["python", "server_health.py", "--web", "--host", "0.0.0.0", "--port", "8080"]
