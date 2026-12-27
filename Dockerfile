FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server_health.py telemetry.py dashboard.py web_dashboard.py database.py alerting.py config.yaml ./

EXPOSE 8080

CMD ["python", "server_health.py", "--web", "--host", "0.0.0.0", "--port", "8080"]
