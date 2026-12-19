FROM python:3.12-slim

WORKDIR /app

COPY scripts/ ./scripts/

CMD ["python", "scripts/health_check.py"]