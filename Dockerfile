
FROM python:3.12-slim-trixie

RUN apt-get update && \
    apt-get upgrade -y && \
    rm -rf /var/lib/apt/lists/*

# Create a dedicated non-root user
RUN groupadd --system appuser && \
    useradd --system --gid appuser --create-home appuser

WORKDIR /app

COPY scripts/ ./scripts/

# Give the application user ownership of its directory
RUN chown -R appuser:appuser /app

# Run the application without root privileges
USER appuser

CMD ["python", "scripts/health_check.py"]
