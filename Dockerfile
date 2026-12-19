FROM python:3.12-alpine

# Update Alpine packages
RUN apk upgrade --no-cache

# Create a dedicated non-root user
RUN addgroup -S appuser && \
    adduser -S -G appuser appuser

WORKDIR /app

COPY --chown=appuser:appuser scripts/ ./scripts/

USER appuser

CMD ["python", "scripts/health_check.py"]
