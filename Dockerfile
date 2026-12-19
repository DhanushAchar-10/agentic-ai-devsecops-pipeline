FROM python:3.12-alpine

# Update Alpine packages
RUN apk upgrade --no-cache

# Update pip and setuptools
RUN python -m pip install --no-cache-dir --upgrade pip setuptools

# Create a dedicated non-root user
RUN addgroup -S appuser && \
    adduser -S -G appuser appuser

# Set application working directory
WORKDIR /app

# Copy application files
COPY --chown=appuser:appuser scripts/ ./scripts/

# Run as non-root user
USER appuser

# Start application
CMD ["python", "scripts/health_check.py"]
