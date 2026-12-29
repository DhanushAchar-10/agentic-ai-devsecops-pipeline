# Stage 1: Final application image
FROM python:3.12-alpine

# OCI Image Metadata
LABEL org.opencontainers.image.title="Agentic AI DevSecOps Pipeline"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.description="An AI-powered DevSecOps CI/CD security pipeline"
LABEL org.opencontainers.image.source="https://github.com/DhanushAchar-10/agentic-ai-devsecops-pipeline"
LABEL org.opencontainers.image.licenses="MIT"

# Update Alpine packages
RUN apk upgrade --no-cache

# Install the locally built, patched SQLite package
COPY docker/sqlite/build/sqlite-libs-3.54.1-r3.apk /tmp/sqlite-libs.apk
COPY docker/sqlite/build/-6b33af92.rsa.pub /etc/apk/keys/

RUN apk add --no-cache --no-network /tmp/sqlite-libs.apk \
    && rm /tmp/sqlite-libs.apk

# Update pip and setuptools
RUN python -m pip install --no-cache-dir --upgrade pip setuptools

# Create a dedicated non-root user
RUN addgroup -S appuser && \
    adduser -S -G appuser appuser

# Set application working directory
WORKDIR /app

# Copy application files
COPY --chown=appuser:appuser --chmod=u=rwX,go=rX scripts/ ./scripts/

# Remove write permissions from application files
RUN chmod -R a-w /app/scripts

# Run as non-root user
USER appuser

# Start application
CMD ["python", "scripts/health_check.py"]