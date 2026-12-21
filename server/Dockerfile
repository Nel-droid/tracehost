FROM python:3.12-slim

# Don't buffer stdout/stderr (so container logs appear immediately), and don't
# write .pyc files inside the image layer.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Install dependencies first so Docker caches this layer across code changes.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code
COPY . .

# Persist the database (and generated .secret_key) on a named volume.
ENV KL_HOST=0.0.0.0 \
    KL_PORT=8000 \
    KL_DB=/data/capture.db
VOLUME ["/data"]
EXPOSE 8000

# Container-level liveness probe hits the unauthenticated /healthz endpoint.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=4).status==200 else 1)"

CMD ["python", "serve.py"]
