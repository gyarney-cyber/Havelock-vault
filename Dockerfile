FROM python:3.13-slim

WORKDIR /app
COPY requirements-server.txt ./
RUN pip install --no-cache-dir -r requirements-server.txt

COPY pricing.py crypto_service.py models.py recovery_key.py device_crypto.py ./
COPY server_setup.py server_backup.py tls_client.py ./
COPY api ./api
COPY docker-entrypoint.sh ./
RUN chmod +x /app/docker-entrypoint.sh && mkdir -p /app/api/data

ENV DEPLOYMENT_MODE=self_hosted
ENV SELF_HOSTED=true
ENV HAVELOCK_IN_DOCKER=1
ENV HAVELOCK_DATA_DIR=/app/api/data
ENV HAVELOCK_DATABASE=/app/api/data/havelock_sync.sqlite3
ENV HAVELOCK_TLS=true
ENV PYTHONPATH=/app
WORKDIR /app/api
EXPOSE 8443

ENTRYPOINT ["/app/docker-entrypoint.sh"]
