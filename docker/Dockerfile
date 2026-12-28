FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OPENNOC_DATA_DIR=/data \
    OPENNOC_HOST=0.0.0.0 \
    OPENNOC_PORT=8088

# The image runs the web layer and the DEMO dataset only. Host metrics, UFW and
# systemd actions require the native agent on the host (see docs/INSTALL.md).
COPY backend/ /app/
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh && mkdir -p /data && chown 65532 /data

USER 65532
EXPOSE 8088
VOLUME ["/data"]
ENTRYPOINT ["/entrypoint.sh"]
