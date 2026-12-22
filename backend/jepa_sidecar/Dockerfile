# Prowl world-model scorer (docker-compose.jepa.yml). Stdlib HTTP server and a
# numpy model; no network access is needed at run time.
FROM python:3.11-slim

RUN pip install --no-cache-dir "numpy==2.4.6" \
    && useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin jepa \
    && mkdir -p /data/jepa /data/jepa-archive \
    && chown 10002:10002 /data/jepa /data/jepa-archive

WORKDIR /srv/jepa
COPY jepa_sidecar/model.py jepa_sidecar/server.py jepa_sidecar/train.py ./

USER 10002
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8790
CMD ["python", "server.py"]
