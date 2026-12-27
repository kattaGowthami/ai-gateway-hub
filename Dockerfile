FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HUB_DATA_DIR=/data HUB_DASHBOARD_BIND=0.0.0.0
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --no-create-home hub && mkdir /data && chown hub /data
COPY run.py ./
COPY hub hub
COPY runbooks runbooks
COPY datasets datasets
USER hub
VOLUME /data
EXPOSE 7140
HEALTHCHECK --interval=15s --timeout=6s --start-period=60s \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:7140/health', timeout=5)"]
CMD ["python", "run.py"]
