# Build from the repository root:  docker build -f docker/ml.Dockerfile -t ndr-ml .
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PYTHONPATH=/srv \
    NDR_ML_MODEL_DIR=/var/lib/ndr-ml/models NDR_ML_HEALTH_PORT=8080
WORKDIR /srv
COPY ml/requirements.txt ./
RUN pip install -r requirements.txt
COPY ml/app ./app
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin ndrml \
    && mkdir -p /var/lib/ndr-ml/models && chown -R 10001:10001 /var/lib/ndr-ml
USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "app", "serve"]
