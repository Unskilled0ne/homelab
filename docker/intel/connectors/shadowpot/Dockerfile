FROM python:3.12-slim

ARG PYCTI_VERSION
RUN pip install --no-cache-dir "pycti==${PYCTI_VERSION}" \
    && useradd --system --no-create-home connector

WORKDIR /opt/connector
COPY connector.py .
USER connector
CMD ["python", "-u", "connector.py"]
