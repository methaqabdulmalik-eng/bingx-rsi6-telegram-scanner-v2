FROM python:3.12-slim

COPY --from=host-ca ca-certificates.crt /tmp/host-ca-certificates.crt
ENV PIP_CERT=/tmp/host-ca-certificates.crt

WORKDIR /workspace
COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/requirements.txt \
    && python -m pip check
