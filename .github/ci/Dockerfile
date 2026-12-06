FROM python:3.12.14-slim-bookworm

WORKDIR /workspace
COPY requirements.txt /tmp/requirements.txt
RUN python -c 'import sys; assert sys.version_info[:3] == (3, 12, 14)' \
    && python -m pip install --no-cache-dir --disable-pip-version-check -r /tmp/requirements.txt \
    && python -m pip check
