FROM postgres:16-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-psycopg2 python3-cryptography python3-requests && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
