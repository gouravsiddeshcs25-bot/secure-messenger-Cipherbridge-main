# Secure Messenger + CipherBridge: the public (internet) image, built by Render.
# Python app + Litestream. Litestream copies every change of the SQLite database into a bucket about once a second and
# restores it when the server starts again (Render's free plan wipes the disk on every sleep/restart).
FROM python:3.12-slim

# Litestream: one small static program. Pinned version; downloaded over https.
# The checksum comes from the release's checksums.txt: the build stops if the download was changed.
ARG LITESTREAM_VERSION=0.5.19
ARG LITESTREAM_SHA256=35d6df14ea5462e442a56f819318a6fd305ae7d9f8a5d9b71b27662124c2ec87
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -fsSL -o /tmp/ls.tar.gz "https://github.com/benbjohnson/litestream/releases/download/v${LITESTREAM_VERSION}/litestream-${LITESTREAM_VERSION}-linux-x86_64.tar.gz" \
    && echo "${LITESTREAM_SHA256}  /tmp/ls.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/ls.tar.gz -C /usr/local/bin litestream && rm /tmp/ls.tar.gz \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# Only what the server needs (see .dockerignore: no secrets, no tests, no docs)
COPY backend backend
COPY frontend frontend
COPY litestream.yml start.sh s3_diag.py ./
RUN chmod +x start.sh

# The database lives here; Litestream keeps it safe in the bucket.
ENV MESSENGER_DB_PATH=/data/messenger.db \
    PUBLIC_MODE=1 \
    PYTHONUNBUFFERED=1

# Run as a normal user, not root: if the app were ever broken into, the attacker gets less.
RUN useradd --create-home --uid 10001 app && mkdir -p /data && chown -R app:app /data   # code stays read-only for it
USER app

# Render passes the port in $PORT (start.sh reads it)
EXPOSE 8000
CMD ["./start.sh"]
