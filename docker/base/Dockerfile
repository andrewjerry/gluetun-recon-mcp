# Shared base image for reconnaissance tool containers.
# musl-tools is required for Alpine/musl-linked ProjectDiscovery Go binaries.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    musl-tools \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.11.17 /uv /usr/local/bin/uv

RUN groupadd --gid 10001 recon \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh recon \
    && mkdir -p /app/engagements /wordlists /home/recon/.local/share/nuclei/templates \
    && chown -R recon:recon /app/engagements /home/recon

USER recon

CMD ["tail", "-f", "/dev/null"]
