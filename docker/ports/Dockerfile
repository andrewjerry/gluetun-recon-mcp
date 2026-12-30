# Ports container — nmap + dnsx
FROM projectdiscovery/dnsx:latest AS dnsx-binary

FROM gluetun-recon-base

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    && rm -rf /var/lib/apt/lists/*

COPY --from=dnsx-binary /usr/local/bin/dnsx /usr/local/bin/dnsx

RUN chmod +x /usr/local/bin/dnsx
