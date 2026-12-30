# Ports container: nmap + dnsx
FROM projectdiscovery/dnsx:v1.2.1 AS dnsx-binary

FROM gluetun-recon-base

# Stays root for nmap raw-socket scans (e.g. SYN/OS detection).
# Switch to USER recon if only unprivileged TCP connect (-sT) scans are needed.
USER root

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    && rm -rf /var/lib/apt/lists/*

COPY --from=dnsx-binary /usr/local/bin/dnsx /usr/local/bin/dnsx

RUN chmod +x /usr/local/bin/dnsx
