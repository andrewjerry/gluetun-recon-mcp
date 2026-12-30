# Recon container: subfinder + httpx-pd
FROM projectdiscovery/subfinder:v2.6.8 AS subfinder-binary
FROM projectdiscovery/httpx:v1.6.10 AS httpx-binary

FROM gluetun-recon-base

USER root

# Rename httpx to httpx-pd to avoid shadowing the Python httpx CLI/package.
COPY --from=subfinder-binary /usr/local/bin/subfinder /usr/local/bin/subfinder
COPY --from=httpx-binary /usr/local/bin/httpx /usr/local/bin/httpx-pd

RUN chmod +x /usr/local/bin/subfinder /usr/local/bin/httpx-pd

USER recon
