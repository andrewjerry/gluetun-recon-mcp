# Recon container — subfinder + httpx-pd
FROM projectdiscovery/subfinder:latest AS subfinder-binary
FROM projectdiscovery/httpx:latest AS httpx-binary

FROM gluetun-recon-base

# Rename httpx to httpx-pd to avoid shadowing the Python httpx CLI/package.
COPY --from=subfinder-binary /usr/local/bin/subfinder /usr/local/bin/subfinder
COPY --from=httpx-binary /usr/local/bin/httpx /usr/local/bin/httpx-pd

RUN chmod +x /usr/local/bin/subfinder /usr/local/bin/httpx-pd
