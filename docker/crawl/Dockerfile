# Crawl container — katana + ffuf
FROM projectdiscovery/katana:latest AS katana-binary
FROM secsi/ffuf:latest AS ffuf-binary

FROM gluetun-recon-base

COPY --from=katana-binary /usr/local/bin/katana /usr/local/bin/katana
COPY --from=ffuf-binary /bin/ffuf /usr/local/bin/ffuf

RUN chmod +x /usr/local/bin/katana /usr/local/bin/ffuf
