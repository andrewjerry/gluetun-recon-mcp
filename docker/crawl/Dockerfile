# Crawl container: katana + ffuf
FROM projectdiscovery/katana:v1.1.2 AS katana-binary
FROM secsi/ffuf:2.1.0 AS ffuf-binary

FROM gluetun-recon-base

USER root

COPY --from=katana-binary /usr/local/bin/katana /usr/local/bin/katana
COPY --from=ffuf-binary /bin/ffuf /usr/local/bin/ffuf

RUN chmod +x /usr/local/bin/katana /usr/local/bin/ffuf

USER recon
