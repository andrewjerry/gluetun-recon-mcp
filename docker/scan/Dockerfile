# Scan container: nuclei (templates are volume-mounted at runtime)
FROM projectdiscovery/nuclei:v3.3.7 AS nuclei-binary

FROM gluetun-recon-base

USER root

COPY --from=nuclei-binary /usr/local/bin/nuclei /usr/local/bin/nuclei

RUN chmod +x /usr/local/bin/nuclei

USER recon
