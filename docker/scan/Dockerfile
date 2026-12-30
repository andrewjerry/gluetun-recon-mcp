# Scan container — nuclei (templates are volume-mounted at runtime)
FROM projectdiscovery/nuclei:latest AS nuclei-binary

FROM gluetun-recon-base

COPY --from=nuclei-binary /usr/local/bin/nuclei /usr/local/bin/nuclei

RUN chmod +x /usr/local/bin/nuclei
