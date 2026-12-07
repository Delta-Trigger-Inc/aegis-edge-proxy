FROM caddy:2.11.4-alpine@sha256:6aeddd44c3078b0f9a35206472a11420648a79c184603ef95957d0a20044cb2b
ARG SOURCE_REVISION=unknown
LABEL org.opencontainers.image.title="AEGIS sender-domain HTTPS companion" \
      org.opencontainers.image.version="0.1.0-public-web.1" \
      org.opencontainers.image.revision="${SOURCE_REVISION}"
RUN mkdir -p /etc/aegis-public /data/caddy /config/caddy \
    && chown -R 10001:10001 /data /config \
    && setcap -r /usr/bin/caddy
USER 10001:10001
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:8088/health || exit 1
ENTRYPOINT ["caddy"]
CMD ["run", "--config", "/etc/aegis-public/Caddyfile", "--adapter", "caddyfile"]
