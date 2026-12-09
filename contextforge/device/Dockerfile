ARG GATEWAY_IMAGE
ARG CONSOLE_IMAGE
FROM ${CONSOLE_IMAGE} AS console
FROM caddy:2.11-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS caddy
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS node_runtime

FROM ${GATEWAY_IMAGE}
USER root
RUN microdnf install -y --nodocs --setopt=install_weak_deps=0 libatomic libstdc++ && microdnf clean all
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy
COPY contextforge/device/CADDY-LICENSE /licenses/caddy-LICENSE
COPY --from=node_runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=console /opt/app-root/src /opt/edgez-console
COPY --from=console /licenses/ /licenses/
COPY dist/agent dist/healthy dist/docker-credential-portainer /opt/edgez-agent/
COPY static /opt/edgez-static
COPY config /root/.docker/
COPY LICENSE /licenses/portainer-agent-LICENSE
COPY contextforge/device/supervise.py contextforge/device/unprivileged.py contextforge/device/caddy_runtime.py /opt/edgez-agent/
RUN caddy version && node --version && /opt/edgez-agent/agent --help >/dev/null
ENV PATH="/opt/edgez-agent:${PATH}"
EXPOSE 9081 9443
HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=3 \
  CMD ["python3", "-c", "import httpx; [httpx.get(url, timeout=3).raise_for_status() for url in ('http://127.0.0.1:4446/health', 'http://127.0.0.1:3000/healthz')]"]
LABEL io.portainer.agent="true"
ENTRYPOINT ["python3", "/opt/edgez-agent/supervise.py"]
CMD []
