ARG GATEWAY_IMAGE
ARG CONSOLE_IMAGE
FROM ${CONSOLE_IMAGE} AS console
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS node_runtime

FROM ${GATEWAY_IMAGE} AS redis-build
USER root
RUN microdnf install -y --nodocs --setopt=install_weak_deps=0 gcc make gzip tar
ADD --checksum=sha256:07c679c013fd82513299733bddf91999bbbc830351ec9ea985a533b09a595d76 https://download.redis.io/releases/redis-7.2.17.tar.gz /tmp/redis.tar.gz
RUN mkdir /tmp/redis && tar -xzf /tmp/redis.tar.gz -C /tmp/redis --strip-components=1 && \
    make -C /tmp/redis -j2 MALLOC=libc OPTIMIZATION=-O2 redis-server redis-cli

FROM ${GATEWAY_IMAGE}
USER root
COPY --from=redis-build /tmp/redis/src/redis-server /tmp/redis/src/redis-cli /usr/local/bin/
COPY --from=redis-build /tmp/redis/COPYING /licenses/redis-LICENSE
RUN microdnf install -y --nodocs --setopt=install_weak_deps=0 libatomic libstdc++ openssl && microdnf clean all
COPY --from=node_runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=console /opt/app-root/src /opt/edgez-console
COPY --from=console /licenses/ /licenses/
COPY dist/agent dist/healthy dist/docker-credential-portainer /opt/edgez-agent/
COPY static /opt/edgez-static
COPY config /root/.docker/
COPY LICENSE /licenses/portainer-agent-LICENSE
COPY contextforge/device/supervise.py contextforge/device/unprivileged.py contextforge/device/init-lan-tls.py contextforge/device/public-console.py /opt/edgez-agent/
# Docker initializes new named volumes from /data. The root-owned parent is
# traversable by workers, while each child directory has its own identity.
RUN chown 0:0 /data && chmod 0711 /data && \
    node --version && redis-server --version && /opt/edgez-agent/agent --help >/dev/null
ENV PATH="/opt/edgez-agent:${PATH}"
EXPOSE 9081 9443
HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=3 \
  CMD ["python3", "-c", "import httpx; [httpx.get(url, timeout=3).raise_for_status() for url in ('http://127.0.0.1:4446/health', 'http://127.0.0.1:3000/healthz')]"]
LABEL io.portainer.agent="true" org.opencontainers.image.title="EdgeZ Agent with ContextForge (Portainer fork)"
ENTRYPOINT ["python3", "/opt/edgez-agent/supervise.py"]
CMD []
