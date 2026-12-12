FROM portainer/base@sha256:f06322fd9db5270c2b8c3a34e9ae7220d2979564f3d466fd16d80b4850cf2339

WORKDIR /app
ENV PATH="/app:${PATH}" EDGEZ_LOCAL_ACCESS=enabled EDGEZ_ACCESS_AUTO_PROVISION=enabled
COPY dist/agent dist/docker-credential-portainer dist/healthy /app/
COPY static /app/static
COPY config /root/.docker/
COPY LICENSE /licenses/portainer-agent-LICENSE

ARG GIT_COMMIT=unspecified
LABEL io.portainer.agent=true org.opencontainers.image.title="EdgeZ Agent" org.opencontainers.image.revision=$GIT_COMMIT
EXPOSE 9081 9443
ENTRYPOINT ["/app/agent"]
