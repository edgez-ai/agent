# ContextForge gateway distribution

The Dockerfile replaces the gateway, plugins and entry scripts in the pinned
native IBM runtime with the corresponding files from `../upstream`. Keep the
submodule SHA, `upstream.rev` and the base image digest in sync when upgrading.
The existing generated frontend assets and resolved native dependencies come
from that base. Agent-specific audit, request tracing, finance policy and asset
patches are applied after copying the fork source.

The ARM64 workflow runs the gateway's bundled tests before packaging it with
the device Agent and Caddy. Runtime data and independently generated secrets
are owned by UID 10001 in the mounted gateway data volume.

The [invoice template](https://github.com/edgez-ai/template-invoice-system)
owns ERP pairing, finance endpoint configuration and the Ollama workload.
