# EdgeZ Agent with ContextForge

This repository owns the device Agent, native HTTPS configuration, gateway
runtime and ContextForge Web UI integrations. The workflow builds and tests
`edgez-device:sha-<agent-commit>` on native AMD64 and ARM64 runners, exporting
each compressed image with a SHA-256 checksum. The existing Agent workflow continues to build the standard
Agent separately. The EdgeZ release branch publishes the verified all-in-one
image to `ghcr.io/edgez-ai/agent:sha-<agent-commit>`.

| Path | Responsibility |
| --- | --- |
| `device/` | Combined image, native HTTPS, Go access-control integration and process supervision |
| `gateway/` | Gateway packaging, operational audit, tracing and policy extensions |
| `upstream/` | Git submodule of the [EdgeZ fork of IBM ContextForge](https://github.com/edgez-ai/mcp-context-forge) |
| `web-ui/` | Pinned Web UI integration, BFF and the Docker Access, Reverse Proxy and Audit pages |

Initialize the checked-in source revision with
`git submodule update --init --recursive`. The workflow copies gateway source
from that checkout into the image and records the source revision in its OCI
labels. The paired upstream digest supplies the matching native dependency
closure and generated legacy UI assets. The device console build separately
pins the maintained React UI source.

The [device deployment guide](device/README.md) covers configuration and
cutover checks. The [invoice template](https://github.com/edgez-ai/template-invoice-system)
supplies ERP workload configuration and can prepare an ERP stack that uses the
device-owned ContextForge service.
