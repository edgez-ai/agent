# ContextForge Web UI integration

The Agent workflow uses the maintained [ContextForge Web UI](https://github.com/contextforge-org/contextforge-web-ui)
v0.3.2 at commit `48fa90958f18655ec4a18ecfa3398308f7f69a2d`. The transparent
patch overlays the device console, applies the integration to that exact
revision, then builds the React SPA and Fastify BFF with upstream's
digest-pinned Node.js image. The image retains upstream licensing and notices.

The device mode uses the root path, a separate ContextForge sign-in and private
Redis sessions. Platform administrators get first-level **Docker Access** and
**Reverse Proxy**. The latter handles route review, decisions and CIDRs. The
existing **Audit** entry contains the device log and MCP audit. The BFF and the
Agent check device access and protect writes with the existing CSRF mechanism.

The mount-prefixed mode is retained for compatibility with the earlier invoice
template release. See the [invoice template](https://github.com/edgez-ai/template-invoice-system)
for that deployment's runtime image pins and ERP pairing.
