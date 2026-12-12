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

## Appwrite Console variant

The `codex/contextforge-organization-ui` branch adds a frontend-only build
from the same pinned upstream UI. It retains Virtual Servers, MCP Servers,
Tools, Resources, and Prompts. The organization selected in Appwrite fixes
the team context. It excludes Docker Access, Reverse Proxy, device audit
views, user and team management, password forms, and shared gateway settings.

The Console repository pins this branch through a git submodule. The build
uses only `prepare-organization-ui.py` and the nested `upstream-ui` gitlink.
It ships the generated browser assets and upstream licensing without the
Agent binary or the upstream authentication proxy.

```sh
git submodule update --init contextforge/web-ui/upstream-ui
python3 contextforge/web-ui/prepare-organization-ui.py contextforge/web-ui/upstream-ui --mount-prefix /console/contextforge-ui
(cd contextforge/web-ui/upstream-ui && npm ci && npm run build)
```

The embedded workspace requires the Console backend to authorize the current
Appwrite session, bind it to a single ContextForge team, and scope the
workspace APIs to that team. It requires a bound `organizationTeamId` in
its session response before it renders.
