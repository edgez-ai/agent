# Jetson device console

The device image runs the Portainer agent, ContextForge and its React UI/BFF in
one container, with Redis bound to the container loopback by default. Ollama runs separately on the host or another server. It is not included in the
Agent image. The console is LAN-only
by default. Open the root of the certificate-valid local HTTPS origin on port 9081. One
ContextForge sign-in covers both the gateway and device management.
Open **Docker Access** to edit Docker permissions and **Reverse Proxy** to
review domains, edit allowed networks and configure LAN HTTPS. Every request checks that the current ContextForge
account is an active platform administrator. The browser uses its existing BFF
session and CSRF protection. Device access and other ContextForge operations use
the same account, with no second prompt for an agent token.

Internet access is optional. When enabled explicitly, the reverse proxy
listener binds only to agent loopback on 9082. Use an approved EdgeZ HTTPS
route or a private reverse proxy tunnel to that listener. Configure the public
hostname as `EDGEZ_CONSOLE_ORIGIN` and forward the original Host and browser
Origin. The same console and sign-in serve LAN and internet users via this URL.
Port 9081 remains LAN-only. Use a hostname distinct from ERPNext for browser
cookie isolation. The unified agent has no device admin token file. For recovery
during a ContextForge outage, use the Jetson host and the saved deployment rollback.

The agent alone runs as root. The gateway and UI run as separate unprivileged
users with no inherited supplementary groups and no privilege escalation.
Their launch fails if they can open the Docker socket. They still share the
container's kernel namespaces. The gateway admin API and BFF bind to loopback.
The internal port 4444 forwards only the existing authenticated finance virtual
server's MCP path. Keep port 4444 unpublished and on approved Docker networks.

## Fresh enrollment

Run the standard EdgeZ enrollment command with the ARM64 image. The named
`/data` volume holds both the Agent state and the generated ContextForge
credentials, SQLite database, Redis data and LAN certificate in separate
owner-only directories. Use the cutover procedure below for an existing Agent
volume that already has state at the volume root. A separate
configuration file or Redis service is optional. The first administrator is
`admin@example.com`; retrieve the generated password from
`/data/contextforge/secrets.json` through an authorized shell on the device.
The console uses `https://localhost:9081` by default. To access it across the
LAN, set `EDGEZ_CONSOLE_ORIGIN` to the exact HTTPS origin the browser will use
and publish port 9081 on the device's LAN address. Trust the generated public
certificate on the client. The bootstrap process persists secrets and TLS
material once per volume, with no shared default password.

## LAN certificate

Keep using the agent's existing self-signed certificate if its SAN matches the
LAN URL. To generate a fresh one, run:

```sh
python3 contextforge/device/init-lan-tls.py --host 192.168.12.136 --output /path/to/new-device-tls
```

Mount `ui.crt` and `ui.key` read-only and use their container paths in
`EDGEZ_ACCESS_UI_CERT` and `EDGEZ_ACCESS_UI_KEY`. Bind host port 9081 to the LAN
address and use the exact printed origin. Verify the SHA-256 fingerprint and
install the public certificate in the trust store on each client that needs
the console. Keep the private key on the Jetson. The console certificate is
independent of the ERP site's certificate and public route.

## Build and cutover

The Agent repository owns the combined AMD64 and ARM64 images. The build compiles the Agent
from the current checkout and builds the
ContextForge gateway and Web UI. The gateway uses the checked-out
`contextforge/upstream` submodule source with the matching digest-pinned native
dependency and asset image. The ordinary Agent build remains available. See the
[build guide](../README.md) for image verification and source pins.

1. In the [invoice template](https://github.com/edgez-ai/template-invoice-system),
   use `edge/prepare-device-contextforge.py` to prepare a device config and a
   candidate ERP stack. Keep the active manifest until validation passes.
2. Build the ERP control image from the matching ERP source. It removes the two
   old Desk entries and management routes, retaining finance grants, settings,
   and MCP. Update the candidate stack's ERP image pin before deployment.
3. Save the original device container spec privately and arm its timed rollback.
   Preserve the enrollment, access policy, port binds, certificates, and data
   mounts. Remove `EDGEZ_ACCESS_ADMIN_TOKEN_FILE` from the replacement container
   while leaving the original recovery data available to its rollback container.
   Stop the original gateway before taking an offline copy of its
   SQLite volume including any WAL/SHM files and its encrypted-state secrets.
   Never attach two live gateways to that database. Mount the copied volume at
   `/var/lib/contextforge` with its existing UID 10001 and owner-only permissions.
4. To retain an existing external Redis configuration, run private Redis with the
   existing ContextForge Redis data volume and the
   DNS name `contextforge-ui-redis` on a device-owned bridge shared with the
   agent. The new session namespace prompts a fresh ContextForge login.
   Mount the generated config at `/etc/edgez/contextforge.json` read-only and
   set `EDGEZ_CONSOLE_ORIGIN` to the local, certificate-valid HTTPS origin
   including port 9081. Leave `EDGEZ_CONSOLE_PUBLIC` unset for LAN-only operation.
   For an explicitly requested internet deployment, set `EDGEZ_CONSOLE_ORIGIN`
   to the public HTTPS origin and `EDGEZ_CONSOLE_PUBLIC=true` to enable the private
   proxy target. The signed Agent binding can target `http://127.0.0.1:9082`. EdgeZ's
   managed workload installer currently provisions container-service targets;
   check support for a device-owned target before using that installer.
   Recover from a route lockout through the Jetson host and rollback.
5. Apply the ERP stack without the three old gateway services. Attach the device
   agent to the actual project Docker network with the sole `contextforge` DNS
   alias, removing that alias from the old stopped container first. Keep the
   existing Ollama alias. Preserve the same ERP `/mcp/erp` URL and callback
   credentials. The device now owns ContextForge independently of ERP releases.
6. Verify agent enrollment, LAN TLS, same-origin login and denied unauthenticated, non-admin and CSRF-invalid
   settings requests, inaccessible internal admin ports, retained gateway tools and policy, a live financial
   read, and absence of the ERP menu entries. Disarm rollback only after these
   checks pass. On rollback, restore the previous agent and stack and resume
   the original gateway volume. Preserve any post-cutover gateway updates before
   reverting if operators used the new console.

The invoice template’s candidate renderer preserves volumes and writes a separate stack and device configuration.

## Optional OAuth2 providers

ContextForge's own accounts remain available. To offer multiple OAuth2 vendors
for sign-in, configure those vendors as identity providers in a Keycloak broker
realm. This uses the successor UI's existing OIDC authorization-code and PKCE
flow. Keycloak handles the vendor connections. This image does not implement a
different direct OAuth client for each vendor. Provision users and manage their
teams and roles in ContextForge. Broker roles and teams are not imported, and
federated sign-in does not automatically create accounts or grant device access.

Add this optional object to the device's `contextforge.json`:

```json
{
  "oidc": {
    "broker_url": "https://login.example.invalid",
    "realm": "edgez",
    "client_id": "contextforge",
    "client_secret_file": "/run/secrets/contextforge-oidc"
  }
}
```

Mount the secret as an owner-only read-only file and register
`<console-origin>/auth/sso/callback` as the exact client
callback. For an EdgeZ signed HTTP binding, approve the exact outbound
`GET /auth/sso/login` redirect to
`https://<broker-host>/realms/<realm>/protocol/openid-connect/auth`.
Keep the return URL pinned to the same console hostname. In Keycloak, map a
dedicated access-token audience for this client. In ContextForge, mark only the
bootstrapped `keycloak` provider as `trusted_for_api_auth` and set
`api_audience` to that value through the native SSO provider admin API.
The gateway refuses tokens until this explicit trust is configured. Its API
token validation checks issuer, signature and audience. Review the
[upstream Keycloak setup](https://github.com/contextforge-org/contextforge-web-ui/blob/48fa90958f18655ec4a18ecfa3398308f7f69a2d/docs/sso-keycloak-setup.md)
for the provider update request. Removing the
`oidc` object and restarting disables broker sign-in. A provider with only
OAuth2 and no OIDC must be configured using a supported broker connector.

ERP OAuth for the finance MCP endpoint is independent of console sign-in.

## Native HTTPS and reverse-proxy management

The Agent terminates LAN HTTPS on the existing console listener and, when
`EDGEZ_LAN_ADDR` is configured, on the application listener. When upgrading an
existing installation, remove `EDGEZ_CONSOLE_CADDY` from the container
configuration and keep the existing host port bindings and certificates.

In **Reverse Proxy**, review each requested domain, its
upstream, supported methods, allowed paths and request limit. Approve with the
required source CIDRs or explicitly allow any source that satisfies the other
endpoint rules. A CIDR chosen locally must be within any network restriction
in the proposal. Edit the allowed networks on an approved route, revoke it,
or reject a pending request.

To serve a domain over LAN HTTPS, choose an approved public root domain backed
by a container service, enter its EdgeZ certificate broker details, and enable
the route. The agent continues to validate and renew its dedicated domain
certificate and picks up renewed certificates automatically. Application
traffic goes through the Agent’s endpoint policy and Docker target resolution.
The console uses its existing ContextForge admin authorization. Public
application traffic arrives through the signed EdgeZ cloud tunnel.

**Audit → Device audit log** shows recent decisions with the ContextForge administrator,
domain, action, and previous and new CIDRs. It also shows LAN route and
certificate activity and endpoint enforcement. It does not expose broker
tokens, TLS private keys or request bodies. The rotated agent log files remain
the source for events outside the recent view.


**Audit → HTTP request audit** defaults to signed cloud-tunnel traffic and
can switch to LAN HTTPS. It shows recent application requests that reached
the Agent, including signature verification outcome, method, domain, HTTP
status, duration, peer IP, and request ID. It omits URL paths, query strings,
headers, and bodies. The latest verified request is observed traffic. For
requests blocked before the Agent, consult the cloud proxy logs.


## Optional LLM approval

In **Plugins → EdgeZFinancePolicy → View**, set **LLM approval** to Off, Enforce,
or Observe. New configurations default to Off. Off sends no LLM requests and
keeps the read-only tool rules and sensitive-field masking active. Existing saved
policies retain their previous enforce/observe behavior and pinned GPU settings
until an administrator changes them.

To enable LLM approval, provide an Ollama-compatible endpoint, model name and
its full digest from `/api/tags`. For Windows Docker Desktop with Ollama on the
host, use `http://host.docker.internal:11434`. The endpoint must be reachable
from the Agent; credentials and query parameters are not accepted in its URL.
Keep service credentials in runtime secret storage, never in the image.

**Require GPU for LLM approval** is optional. Leave it unchecked for a CPU-capable
host endpoint. Enforce blocks model rejections; Observe records a valid model
rejection while returning the rule-masked result. Enabled screening still rejects
unavailable endpoints, changed model digests and malformed responses. LLM decisions
cannot override hard rules or rewrite tool results.
