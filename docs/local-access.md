# Local access control and HTTP proxy

This extension pairs the EdgeZ agent with the matching EdgeZ Portainer server.
It is opt-in (`EDGEZ_LOCAL_ACCESS=enabled` on **both** sides). Stock agents and
cloud installations keep their previous behaviour. Enabling it on an agent
starts with remote access denied until a local administrator configures policy.

## Supported environment

Standard (interactive tunnel) Docker standalone Edge Agents only. Startup fails
if the extension is enabled with async mode, Swarm, Podman or Kubernetes. These
modes have additional command paths that require their own enforcement coverage.

Clone public `portainer/portainer` tag `2.45.3` into `../server-ce`, matching
the existing agent go.mod replacement. The public agent builds without access to
the private EdgeZ cloud source. Its wire protocol is self-contained under
`accesscontrol/protocol`; the cloud has the matching `pkg/edgeaccess` protocol.
Run:

```sh
go test -race ./accesscontrol
go test ./http ./edge ./edge/stack ./edge/scheduler ./cmd/agent \
  -skip '^TestStackManager_performActionOnStack$'
make agent credential-helper healthy PLATFORM=linux ARCH=arm64
docker build -f build/linux/Dockerfile -t edgez-agent:local-access .
```

Use `ARCH=amd64` for an x86 edge. The embedded local UI needs no Node build or
external CDN. The cloud server and agent must contain the same access protocol.

## Provision local secrets

Create the token on the **edge host**, outside any cloud-managed stack or volume.
Use the host's secret management system to restrict it to local administrators.
For a local test deployment:

```sh
install -d -m 700 ./secrets
openssl rand -hex 32 > ./secrets/admin-token
chmod 600 ./secrets/admin-token
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout ./secrets/ui.key -out ./secrets/ui.crt \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
chmod 600 ./secrets/ui.key
```

Do not commit the secrets or enroll them through the cloud. For production, use
a trusted local TLS certificate. Supply `EDGE_ID`, `EDGE_KEY` and a built image
as environment values, then use `deploy/local-access.compose.yaml`.
Run Compose from the repository root with `docker compose -f
deploy/local-access.compose.yaml up -d`. Reuse the existing agent data volume;
for a new environment, create it with `docker volume create edgez_agent_data`.

The sample binds the host port to `0.0.0.0:9081` by default. Open
`https://<edge-host-address>:9081` using a certificate valid for that host.
Set `EDGEZ_ACCESS_BIND_ADDRESS=127.0.0.1` to restrict the published port to the
host's loopback, then access it locally or through an SSH forward.
The container listener uses TLS because it is bound beyond the
container's loopback. An unencrypted listener is allowed only on loopback inside
the agent's own network namespace. A non-loopback listener without a readable
certificate and private key fails startup.

`EDGEZ_ACCESS_ADMIN_TOKEN_FILE` is mandatory and must contain at least 32
characters. `EDGEZ_ACCESS_UI_ADDR` defaults to `0.0.0.0:9081`.
`EDGEZ_ACCESS_UI_CERT` and `EDGEZ_ACCESS_UI_KEY` are required for that default
non-loopback listener. An explicit loopback-only address may use HTTP.
Runtime TLS failures
disable remote access. Keep the local listener separate from the tunneled API;
the cloud has no route to the local policy or audit-management API.

## Pair the cloud and grant access

1. Enable `EDGEZ_LOCAL_ACCESS=enabled` on the matching cloud server.
2. Authenticated cloud users can fetch its public key from
   `GET /api/endpoints/edgez-access/key`. Verify this key over a trusted channel.
3. Unlock the local UI with the local token and paste the public key.
4. Add grants using Portainer identities (`user:7`, `team:3`). The local UI's
   identity space is the cloud Portainer instance, including its Appwrite-scoped
   Portainer users; Appwrite user IDs are not interchangeable with these IDs.
5. Enable remote access and save. Policy changes are immediately enforced and
   revoke active HTTP/log streams, tunneled consoles and background stack leases.

Each request carries an ECDSA/SHA-256 signed envelope. It binds identity, teams,
edge ID, method, full URI, source metadata, expiry and a random nonce. The agent
checks the locally pinned key; a client-supplied identity header cannot grant
access. Envelopes expire after 60 seconds; nonce replay is rejected during the
process lifetime. Restarting the agent clears its in-memory nonce cache. The
existing encrypted Edge tunnel and legacy agent authentication remain in use.
HTTP request bodies travel inside that tunnel; the envelope binds the URI and
identity, not a body digest.

Cloud ingress metadata is ignored by default. If TLS terminates at Traefik,
configure `EDGEZ_ACCESS_TRUSTED_PROXY_CIDRS` with **only the actual ingress
source CIDRs** on the cloud server. Trusted ingress must overwrite
`X-Forwarded-Proto` and append or replace `X-Forwarded-For`. Never trust all IPs.

## Permissions and host authority

| Permission | Operations |
| --- | --- |
| inspect | Allowlisted Docker inventory, status and stats reads |
| logs | Docker container/service/task log reads |
| deploy | Image pulls and container/network/volume creation or supported updates |
| operate | Container lifecycle actions and resource removal |
| console | Exec and attach, including WebSockets |
| files | Docker archives/exports and agent file browsing |
| admin | Unknown or administrative API paths and host-level container settings |

Permissions are independent. Unknown routes require `admin`; a GET is not
automatically an inspection. Deploy-only container creation rejects host mounts,
privilege, extra capabilities, host namespaces, remote logging drivers and other
non-allowlisted HostConfig fields. Stock Portainer forms can include additional
HostConfig fields and may therefore require an explicit `admin` grant.

Background tasks use the separate `cloud-system` identity and its local
background permissions. Native server-side Compose/CLI calls also use that
identity when an authenticated user's context cannot be propagated. They are
never falsely attributed to a human. Polled full Compose deployments require
both `deploy` and `admin`, because unrestricted Compose can mount the host Docker
socket or agent state. `operate` permits background removals; `logs` permits
background job log uploads; scheduled scripts and Edge configuration writes
require `admin`.

**Host-level capabilities are a trust boundary:** administrative deployment,
console or file access to a privileged container (including the agent), or
operating the agent container itself can give a remote operator host authority.
Such an operator can stop or replace the enforcement process. These permissions
are intended only for a trusted host administrator. The agent is not a sandbox
against someone explicitly granted host control. Existing workloads continue
running when cloud access is revoked; cancellation does not roll back Docker
side effects that have already completed. Locally denied polled deployments
report an error; after changing permission, redeploy/update them from the cloud.

## HTTP endpoint rules

Create endpoints in the local UI with a unique ID, HTTP(S) upstream **origin**,
principals, methods, allow/deny path prefixes, optional source CIDRs, HTTPS
requirement, request rate, maximum body size and timeout. Empty principal,
method or allowed-path lists deny all requests. `*` explicitly allows all
cloud-authenticated users who can access this Portainer environment. There is
no anonymous/public mode. Portainer API keys use their authenticated user's
identity and can be used for service access.

Cloud URL, authenticated with a normal Portainer session or API key:

```text
/api/endpoints/<environment-id>/http/<local-endpoint-id>/<application-path>
```

The cloud checks environment ownership/access before opening the tunnel. The
agent resolves only locally configured upstreams; the caller cannot supply an
arbitrary target URL. HTTPS upstream certificates are verified. Credentials,
cloud cookies, agent signature/envelope and forwarded identity headers are
stripped before contacting the application. Upstream cookies are not relayed.
No environment HTTP proxy is inherited. Denied prefixes take precedence and
prefixes match whole path segments (`/api` does not allow `/apix`). Encoded or
noncanonical paths are rejected. Request bodies, including chunked bodies, are
buffered up to the configured limit before reaching the app. Rate limits are
shared across all callers of an endpoint; timeout is a total request lifetime,
including WebSocket connections. Updating policy disconnects active connections.

The first version supports authenticated HTTP APIs and sandboxed web pages at a
path prefix. The upstream must understand its base path. Root-relative asset URLs
are not rewritten. External redirects are rejected; same-upstream redirects stay
inside the proxy prefix. Because these pages share the cloud
management hostname, browser responses have a CSP sandbox without
`allow-same-origin`; app scripts cannot access Portainer's origin or cookies.
Applications needing normal same-origin JavaScript fetches, cookie login,
service workers or arbitrary root-relative URLs need a separate app hostname
and launch/session flow. Do not remove this sandbox to make an app work.

## Audit and persistence

Unauthenticated exact `GET /ping` remains available for tunnel health checks and
does not create audit traffic.

`/data/edgez-access/policy.json` is atomically replaced with mode 0600; revisions
prevent stale saves overwriting newer changes. The directory is created as
0700. Never mount agent state into untrusted workloads.

Audit records are JSONL in the same directory. Each allowed request has a
pre-dispatch decision and an outcome linked by the signed nonce. Denied requests,
local login attempts, policy changes, background operations and exports are
recorded. Records include actor, action, target, UTC time and response status.
HTTP app targets contain only endpoint IDs. Query strings, credentials, request
bodies, log contents and upstream response bodies are excluded. Docker resource
names/IDs can appear in targets. Audit writes are synced before dispatch;
storage errors block subsequent access with HTTP 503. Rotation keeps the active
10 MiB file and five previous files (about 60 MiB maximum). The local UI displays
the latest 200 records and exports all retained records.

These logs are persistent, not tamper-proof against host root. Forward exported
records to an independently administered collector if that is required. Automatic
cloud audit shipping is not enabled in this version.

## Rollback

Keep the state volume. Disable `EDGEZ_LOCAL_ACCESS` and restore the previous
agent/server image pair only after consciously accepting the original upstream
access model. The local policy does not enforce anything when the extension is
disabled. No live deployment is changed by building this branch.
