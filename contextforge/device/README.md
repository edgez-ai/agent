# Edge Agent management

Manage enrolled devices in **Appwrite Console → Organization → Edge servers**.
The Agent connects over the existing outbound Edge tunnel. Device management
does not need a dedicated Internet hostname.

## Local access

The install command publishes HTTPS port 9081 on host loopback. Open
`https://localhost:9081` on the device. Trust the per-device public certificate
in `/data/console-tls-localhost/ui.crt`. The initial local bearer token is stored
at `/data/local-management/admin-token`; read it only from an authorized host
shell. The token and certificate persist in the existing Agent volume.
A deployment can supply its own owner-only token file using
`EDGEZ_ACCESS_ADMIN_TOKEN_FILE`.

For LAN access, publish port 9081 on the device's LAN address and set
`EDGEZ_ACCESS_UI_ORIGIN` to the certificate-valid HTTPS origin. Use
`EDGEZ_ACCESS_UI_CERT` and `EDGEZ_ACCESS_UI_KEY` to supply a certificate and
key, or trust the certificate generated for that origin.

In **Cloud connection**, pin the cloud public key shown with the enrollment
command and grant the cloud management identity the permissions intended for
that device. Grant `inspect` to read settings. Set the **Console management principal** to
the specific Portainer user used by the Platform controller to grant it settings
access independently of Docker permissions. To delegate edits to Docker access grants, also enable
**Allow cloud administrators to edit Docker access grants** locally.

## Settings read-only mode

The device or Console can turn on **Remote Agent settings are read-only**.
Only the local UI can turn it off. This protects Agent settings, grants and
remote changes to domain approvals. Existing Docker and deployment
permissions continue to apply. The mode is saved in the Agent policy and
does not restart the Agent or interrupt the Edge tunnel.

## Existing devices

Keep the existing Edge enrollment, Agent data, network configuration, and
ContextForge database, secrets and mounts. Back up these settings privately
before replacing the container. Discard `EDGEZ_CONSOLE_PUBLIC` and
`EDGEZ_CONSOLE_ORIGIN` from the replacement configuration. Use
`EDGEZ_ACCESS_UI_ORIGIN` if the device needs a certificate valid for a LAN
hostname. Restore the previous container configuration if enrollment or
local access fails verification.

Verify local TLS and authenticated management on port 9081, read and save a
setting from Console, then enable read-only and confirm a second remote
settings write is denied. Confirm Docker and deployment access still matches
the local grants. Unlock locally. Only then retire the legacy public
management hostnames.

## Private ContextForge runtime

The device retains the private finance MCP transport and its ContextForge
runtime. The administration API binds to loopback. Port 4444 forwards only
the existing authenticated finance MCP route. Keep it unpublished on approved
Docker networks. Preserve the device network alias used by the finance stack.

The optional device OIDC configuration applies to the private runtime.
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
