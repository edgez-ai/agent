# ERP integration and device-level LAN HTTPS

The shared local HTTPS listener belongs to the device Agent, not an ERP project.
It uses locally approved public root-domain/container bindings and keeps each
project's ownership. Private organization-only domains are not exposed through a
LAN bypass. Unknown SNI/Host names, mismatches and unapproved/revoked bindings fail
closed. There is no default/self-signed fallback certificate. ERP authentication
and CSRF remain the application's responsibility.

The local owner configures an exact binding ID and the application's dedicated
HTTPS certificate broker once. The broker credential and private keys live only
in the existing private Agent data volume, owner-only. Hourly outbound sync uses
verified HTTPS, no ambient proxy/redirects, a bounded response, an exact single
DNS SAN, a matching key, a trusted chain and a valid lifetime. A complete version
is installed atomically. Failure retains the previous bundle; expiry fails TLS.
The cloud wildcard is never exported. The cloud HTTP proxy and identity mechanism
remain in place. HTTP methods, paths, body limits, request rate and local revocation
also apply to LAN requests, audited explicitly as local visitors, never cloud users.

Publish the Agent's `EDGEZ_LAN_ADDR=0.0.0.0:9443` only as the intended device's
private IPv4 address on host port 443. Preserve its existing 9081 local UI, edge
identity, mounts, policy and other project networks. This is a node installation
change, not an arbitrary project Compose privilege. Do not mount the Agent's
private files, Docker socket or cloud credentials into ERP containers.

ERP pairing is separate: the local administrator issues a five-minute, single-use
code for an existing local project, optionally delegating only that project's
binding approvals. The exchanged credential expires in 90 days and is revocable.
It cannot read global policy/audit, create more credentials or manage other tenants.
An ERP account supplies routine authentication; the global local-admin token is
not retained by ERP or stored in browser persistence. Pairing/decisions are audited.

Source path normalization permits escaped UTF-8/space document names while
rejecting structural escapes, invalid UTF-8, controls, traversal and double encoding.
This preserves signed raw-URI verification while forwarding a canonical path.
