"""Generate Caddy listeners from existing approved application and certificate state."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit

BINARY = "/usr/local/bin/caddy"
ROOT = Path("/run/edgez-caddy")
UID = 10003
ADMIN = "unix//run/edgez-caddy/admin/control.sock"
LAN = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"]
DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


def address(value):
    # Startup listeners are existing device-owned values, expressed as IP:port.
    if not re.fullmatch(r"(?:[0-9.]*|\[[0-9a-fA-F:]+\]):[0-9]{1,5}", value):
        raise ValueError("Invalid Caddy listen address")
    return value


def proxy_server(listener, upstream, hosts=None):
    match = {"remote_ip": {"ranges": LAN}}
    handler = {"handler": "reverse_proxy", "upstreams": [{"dial": upstream}]}
    server = {
        "listen": [address(listener)],
        "protocols": ["h1", "h2"],
        "automatic_https": {"disable": True},
        "tls_connection_policies": [{}],
        "read_header_timeout": "5s",
        "idle_timeout": "60s",
        "max_header_bytes": 32768,
    }
    if hosts is not None:
        match["host"] = hosts
        handler["headers"] = {"request": {"set": {"X-Edgez-Caddy-Peer": ["{http.request.remote.host}"]}}}
        server["strict_sni_host"] = True
    server["routes"] = [
        {"match": [match], "handle": [handler], "terminal": True},
        {"handle": [{"handler": "static_response", "status_code": 403}]},
    ]
    return server


def read_state(path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def approved_bundles(state):
    endpoints = {entry["id"]: entry for entry in read_state(state / "policy.json", {}).get("endpoints") or []}
    for route in read_state(state / "lan.json", []):
        domain = route["domain"]
        endpoint = endpoints.get(route["bindingId"], {})
        binding = endpoint.get("binding") or {}
        if (not route["enabled"] or not endpoint.get("enabled") or not endpoint.get("container")
                or not binding.get("public") or binding.get("basePath") != "/" or binding.get("domain") != domain
                or not DOMAIN.fullmatch(domain) or "." not in domain or ".." in domain):
            continue
        try:
            bundle = (state / "lan-certificates" / domain / "current").resolve(strict=True)
            yield domain, (bundle / "fullchain.pem").read_bytes(), (bundle / "privkey.pem").read_bytes()
        except FileNotFoundError:
            continue


def stage_tls(cert, key):
    version = hashlib.sha256(cert + b"\x00" + key).hexdigest()
    result = {}
    for name, value in (("certificate", cert), ("key", key)):
        path = ROOT / f"{version}-{name}.pem"
        if not path.exists():
            atomic_write(path, value)
        result[name] = str(path)
    return result


def atomic_write(path, value):
    temp = path.with_suffix(".tmp")
    with temp.open("wb") as file:
        os.fchmod(file.fileno(), 0o640)
        os.fchown(file.fileno(), 0, UID)
        file.write(value)
    temp.replace(path)


def proxy_config(environ):
    console = urlsplit(environ["EDGEZ_CONSOLE_ORIGIN"])
    if console.scheme != "https" or not console.hostname:
        raise ValueError("The console requires an HTTPS origin")
    certs = [stage_tls(Path(environ["EDGEZ_ACCESS_UI_CERT"]).read_bytes(), Path(environ["EDGEZ_ACCESS_UI_KEY"]).read_bytes())]
    servers = {"console": proxy_server(environ.get("EDGEZ_ACCESS_UI_ADDR") or ":9081", "127.0.0.1:9084")}
    # IP-literal HTTPS clients omit SNI. Docker's local socket address can
    # differ from the LAN IP on the certificate, so select the configured origin.
    servers["console"]["tls_connection_policies"] = [{"default_sni": console.hostname}]
    if listener := environ.get("EDGEZ_LAN_ADDR"):
        state = Path(environ.get("DATA_PATH") or "/data") / "edgez-access"
        domains = []
        for domain, cert, key in approved_bundles(state):
            domains.append(domain)
            certs.append(stage_tls(cert, key))
        if domains:
            servers["apps"] = proxy_server(listener, "unix//run/edgez-caddy/backend/lan.sock", domains)
    return {
        "admin": {"listen": ADMIN, "config": {"persist": False}},
        "logging": {"logs": {"default": {"level": "WARN"}}},
        "apps": {"http": {"servers": servers}, "tls": {"certificates": {"load_files": certs}}},
    }


def setup():
    ROOT.mkdir(mode=0o750, exist_ok=True)
    os.chown(ROOT, 0, UID)
    ROOT.chmod(0o750)
    for name, owner, mode in (("backend", 0, 0o750), ("admin", UID, 0o700)):
        path = ROOT / name
        path.mkdir(mode=mode, exist_ok=True)
        os.chown(path, owner, UID)
        path.chmod(mode)


def render(environ):
    return json.dumps(proxy_config(environ), sort_keys=True).encode()


def clean_certificates(config):
    files = json.loads(config)["apps"]["tls"]["certificates"]["load_files"]
    keep = {item[field] for item in files for field in ("certificate", "key")}
    for path in ROOT.glob("*.pem"):
        if str(path) not in keep:
            path.unlink()


def reload_config(path, worker_env):
    subprocess.run([sys.executable, "/opt/edgez-agent/unprivileged.py", BINARY, "reload", "--address", ADMIN, "--config", str(path)],
                   user=UID, group=UID, extra_groups=(), env=worker_env, timeout=8, check=True)
