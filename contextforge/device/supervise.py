"""Run device and ContextForge processes with separate operating-system identities."""
import json
import os
import re
from pathlib import Path
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit

import caddy_runtime

AGENT = Path("/opt/edgez-agent")
UI = "/opt/edgez-console"
DATA = "/var/lib/contextforge"
CONFIG = Path("/etc/edgez/contextforge.json")
stopping = False


def stop(_signum, _frame):
    global stopping
    stopping = True


def launch(argv, directory, environment, uid=None):
    if uid is not None:
        argv = [sys.executable, str(AGENT / "unprivileged.py"), *argv]
    return subprocess.Popen(
        argv, cwd=directory, env=environment, start_new_session=True,
        user=uid, group=uid, extra_groups=() if uid is not None else None,
    )



def oidc_environment(oidc):
    """Reuse the upstream Keycloak OIDC client as a multi-vendor identity broker."""
    settings = {
        "SSO_ENABLED": "false",
        "SSO_KEYCLOAK_ENABLED": "false",
        "SSO_API_TOKEN_AUTH_ENABLED": "false",
        "SSO_AUTO_CREATE_USERS": "false",
        "SSO_REQUIRE_ADMIN_APPROVAL": "true",
        "SSO_KEYCLOAK_MAP_REALM_ROLES": "false",
        "SSO_KEYCLOAK_MAP_CLIENT_ROLES": "false",
        "SSO_KEYCLOAK_ROLE_MAPPINGS": "{}",
        "SSO_AUTO_ADMIN_DOMAINS": "[]",
        "PUBLIC_REGISTRATION_ENABLED": "false",
    }
    if oidc is None:
        return settings
    if not isinstance(oidc, dict) or set(oidc) != {"broker_url", "realm", "client_id", "client_secret_file"}:
        raise ValueError("Invalid OIDC broker configuration")
    if any(not isinstance(value, str) or not value for value in oidc.values()):
        raise ValueError("OIDC broker fields must be nonempty strings")
    origin = urlsplit(oidc["broker_url"])
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.path not in ("", "/") or origin.query or origin.fragment):
        raise ValueError("Use the exact HTTPS origin of the OIDC broker")
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", oidc["realm"]) or oidc["realm"] in (".", ".."):
        raise ValueError("Expected a single OIDC realm name")
    secret_path = Path(oidc["client_secret_file"])
    if not secret_path.is_absolute() or secret_path.stat().st_mode & 0o077:
        raise ValueError("The OIDC client secret must be an owner-only file")
    secret = secret_path.read_text().strip()
    if not secret or len(secret) > 4096 or "\x00" in secret or "\n" in secret:
        raise ValueError("Invalid OIDC client secret")
    return settings | {
        "SSO_ENABLED": "true",
        "SSO_KEYCLOAK_ENABLED": "true",
        "SSO_API_TOKEN_AUTH_ENABLED": "true",
        "SSO_KEYCLOAK_BASE_URL": oidc["broker_url"].rstrip("/"),
        "SSO_KEYCLOAK_REALM": oidc["realm"],
        "SSO_KEYCLOAK_CLIENT_ID": oidc["client_id"],
        "SSO_KEYCLOAK_CLIENT_SECRET": secret,
    }

def main():
    if len(sys.argv) > 1:
        os.execv(AGENT / "agent", [str(AGENT / "agent"), *sys.argv[1:]])
    config = json.loads(CONFIG.read_text())
    console_origin = os.environ["EDGEZ_CONSOLE_ORIGIN"]
    if urlsplit(console_origin).hostname == urlsplit(config["gateway"].get("APP_DOMAIN", "")).hostname:
        raise ValueError("The device console and ERP require separate hostnames for cookie isolation")
    worker_env = {key: os.environ[key] for key in ("PATH", "LANG", "PYTHONPATH", "PYTHONUNBUFFERED") if key in os.environ}
    gateway = worker_env | config["gateway"] | {
        "HOME": DATA, "HOST": "127.0.0.1", "PORT": "4446",
        "DATABASE_URL": f"sqlite:///{DATA}/contextforge.db",
        "EDGEZ_CONTEXTFORGE_DATA": DATA, "FORWARDED_ALLOW_IPS": "127.0.0.1",
    }
    console = worker_env | {
        "HOST": "127.0.0.1", "PORT": "3000", "NODE_ENV": "production",
        "CONTEXTFORGE_URL": "http://127.0.0.1:4446", "COOKIE_SECURE": "true",
        "PUBLIC_ORIGIN": console_origin, "LOG_LEVEL": "warn",
        "REDIS_URL": config["redis_url"], "REDIS_KEY_PREFIX": "edgez-device-console",
        "SESSION_TTL_SECONDS": "3600", "SSO_ENABLED": "false", "TRUST_PROXY": "false",
    }
    oidc = oidc_environment(config.get("oidc"))
    gateway.update(oidc)
    console.update(oidc)
    children = {}
    workers = {
        "ContextForge": ([sys.executable, "/app/edgez-entrypoint.py"], "/app", gateway, 10001),
        "ContextForge UI": (["/usr/local/bin/node", "dist/index.js"], UI, console, 10002),
    }
    caddy_enabled = os.environ.get("EDGEZ_CONSOLE_CADDY") == "true"
    if caddy_enabled:
        caddy_runtime.setup()
        caddy_env = worker_env | {"HOME": str(caddy_runtime.ROOT / "admin")}
        caddy_config = caddy_runtime.ROOT / "caddy.json"
        applied_config = caddy_runtime.render(os.environ)
        caddy_runtime.atomic_write(caddy_config, applied_config)
        workers["Caddy"] = (
            [caddy_runtime.BINARY, "run", "--config", str(caddy_config)],
            str(caddy_runtime.ROOT), caddy_env, caddy_runtime.UID,
        )
        next_caddy_check = time.monotonic() + 10
    try:
        children["agent"] = launch([str(AGENT / "agent")], AGENT, os.environ.copy())
        retry_after = dict.fromkeys(workers, 0.0)
        while not stopping and children["agent"].poll() is None:
            now = time.monotonic()
            for name, settings in workers.items():
                worker = children.get(name)
                if worker is not None and worker.poll() is not None:
                    print(f"{name} exited with status {worker.returncode}; retrying in 10 seconds", flush=True)
                    del children[name]
                    retry_after[name] = now + 10
                if name not in children and now >= retry_after[name]:
                    children[name] = launch(*settings)
            if caddy_enabled and now >= next_caddy_check:
                next_caddy_check = now + 10
                try:
                    candidate = caddy_runtime.render(os.environ)
                    if candidate != applied_config:
                        caddy_runtime.atomic_write(caddy_config, candidate)
                        try:
                            caddy_runtime.reload_config(caddy_config, caddy_env)
                        except (OSError, subprocess.SubprocessError):
                            caddy_runtime.atomic_write(caddy_config, applied_config)
                            raise
                        applied_config = candidate
                        caddy_runtime.clean_certificates(applied_config)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    print(f"Caddy configuration update failed ({type(error).__name__}); retrying", flush=True)
            time.sleep(0.5)
        return 0 if stopping else (children["agent"].returncode or 1)
    finally:
        for child in children.values():
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 8
        for child in children.values():
            try:
                child.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    sys.exit(main())
