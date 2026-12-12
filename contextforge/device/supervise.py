"""Run device and ContextForge processes with separate operating-system identities."""
import importlib
import json
import os
import secrets
import re
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

AGENT = Path("/opt/edgez-agent")
DATA = Path("/var/lib/contextforge")
SHARED_DATA = Path("/data")
REDIS_URL = "redis://127.0.0.1:6379/0"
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

def private_directory(path, uid):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError(f"{path} must be an owner-only directory")
    os.chown(path, uid, uid)
    return path


def console_tls(console_origin, root, env):
    cert, key = env.get("EDGEZ_ACCESS_UI_CERT"), env.get("EDGEZ_ACCESS_UI_KEY")
    if bool(cert) != bool(key):
        raise ValueError("Both console TLS paths are required")
    if cert:
        return
    origin = urlsplit(console_origin)
    identity = importlib.import_module("init-lan-tls")
    host, _, _ = identity.identity(origin.hostname)
    tls = root / f"console-tls-{host.replace(':', '_')}"
    if not tls.exists():
        with tempfile.TemporaryDirectory(dir=root) as staging:
            generated = Path(staging) / "tls"
            identity.generate(host, generated)
            generated.rename(tls)
    env.update(EDGEZ_ACCESS_UI_CERT=str(tls / "ui.crt"), EDGEZ_ACCESS_UI_KEY=str(tls / "ui.key"))


def load_settings(config_path=CONFIG, shared_data=SHARED_DATA):
    configured = config_path.is_file()
    config = json.loads(config_path.read_text()) if configured else {}
    agent_env = os.environ.copy()
    console_origin = agent_env.get("EDGEZ_ACCESS_UI_ORIGIN", "https://localhost:9081")
    origin = urlsplit(console_origin)
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.path or origin.query or origin.fragment):
        raise ValueError("EDGEZ_ACCESS_UI_ORIGIN must be the exact HTTPS management origin")
    options = config.get("gateway", {})
    if urlsplit(options.get("APP_DOMAIN", "")).hostname == origin.hostname:
        raise ValueError("The device console and ERP require separate hostnames for cookie isolation")
    agent_env.setdefault("EDGEZ_LOCAL_ACCESS", "enabled")
    console_tls(console_origin, shared_data, agent_env)
    if not configured and "DATA_PATH" not in agent_env:
        if (shared_data / "agent_edge_key").exists() or (shared_data / "edgez-access").exists():
            raise ValueError("Existing Agent state requires the legacy device configuration before upgrade")
        agent_env["DATA_PATH"] = str(private_directory(shared_data / "agent", 0))
    if "EDGEZ_ACCESS_ADMIN_TOKEN_FILE" not in agent_env:
        private = private_directory(shared_data / "local-management", 0)
        token = private / "admin-token"
        if not token.exists():
            with tempfile.NamedTemporaryFile(mode="w", dir=private) as temporary:
                temporary.write(secrets.token_urlsafe(48) + "\n")
                temporary.flush()
                os.fsync(temporary.fileno())
                try:
                    os.link(temporary.name, token)
                except FileExistsError:
                    pass
        agent_env["EDGEZ_ACCESS_ADMIN_TOKEN_FILE"] = str(token)
    data = DATA if configured and os.path.ismount(DATA) else shared_data / "contextforge"
    data = private_directory(data, 10001)
    redis_url = config.get("redis_url", REDIS_URL)
    redis_data = None
    if redis_url == REDIS_URL:
        redis_data = private_directory(shared_data / "contextforge-redis", 10003)
    gateway_defaults = {
        "APP_DOMAIN": console_origin, "GUNICORN_WORKERS": "1",
        "MCPGATEWAY_ADMIN_API_ENABLED": "true", "MCPGATEWAY_UI_ENABLED": "false",
        "MCP_CLIENT_AUTH_ENABLED": "true", "MCP_REQUIRE_AUTH": "true",
        "AUTH_REQUIRED": "true", "SECURE_COOKIES": "true", "CORS_ENABLED": "false",
        "PLATFORM_ADMIN_EMAIL": "admin@example.com",
        "SSRF_PROTECTION_ENABLED": "true", "SSRF_ALLOW_LOCALHOST": "false",
        "SSRF_ALLOW_PRIVATE_NETWORKS": "false", "OTEL_ENABLE_OBSERVABILITY": "false",
    }
    return agent_env, console_origin, data, redis_url, redis_data, gateway_defaults | options, config.get("oidc")


def main():
    if len(sys.argv) > 1:
        os.execv(AGENT / "agent", [str(AGENT / "agent"), *sys.argv[1:]])
    os.umask(0o077)
    agent_env, console_origin, data, redis_url, redis_data, gateway_options, oidc_options = load_settings()
    worker_env = {key: os.environ[key] for key in ("PATH", "LANG", "PYTHONPATH", "PYTHONUNBUFFERED") if key in os.environ}
    gateway = worker_env | gateway_options | {
        "HOME": str(data), "HOST": "127.0.0.1", "PORT": "4446",
        "DATABASE_URL": f"sqlite:///{data}/contextforge.db",
        "EDGEZ_CONTEXTFORGE_DATA": str(data), "FORWARDED_ALLOW_IPS": "127.0.0.1",
    }
    gateway.update(oidc_environment(oidc_options))
    children = {}
    workers = {
        "ContextForge": ([sys.executable, "/app/edgez-entrypoint.py"], "/app", gateway, 10001),
    }
    if redis_data is not None:
        workers = {"Redis": (["/usr/local/bin/redis-server", "--bind", "127.0.0.1",
                              "--protected-mode", "yes", "--dir", str(redis_data),
                              "--appendonly", "yes", "--save", "",
                              "--maxmemory", "64mb", "--maxmemory-policy", "noeviction"],
                             redis_data, worker_env, 10003)} | workers
    try:
        children["agent"] = launch([str(AGENT / "agent")], AGENT, agent_env)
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
