import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from supervise import REDIS_URL, load_settings, oidc_environment


class OIDCConfigTest(unittest.TestCase):
    def test_native_login_default(self):
        env = oidc_environment(None)
        self.assertEqual(env["SSO_ENABLED"], "false")
        self.assertNotIn("SSO_KEYCLOAK_CLIENT_SECRET", env)

    def test_broker_keeps_device_permissions_local(self):
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / "key"
            secret.write_text("synthetic-secret\n")
            os.chmod(secret, 0o600)
            broker = {"broker_url": "https://id.example.invalid", "realm": "edgez",
                      "client_id": "contextforge", "client_secret_file": str(secret)}
            env = oidc_environment(broker)
            self.assertEqual(env["SSO_ENABLED"], "true")
            self.assertEqual(env["SSO_KEYCLOAK_CLIENT_SECRET"], "synthetic-secret")
            for key in ("SSO_AUTO_CREATE_USERS", "SSO_KEYCLOAK_MAP_REALM_ROLES",
                        "SSO_KEYCLOAK_MAP_CLIENT_ROLES"):
                self.assertEqual(env[key], "false")
            for url in ("http://id.example.invalid", "https://user@id.example.invalid",
                        "https://id.example.invalid/other"):
                with self.assertRaises(ValueError):
                    oidc_environment(broker | {"broker_url": url})
            os.chmod(secret, 0o644)
            with self.assertRaises(ValueError):
                oidc_environment(broker)


class ApplianceConfigTest(unittest.TestCase):
    def test_fresh_configuration_persists_tls_and_uses_embedded_redis(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True), patch("os.chown"):
            root = Path(directory)
            agent, origin, data, redis, redis_data, gateway, oidc = load_settings(root / "absent", root)
            self.assertEqual(origin, "https://localhost:9081")
            self.assertEqual(agent["EDGEZ_LOCAL_ACCESS"], "enabled")
            state = Path(agent["DATA_PATH"])
            self.assertEqual(state, root / "agent")
            self.assertEqual(state.stat().st_mode & 0o077, 0)
            self.assertEqual(redis, REDIS_URL)
            self.assertEqual(data, root / "contextforge")
            self.assertEqual(redis_data, root / "contextforge-redis")
            self.assertEqual(gateway["AUTH_REQUIRED"], "true")
            self.assertIsNone(oidc)
            cert = Path(agent["EDGEZ_ACCESS_UI_CERT"])
            key = Path(agent["EDGEZ_ACCESS_UI_KEY"])
            self.assertEqual(key.stat().st_mode & 0o077, 0)
            original = cert.read_bytes()
            load_settings(root / "absent", root)
            self.assertEqual(cert.read_bytes(), original)

    def test_legacy_config_keeps_redis_and_explicit_tls(self):
        env = {"EDGEZ_CONSOLE_ORIGIN": "https://console.example.net",
               "EDGEZ_ACCESS_UI_CERT": "/run/console.crt", "EDGEZ_ACCESS_UI_KEY": "/run/console.key"}
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, env, clear=True), patch("os.chown"):
            root = Path(directory)
            config = root / "contextforge.json"
            config.write_text(json.dumps({"gateway": {"APP_DOMAIN": "https://erp.example.net"},
                                          "redis_url": "redis://redis.example.net:6379/0"}))
            agent, _, _, redis, redis_data, gateway, _ = load_settings(config, root)
            self.assertEqual(redis, "redis://redis.example.net:6379/0")
            self.assertIsNone(redis_data)
            self.assertEqual(agent["EDGEZ_ACCESS_UI_CERT"], "/run/console.crt")
            self.assertEqual(gateway["APP_DOMAIN"], "https://erp.example.net")


    def test_supervisor_launches_agent_with_bootstrap_settings(self):
        boot = ({"EDGEZ_LOCAL_ACCESS": "enabled"}, "https://localhost:9081",
                Path("/data/contextforge"), REDIS_URL, None, {}, None)
        with patch("supervise.load_settings", return_value=boot), patch("os.umask"), \
                patch("supervise.launch") as launch, patch("sys.argv", ["supervise.py"]):
            from supervise import main
            launch.return_value.poll.return_value = 0
            launch.return_value.returncode = 0
            self.assertEqual(main(), 1)
            self.assertEqual(launch.call_args.args[2], boot[0])
