import os
from pathlib import Path
import tempfile
import unittest

from supervise import oidc_environment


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
