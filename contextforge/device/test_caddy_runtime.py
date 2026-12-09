import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import caddy_runtime


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        value = (self.headers.get("X-Edgez-Caddy-Peer") or "console").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(value)))
        self.end_headers()
        self.wfile.write(value)

    def log_message(self, *_):
        pass


@unittest.skipUnless(os.environ.get("EDGEZ_TEST_CADDY"), "requires a Caddy test binary")
class CaddyIntegrationTest(unittest.TestCase):
    def test_https_routing_and_reload(self):
        binary = os.environ["EDGEZ_TEST_CADDY"]
        with tempfile.TemporaryDirectory(prefix="caddy-", dir="/tmp") as tmp:
            root = Path(tmp)
            console = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
            apps = socketserver.UnixStreamServer(str(root / "app.sock"), Backend)
            for backend in (console, apps):
                thread = threading.Thread(target=backend.serve_forever, daemon=True)
                thread.start()
            for hostname, target in (("192.168.12.136", "console"), ("app.test", "app")):
                subprocess.run([sys.executable, str(Path(__file__).with_name("init-lan-tls.py")),
                                "--host", hostname, "--output", str(root / target)],
                               stdout=subprocess.DEVNULL, check=True)
            ctx = ssl.create_default_context(cafile=str(root / "console/ui.crt"))
            ctx.load_verify_locations(cafile=str(root / "app/ui.crt"))
            console_port, app_port = free_port(), free_port()
            state = root / "state" / "edgez-access"
            bundle = state / "lan-certificates/app.test/current"
            bundle.mkdir(parents=True)
            for old, new in (("ui.crt", "fullchain.pem"), ("ui.key", "privkey.pem")):
                (bundle / new).write_bytes((root / "app" / old).read_bytes())
            (state / "policy.json").write_text(json.dumps({"endpoints": [
                {"id": "test", "enabled": True, "container": {"service": "test"},
                 "binding": {"public": True, "basePath": "/", "domain": "app.test"}}
            ]}))
            lan = state / "lan.json"
            lan.write_text(json.dumps([{"domain": "app.test", "enabled": True, "bindingId": "test"}]))
            env = {
                "EDGEZ_CONSOLE_ORIGIN": f"https://192.168.12.136:{console_port}",
                "EDGEZ_ACCESS_UI_ADDR": f"127.0.0.1:{console_port}",
                "EDGEZ_LAN_ADDR": f"127.0.0.1:{app_port}",
                "EDGEZ_ACCESS_UI_CERT": str(root / "console/ui.crt"),
                "EDGEZ_ACCESS_UI_KEY": str(root / "console/ui.key"),
                "DATA_PATH": str(root / "state"),
            }
            admin = f"unix/{root}/admin.sock"
            path = root / "caddy.json"
            process = None

            def render():
                with patch.object(caddy_runtime, "ROOT", root), patch.object(caddy_runtime, "ADMIN", admin),                         patch.object(caddy_runtime, "atomic_write", lambda path, data: path.write_bytes(data)):
                    config = caddy_runtime.proxy_config(env)
                servers = config["apps"]["http"]["servers"]
                servers["console"]["routes"][0]["handle"][0]["upstreams"][0]["dial"] = (
                    f"127.0.0.1:{console.server_port}"
                )
                if "apps" in servers:
                    servers["apps"]["routes"][0]["handle"][0]["upstreams"][0]["dial"] = f"unix/{root}/app.sock"
                path.write_text(json.dumps(config))

            def request(host, port, header=None):
                connection = http.client.HTTPConnection(host, port, timeout=1)
                connection.sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=1),
                                                  server_hostname=host)
                try:
                    connection.request("GET", "/", headers={"Host": header or host,
                                       "X-Edgez-Caddy-Peer": "203.0.113.7", "X-Forwarded-For": "203.0.113.7"}
                                       if port == app_port else {"Host": host})
                    response = connection.getresponse()
                    return response.status, response.read()
                finally:
                    connection.close()

            try:
                render()
                process = subprocess.Popen([binary, "run", "--config", str(path)], cwd=root,
                                           env=os.environ | {"XDG_DATA_HOME": str(root), "XDG_CONFIG_HOME": str(root)})
                for _ in range(50):
                    try:
                        self.assertEqual(request("192.168.12.136", console_port), (200, b"console"))
                        break
                    except ConnectionError:
                        time.sleep(0.1)
                else:
                    self.fail("Caddy console never became available")
                self.assertEqual(request("app.test", app_port), (200, b"127.0.0.1"))
                self.assertEqual(request("app.test", app_port, "foreign.test")[0], 421)
                lan.write_text("[]")
                render()
                subprocess.run([binary, "reload", "--address", admin, "--config", str(path)], check=True)
                with self.assertRaises((ConnectionError, ssl.SSLError)):
                    request("app.test", app_port)
                self.assertEqual(request("192.168.12.136", console_port), (200, b"console"))
            finally:
                if process is not None:
                    process.terminate()
                    process.wait(timeout=10)
                for backend in (console, apps):
                    backend.shutdown()
                    backend.server_close()
