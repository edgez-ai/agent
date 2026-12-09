"""Create a self-signed TLS certificate for the device's LAN console."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def identity(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        try:
            hostname = value.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("Invalid LAN hostname") from error
        labels = hostname.split(".")
        if len(hostname) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("Supply the exact LAN hostname or IP address")
        return hostname, f"DNS:{hostname}", hostname
    if address.is_unspecified or address.is_multicast or not (address.is_private or address.is_loopback):
        raise ValueError("Use the device's private or loopback address")
    host = f"[{address}]" if address.version == 6 else str(address)
    return str(address), f"IP:{address}", host


def generate(value, output):
    subject, san, origin_host = identity(value)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    cert, key = output / "ui.crt", output / "ui.key"
    with tempfile.TemporaryFile(mode="w+b") as config:
        config.write((
            "[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=server\n"
            f"[subject]\nCN={subject}\n[server]\n"
            f"subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        ).encode())
        config.seek(0)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
                        "-days", "365", "-config", "/dev/stdin", "-keyout", str(key),
                        "-out", str(cert)], stdin=config, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, check=True)
    key.chmod(0o600)
    cert.chmod(0o644)
    fingerprint = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256"], text=True
    ).strip().split("=", 1)[1]
    return {"origin": f"https://{origin_host}:9081", "certificate": str(cert),
            "sha256_fingerprint": fingerprint}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Exact LAN hostname or IP clients use")
    parser.add_argument("--output", required=True, type=Path, help="New directory for the certificate and private key")
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(generate(args.host, args.output), indent=2))
