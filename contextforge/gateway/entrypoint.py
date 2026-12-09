"""Persist independent gateway secrets; never put credentials in Compose/logs."""
import json
import os
from pathlib import Path
import secrets

KEYS = ('JWT_SECRET_KEY', 'AUTH_ENCRYPTION_SECRET', 'PLATFORM_ADMIN_PASSWORD',
        'DEFAULT_USER_PASSWORD', 'BASIC_AUTH_PASSWORD')


def load_secrets(directory):
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / 'secrets.json'
    if not path.exists():
        values = {key: secrets.token_urlsafe(48) + 'Aa1!' for key in KEYS}
        # One process owns first boot; exclusive creation refuses concurrent writers.
        with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            json.dump(values, stream)
            stream.flush()
            os.fsync(stream.fileno())
    values = json.loads(path.read_text())
    if set(values) != set(KEYS) or any(not isinstance(v, str) or len(v) < 48 for v in values.values()) or len(set(values.values())) != len(KEYS):
        raise RuntimeError('Invalid persisted gateway secrets; restore the volume before starting')
    if path.stat().st_mode & 0o077:
        raise RuntimeError('Gateway secrets must be owner-only')
    return values


if __name__ == '__main__':
    os.umask(0o077)
    os.environ.update(load_secrets(os.getenv('EDGEZ_CONTEXTFORGE_DATA', '/data')))
    os.chdir('/app')
    os.execv('/app/docker-entrypoint.sh', ['/app/docker-entrypoint.sh'])
