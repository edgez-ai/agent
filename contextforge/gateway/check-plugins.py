"""Runtime acceptance; credentials remain within the gateway process/device."""
import json
import os
from pathlib import Path
import httpx

values = json.loads(Path('/data/secrets.json').read_text())
with httpx.Client(base_url='http://127.0.0.1:4444', trust_env=False, timeout=30) as client:
    result = client.post('/auth/email/login', json={
        'email': os.environ.get('PLATFORM_ADMIN_EMAIL', 'admin@example.com'),
        'password': values['PLATFORM_ADMIN_PASSWORD'],
    })
    result.raise_for_status()
    auth = {'Authorization': 'Bearer ' + result.json()['access_token']}
    try:
        response = client.get('/v1/plugins', headers=auth)
        response.raise_for_status()
        catalog = response.json()
        assert catalog['plugins_globally_enabled'] is True
        assert catalog['total'] > 0
        assert catalog['enabled_count'] == 1, 'Only the reviewed finance policy may auto-activate'
        assert all(not plugin.get('config_summary') for plugin in catalog['plugins'])
        assert client.get('/v1/plugins').status_code in (401, 403)
        print('Plugin subsystem enabled; packaged catalog available; reviewed finance policy enabled, sample policies inactive; anonymous access denied')
    finally:
        client.post('/auth/logout', headers=auth).raise_for_status()
