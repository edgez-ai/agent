"""Correct v1.1.2 prebuilt assets for an authenticated subpath deployment."""
from pathlib import Path
import re

root = Path('/app/mcpgateway')
assert (root/'static/css/tailwind.min.css').stat().st_size > 0
assert (root/'static/.vite/manifest.json').exists()
# These animations already ship in Tailwind. The upstream standalone file does
# not exist; remove its obsolete reference rather than inventing an empty asset.
for name in ('admin.html', 'change-password-required.html'):
    path = root/'templates'/name
    text = path.read_text()
    text = re.sub(r'^\s*<link rel="stylesheet" href="{{ root_path }}/static/css/auth-animations.css" />\n', '', text, flags=re.M)
    path.write_text(text)
# Vite's lazy metrics chunk resolves preload dependencies against /static/.
# Resolve them next to the executing module instead, preserving any proxy prefix.
patched = 0
for path in (root/'static').glob('*.js'):
    old = path.read_text()
    text, count = re.subn(r'return\s*["\x27]/static/["\x27]\s*\+\s*([A-Za-z_$][\w$]*)',r'return new URL(\1,import.meta.url).href',old)
    if count:
        patched += count
        path.write_text(text)
        # Never serve stale precompressed copies of a patched module.
        for extension in ('.gz','.br'):
            path.with_name(path.name+extension).unlink(missing_ok=True)
assert patched > 0, 'Review upstream frontend preload format before updating the image'
