import json
import os
from pathlib import Path
import tempfile
import unittest
from entrypoint import KEYS, load_secrets


class SecretsTest(unittest.TestCase):
    def test_persistent_distinct_private_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            first = load_secrets(d)
            self.assertEqual(first, load_secrets(d))
            self.assertEqual(set(first), set(KEYS))
            self.assertEqual(len(set(first.values())), len(KEYS))
            self.assertEqual(Path(d, 'secrets.json').stat().st_mode & 0o777, 0o600)

    def test_corruption_never_rotates_existing_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            load_secrets(d)
            p = Path(d, 'secrets.json'); p.write_text('{}')
            with self.assertRaises(RuntimeError): load_secrets(d)
            self.assertEqual(p.read_text(), '{}')

    def test_permissive_file_refused(self):
        with tempfile.TemporaryDirectory() as d:
            load_secrets(d); os.chmod(Path(d, 'secrets.json'), 0o644)
            with self.assertRaises(RuntimeError): load_secrets(d)


if __name__ == '__main__': unittest.main()
