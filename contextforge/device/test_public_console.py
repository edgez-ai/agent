import importlib,os,tempfile,unittest,json
from pathlib import Path
provision=importlib.import_module('public-console').provision

class PublicConsoleTests(unittest.TestCase):
    def test_scoped_first_enrollment_and_idempotent_restart(self):
        with tempfile.TemporaryDirectory() as root:
            env={'EDGEZ_CONSOLE_PUBLIC':'true','EDGEZ_CONSOLE_ORIGIN':'https://jetson1-4-abc.server.edgez.biz','EDGEZ_CONSOLE_CLOUD_KEY':'ab'*64,'EDGE_ID':'fixture-edge','DATA_PATH':root}
            provision(env);path=Path(root)/'edgez-access/policy.json';first=path.read_bytes();p=json.loads(first)
            self.assertEqual(p['grants'],[]);self.assertEqual(p['backgroundPermissions'],[])
            self.assertEqual(p['endpoints'][0]['upstream'],'http://127.0.0.1:9082')
            self.assertEqual(p['endpoints'][0]['binding']['domain'],'jetson1-4-abc.server.edgez.biz')
            self.assertEqual(path.stat().st_mode&0o077,0)
            provision(env);self.assertEqual(path.read_bytes(),first)
    def test_existing_owner_permissions_and_remote_disable_are_preserved(self):
        with tempfile.TemporaryDirectory() as root:
            directory=Path(root)/'edgez-access';directory.mkdir()
            existing={'revision':9,'remoteEnabled':False,'cloudPublicKey':'ab'*64,'grants':[{'principal':'user:1','permissions':['inspect']}],'backgroundPermissions':['inspect'],'endpoints':[]}
            (directory/'policy.json').write_text(json.dumps(existing))
            env={'EDGEZ_CONSOLE_PUBLIC':'true','EDGEZ_CONSOLE_ORIGIN':'https://mini-9-abc.server.edgez.biz','EDGEZ_CONSOLE_CLOUD_KEY':'ab'*64,'EDGE_ID':'fixture','DATA_PATH':root}
            provision(env);p=json.loads((directory/'policy.json').read_text())
            for key in ['grants','backgroundPermissions','remoteEnabled']:self.assertEqual(p[key],existing[key])
            with self.assertRaises(ValueError):provision(env|{'EDGEZ_CONSOLE_CLOUD_KEY':'cd'*64})
    def test_unassigned_origins_are_rejected(self):
        for origin in ['http://mini.server.edgez.biz','https://evil.example','https://mini.server.edgez.biz/a','https://mini.server.edgez.biz:9081']:
            with self.assertRaises(ValueError):provision({'EDGEZ_CONSOLE_PUBLIC':'true','EDGEZ_CONSOLE_ORIGIN':origin})
