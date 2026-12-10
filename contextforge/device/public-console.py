"""Enroll the public console route without granting Docker management rights."""
import hashlib,json,os,tempfile
from pathlib import Path
from urllib.parse import urlsplit

def provision(env):
    if env.get('EDGEZ_CONSOLE_PUBLIC')!='true':return
    origin=env.get('EDGEZ_CONSOLE_ORIGIN','')
    parsed=urlsplit(origin)
    key=env.get('EDGEZ_CONSOLE_CLOUD_KEY','')
    if parsed.scheme!='https' or not parsed.hostname or parsed.port or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or not parsed.hostname.endswith('.server.edgez.biz'):
        raise ValueError('Public console requires its assigned HTTPS server.edgez.biz origin')
    try:bytes.fromhex(key)
    except ValueError:raise ValueError('Invalid public console signing key') from None
    if not 64<=len(key)<=1024 or not env.get('EDGE_ID') or not env.get('DATA_PATH'):
        raise ValueError('Public console enrollment settings are incomplete')
    directory=Path(env['DATA_PATH'])/'edgez-access';directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    path=directory/'policy.json'
    policy=json.loads(path.read_text()) if path.exists() else {'revision':0,'remoteEnabled':True,'cloudPublicKey':key,'backgroundPermissions':[],'grants':[],'endpoints':[]}
    if policy.get('cloudPublicKey')!=key:raise ValueError('The public console key does not match the saved cloud trust')
    binding='binding_'+hashlib.sha256(('edgez-server-console:'+env['EDGE_ID']).encode()).hexdigest()[:48]
    if any(item['id']==binding for item in policy.get('endpoints',[])):return
    policy.setdefault('endpoints',[]).append({'id':binding,'enabled':True,'upstream':'http://127.0.0.1:9082','binding':{'domain':parsed.hostname,'basePath':'/','public':True},'principals':['*'],'methods':['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'],'allowPaths':['/'],'denyPaths':[],'cidrs':[],'requireHTTPS':True,'ratePerMinute':1200,'maxBodyBytes':52428800,'timeoutSeconds':120})
    policy['revision']+=1
    fd,temporary=tempfile.mkstemp(prefix='.public-console-',dir=directory)
    try:
        with os.fdopen(fd,'w') as stream:
            json.dump(policy,stream);stream.flush();os.fsync(stream.fileno())
        os.replace(temporary,path)
    finally:
        if os.path.exists(temporary):os.unlink(temporary)
