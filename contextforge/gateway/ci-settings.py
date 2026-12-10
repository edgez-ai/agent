"""Disposable native settings API: ownership, versions, CAS, persistence, no prompt audit."""
import os,json,sys
from pathlib import Path
os.environ.update(json.loads(Path('/data/secrets.json').read_text()))
from mcpgateway.edgez_finance_settings import SERVER,DEFAULT,load
if '--verify' in sys.argv:
    assert load()['revision']==2 and load()['settings']==DEFAULT
    print('Policy configuration revision persisted across restart');sys.exit()
import httpx
from mcpgateway.db import SessionLocal,AuditTrail
from mcpgateway.edgez_finance_policy import FinancePolicyPlugin
from cpex.framework import PluginConfig
from sqlalchemy import select
values=json.loads(Path('/data/secrets.json').read_text())
with httpx.Client(base_url='http://127.0.0.1:4444',trust_env=False,timeout=30) as c:
    r=c.post('/auth/email/login',json={'email':'admin@example.com','password':values['PLATFORM_ADMIN_PASSWORD']});r.raise_for_status();auth={'Authorization':'Bearer '+r.json()['access_token']}
    r=c.post('/servers',headers=auth,json={'server':{'id':SERVER,'name':'Finance settings CI'},'visibility':'private'});r.raise_for_status()
    endpoint='/servers/'+SERVER+'/finance-policy'
    assert c.get(endpoint).status_code in (401,403)
    original=c.get(endpoint,headers=auth);original.raise_for_status();assert original.json()['revision']==0
    with SessionLocal() as db:
        db.add(AuditTrail(action='edgez_finance_policy',resource_type='server',resource_id=SERVER,resource_name='list-invoices',correlation_id='ci-baseline-snapshot',user_id='policy',user_email=None,success=True,context={'stage':'pre','config_revision':0}));db.commit()
    custom=DEFAULT|{'max_results':5,'instructions':'TEST_PRIVATE_POLICY_INSTRUCTION','mask_fields':['internal_note']}
    r=c.put(endpoint,headers=auth,json={'expected_revision':0,'settings':custom});r.raise_for_status();assert r.json()['revision']==1
    assert c.put(endpoint,headers=auth,json={'expected_revision':0,'settings':DEFAULT}).status_code==409
    assert c.put(endpoint,headers=auth,json={'expected_revision':1,'settings':DEFAULT|{'enabled_tools':['payments']}}).status_code==422
    assert c.put(endpoint,headers=auth,content='x'*8200).status_code==413
    with SessionLocal() as db:
        db.add(AuditTrail(action='edgez_finance_policy',resource_type='server',resource_id=SERVER,resource_name='list-invoices',correlation_id='ci-version-snapshot',user_id='policy',user_email=None,success=True,context={'stage':'pre','config_revision':1}));db.commit()
    r=c.put(endpoint,headers=auth,json={'expected_revision':1,'settings':DEFAULT});r.raise_for_status();assert r.json()['revision']==2
    plugin=FinancePolicyPlugin(PluginConfig(name='ci-settings-snapshot',kind='mcpgateway.edgez_finance_policy.FinancePolicyPlugin',mode='enforce',config={}))
    assert plugin.settings('ci-baseline-snapshot','list-invoices','post')=={'revision':0,'settings':DEFAULT},'Baseline configuration must remain immutable for in-flight requests'
    assert plugin.settings('ci-version-snapshot','list-invoices','post')=={'revision':1,'settings':custom},'In-flight post hook must use its pre-hook revision'
    r=c.get(endpoint,headers=auth);r.raise_for_status();data=r.json();assert [row['revision']for row in data['history']]==[2,1]
    for permissions in [['servers.read'],['servers.read','plugins.read']]:
        r=c.post('/tokens',headers=auth,json={'name':'Policy limited CI '+str(len(permissions)),'expires_in_days':1,'scope':{'server_id':SERVER,'permissions':permissions}});r.raise_for_status();key=r.json()
        try:
            limited={'Authorization':'Bearer '+key['access_token']}
            assert c.get(endpoint,headers=limited).status_code==403
            assert c.put(endpoint,headers=limited,json={'expected_revision':2,'settings':custom}).status_code==403
        finally:c.delete('/tokens/'+key['token']['id'],headers=auth).raise_for_status()
    r=c.post('/servers',headers=auth,json={'server':{'name':'Foreign policy binding CI'},'visibility':'private'});r.raise_for_status();other=r.json()['id']
    r=c.post('/tokens',headers=auth,json={'name':'Policy foreign binding CI','expires_in_days':1,'scope':{'server_id':other,'permissions':['servers.read','admin.system_config']}});r.raise_for_status();key=r.json()
    try:
        foreign={'Authorization':'Bearer '+key['access_token']}
        assert c.get(endpoint,headers=foreign).status_code in (403,404)
        assert c.put(endpoint,headers=foreign,json={'expected_revision':2,'settings':custom}).status_code in (403,404)
    finally:c.delete('/tokens/'+key['token']['id'],headers=auth).raise_for_status()
    assert c.get('/servers/foreign/finance-policy',headers=auth).status_code==404
    with SessionLocal() as db:
        rows=db.execute(select(AuditTrail).where(AuditTrail.action=='edgez_finance_policy_config')).scalars().all()
        assert len(rows)==2 and all(row.user_email is None for row in rows)
        assert 'TEST_PRIVATE_POLICY_INSTRUCTION' not in json.dumps([row.context for row in rows])
    c.post('/auth/logout',headers=auth).raise_for_status()
print('Native settings API passed: admin/scoped permissions, foreign-server rejection, strict limits, optimistic revisions, history, in-flight snapshot and metadata-only configuration audit')
