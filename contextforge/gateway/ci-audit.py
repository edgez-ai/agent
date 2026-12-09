"""Disposable gateway acceptance: no live bank, ERP, user credentials or payloads."""
import json, os, math
from pathlib import Path
from datetime import datetime, timedelta, timezone
import httpx
values=json.loads(Path('/data/secrets.json').read_text())
os.environ.update(values)
from mcpgateway.db import SessionLocal, ServerMetric, ServerMetricsHourly, AuditTrail
from mcpgateway.edgez_audit import record_execution, ACTION

with httpx.Client(base_url='http://127.0.0.1:4444',trust_env=False,timeout=30) as c:
    login=c.post('/auth/email/login',json={'email':'admin@example.com','password':values['PLATFORM_ADMIN_PASSWORD']})
    login.raise_for_status();auth={'Authorization':'Bearer '+login.json()['access_token']}
    ids=[]
    for name in ('Audit acceptance A','Audit acceptance B'):
        r=c.post('/servers',headers=auth,json={'server':{'name':name},'visibility':'private'})
        r.raise_for_status();ids.append(r.json()['id'])
    sid,other=ids
    now=datetime.now(timezone.utc)
    old=(now-timedelta(days=14)).replace(minute=0,second=0,microsecond=0)
    with SessionLocal() as db:
        for success in (True,True,False):db.add(ServerMetric(server_id=sid,is_success=success,response_time=0.1,timestamp=now))
        db.add(ServerMetric(server_id=sid,is_success=True,response_time=999,timestamp=old))
        db.add(ServerMetric(server_id=other,is_success=True,response_time=999,timestamp=now))
        db.add(ServerMetricsHourly(server_id=sid,server_name='Audit acceptance A',hour_start=old,
            total_count=10,success_count=8,failure_count=2,avg_response_time=0.2,min_response_time=0.1,max_response_time=0.3))
        db.add(AuditTrail(action=ACTION,resource_type='server',resource_id=sid,user_id='expired',success=True,timestamp=now-timedelta(days=40)))
        db.commit()
    record_execution(sid,'safe-read','service@ci.invalid',True,False,12.5)
    record_execution(sid,'safe-read','service@ci.invalid',False,False,20)
    record_execution(sid,'safe-read','service@ci.invalid',False,True,2)
    record_execution(other,'foreign-tool','foreign@ci.invalid',True,False,999)
    with SessionLocal() as db:
        # Arbitrary old native context and errors must never reach this endpoint.
        db.add(AuditTrail(action='update_server',resource_type='server',resource_id=sid,user_id='admin@example.com',
            success=True,context={'token':'SENSITIVE-MARKER'},old_values={'password':'SENSITIVE-MARKER'},error_message='SENSITIVE-MARKER'))
        db.commit()
    url='/servers/'+sid+'/audit-statistics'
    assert c.get(url).status_code in (401,403)
    r=c.get(url,headers=auth);r.raise_for_status();data=r.json()
    stats=data['statistics']
    assert stats['total_executions']==13,stats
    assert stats['successful_executions']==10 and stats['failed_executions']==3
    assert math.isclose(stats['avg_response_time'],2.3/13)
    assert data['audit_enabled'] and len(data['events'])==4
    assert {'success','failed','cancelled'} <= {e['outcome'] for e in data['events']}
    serialized=json.dumps(data)
    assert all(value not in serialized for value in ('SENSITIVE-MARKER','foreign-tool','foreign@ci.invalid','expired'))
    assert all(set(e)=={'id','timestamp','action','tool','actor','outcome','duration_ms'} for e in data['events'])
    # Stable bounded pagination, including ties on timestamp.
    seen=[];query={'limit':2}
    while True:
        page=c.get(url,params=query,headers=auth);page.raise_for_status();page=page.json()
        seen.extend(e['id'] for e in page['events'])
        if not page['next_cursor']:break
        query={'limit':2,**page['next_cursor']}
    assert len(seen)==4 and len(set(seen))==4
    assert c.get(url,params={'days':31},headers=auth).status_code==422
    assert c.get(url,params={'before_id':'incomplete'},headers=auth).status_code==422
    # Data-plane keys cannot broaden permissions or cross a server binding.
    for permissions in (['servers.read'],['servers.read','admin.metrics','audit:read']):
        r=c.post('/tokens',headers=auth,json={'name':'Isolated audit acceptance '+str(len(permissions)),'expires_in_days':1,
            'scope':{'server_id':sid,'permissions':permissions}})
        r.raise_for_status();token=r.json();limited={'Authorization':'Bearer '+token['access_token']}
        try:
            assert c.get(url,headers=limited).status_code==(403 if len(permissions)==1 else 200)
            assert c.get('/servers/'+other+'/audit-statistics',headers=limited).status_code in (403,404)
        finally:c.delete('/tokens/'+token['token']['id'],headers=auth).raise_for_status()
    c.post('/auth/logout',headers=auth).raise_for_status()
print('Audit acceptance passed: retained raw+rollup totals, no double counts, safe projection, success/failure/cancellation, expiry cleanup, pagination, authentication/permissions and server isolation')
