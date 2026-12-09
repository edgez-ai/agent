"""Real MCP -> REST chain and metadata-only persistence in disposable CI."""
import os,json,threading,time
from pathlib import Path
from http.server import BaseHTTPRequestHandler,HTTPServer
from datetime import datetime,timezone
import httpx
values=json.loads(Path('/data/secrets.json').read_text());os.environ.update(values)
from mcpgateway.db import SessionLocal,EmailUser,ObservabilityTrace,ObservabilitySpan,ObservabilityEvent
from sqlalchemy import select
from fastapi import FastAPI
from mcpgateway.edgez_metadata_tracing import install
# Direct ORM fault injection below runs in this separate test process.
# Apply the same persistence listeners that the real gateway installs at startup.
install(FastAPI())
class Mock(BaseHTTPRequestHandler):
 def do_GET(self):
  body=b'{"ok":true,"description":"SENSITIVE-MARKER"}'
  self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
mock=HTTPServer(('127.0.0.1',18555),Mock)
threading.Thread(target=mock.serve_forever,daemon=True).start()
def message(response):
 response.raise_for_status()
 if 'application/json' in response.headers.get('content-type',''):return response.json()
 return [json.loads(line[5:].strip()) for line in response.text.splitlines() if line.startswith('data:')][-1]
try:
 with httpx.Client(base_url='http://127.0.0.1:4444',trust_env=False,timeout=45) as c:
  r=c.post('/auth/email/login',json={'email':'admin@example.com','password':values['PLATFORM_ADMIN_PASSWORD']});r.raise_for_status()
  auth={'Authorization':'Bearer '+r.json()['access_token']}
  r=c.post('/tools',headers=auth,json={'tool':{'name':'trace_read_ci','description':'Synthetic metadata trace acceptance',
   'url':'http://127.0.0.1:18555/read','request_type':'GET','integration_type':'REST',
   'inputSchema':{'type':'object','properties':{'description':{'type':'string'}}}}});r.raise_for_status();tool=r.json()
  ids=[]
  for name in ('Trace acceptance A','Trace acceptance B'):
   r=c.post('/servers',headers=auth,json={'server':{'name':name,'associated_tools':[tool['id']]},'visibility':'private'})
   r.raise_for_status();ids.append(r.json()['id'])
  sid,other=ids
  headers={**auth,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25',
   'traceparent':'00-'+'a'*32+'-'+'b'*16+'-01','baggage':'secret=SENSITIVE-MARKER'}
  r=c.post('/servers/'+sid+'/mcp/',headers=headers,json={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'trace-ci','version':'1'}}})
  message(r)
  if r.headers.get('Mcp-Session-Id'):headers['Mcp-Session-Id']=r.headers['Mcp-Session-Id']
  r=c.post('/servers/'+sid+'/mcp/?secret=SENSITIVE-MARKER',headers=headers,json={'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':tool['name'],'arguments':{'description':'SENSITIVE-MARKER'}}})
  read=message(r);assert not read.get('error') and not read['result'].get('isError')
  # The response is intentionally synthetic; never log it or real tool contents.
  url='/servers/'+sid+'/transactions'
  r=c.get(url,headers=auth);r.raise_for_status();data=r.json()
  assert data['total_matching']>=2 and len(data['transactions'])>=2,data.keys()
  transaction=next(row for row in data['transactions'] if tool['name'] in row['tools'])
  tid=transaction['trace_id'];assert tid!='a'*32
  with SessionLocal() as db:
   expected_user=db.execute(select(EmailUser.id).where(EmailUser.email=='admin@example.com')).scalar_one()
  assert transaction['user_id']==expected_user
  assert 'user' not in transaction and 'actor' not in transaction
  r=c.get(url+'/'+tid,headers=auth);r.raise_for_status();detail=r.json();spans=detail['spans']
  root=next(span for span in spans if span['name']=='http.request')
  invoke=next(span for span in spans if span['name']=='tool.invoke')
  upstream=next(span for span in spans if span['name']=='upstream.request')
  assert invoke['parent_span_id']==root['span_id']
  assert upstream['parent_span_id']==invoke['span_id']
  assert all(span['duration_ms'] is not None and span['duration_ms']>=0 for span in (root,invoke,upstream))
  assert transaction['duration_ms']>=upstream['duration_ms']
  assert 'SENSITIVE-MARKER' not in json.dumps(detail)
  assert c.get('/servers/'+other+'/transactions/'+tid,headers=auth).status_code==404
  assert c.get(url).status_code in (401,403)
  assert c.get(url,headers=auth,params={'days':8}).status_code==422
  assert c.get(url,headers=auth,params={'before_id':'partial'}).status_code==422
  assert c.get(url,headers=auth,params={'q':tool['name']}).json()['total_matching']>=1
  assert c.get(url,headers=auth,params={'state':'error'}).json()['transactions']==[]
  first=c.get(url,headers=auth,params={'limit':1}).json();assert first['next_cursor']
  second=c.get(url,headers=auth,params={'limit':1,**first['next_cursor']}).json()
  assert first['transactions'][0]['trace_id']!=second['transactions'][0]['trace_id']
  assert first['total_matching']==second['total_matching']
  for permissions,expected in [(['servers.read','admin.metrics','audit:read'],403),(['servers.read','admin.metrics','audit:read','admin.system_config'],200)]:
   r=c.post('/tokens',headers=auth,json={'name':'Trace scope '+str(len(permissions)),'expires_in_days':1,'scope':{'server_id':sid,'permissions':permissions}})
   r.raise_for_status();key=r.json();limited={'Authorization':'Bearer '+key['access_token']}
   try:
    assert c.get(url,headers=limited).status_code==expected
    assert c.get('/servers/'+sid+'/conversations',headers=limited).status_code==expected
    assert c.get('/servers/'+other+'/conversations',headers=limited).status_code in (403,404)
    assert c.get('/servers/'+other+'/transactions',headers=limited).status_code in (403,404)
   finally:c.delete('/tokens/'+key['token']['id'],headers=auth).raise_for_status()
  # Real client metadata crosses the MCP SDK boundary, not a tracing header.
  def correlated(meta):
   result=c.post('/servers/'+sid+'/mcp/',headers=headers,json={'jsonrpc':'2.0','id':20,'method':'tools/call','params':{'name':tool['name'],'arguments':{},'_meta':meta}})
   output=message(result);assert not output.get('error') and not output['result'].get('isError')
   result=c.get(url,headers=auth);result.raise_for_status();return result.json()['transactions'][0]
  meta={'openai/session':'conversation-ci-a','openai/subject':'subject-ci-a','password':'SENSITIVE-MARKER'}
  first_grouped=correlated(meta);second_grouped=correlated(meta)
  group=first_grouped['conversation'];assert group and group==second_grouped['conversation']
  assert group['session_id']=='conversation-ci-a' and group['subject_id']=='subject-ci-a' and group['user_id']==expected_user
  assert first_grouped['trace_id']!=second_grouped['trace_id']
  changed_session=correlated({**meta,'openai/session':'conversation-ci-b'})
  changed_subject=correlated({**meta,'openai/subject':'subject-ci-b'})
  assert len({group['id'],changed_session['conversation']['id'],changed_subject['conversation']['id']})==3
  assert correlated({'openai/subject':'subject-ci-a'})['conversation'] is None
  assert correlated({'openai/session':'x'*257})['conversation'] is None
  assert correlated({'openai/session':'bad\nvalue'})['conversation'] is None
  assert correlated({})['conversation'] is None
  listing=c.get('/servers/'+sid+'/conversations',headers=auth,params={'limit':1});listing.raise_for_status();listing=listing.json()
  assert listing['next_cursor']
  next_groups=c.get('/servers/'+sid+'/conversations',headers=auth,params={'limit':1,**listing['next_cursor']}).json()
  assert listing['conversations'][0]['id']!=next_groups['conversations'][0]['id']
  filtered=c.get(url,headers=auth,params={'conversation':group['id']});filtered.raise_for_status();filtered=filtered.json()
  assert filtered['conversation']==group and filtered['total_matching']==2
  assert all(t['conversation']['id']==group['id'] for t in filtered['transactions'])
  assert c.get('/servers/'+other+'/transactions',headers=auth,params={'conversation':group['id']}).status_code==404
  assert c.get('/servers/'+other+'/conversations',headers=auth).json()['conversations']==[]
  assert c.get('/servers/'+sid+'/conversations').status_code in (401,403)
  assert c.get('/servers/'+sid+'/conversations',headers=auth,params={'before_id':group['id']}).status_code==422
  from mcpgateway.edgez_conversations import conversations,client_metadata,attach
  from types import SimpleNamespace
  with SessionLocal() as db:
   rows=db.execute(select(conversations).where(conversations.c.id==group['id'])).mappings().all()
   assert len(rows)==1 and rows[0]['user_id']==expected_user
   from mcpgateway.db import AuditTrail
   audits=db.execute(select(AuditTrail).where(AuditTrail.correlation_id.in_([first_grouped['trace_id'],second_grouped['trace_id']]))).scalars().all()
   assert len(audits)==2 and all(a.user_id=='conversation:'+group['id'] and a.user_email is None and a.context['conversation_id']==group['id'] for a in audits)
   # Equal client IDs cannot merge different authenticated principals or servers.
   token=client_metadata.set({'session':'identity-isolation','subject':'subject-ci-a'})
   try:
    keys=[attach(db,SimpleNamespace(attributes={}),server,user) for server,user in [(sid,'user-one'),(sid,'user-two'),(other,'user-one')]]
    assert len(set(keys))==3
   finally:client_metadata.reset(token);db.rollback()
  assert client_metadata.get() is None
  # ORM persistence guard protects inserts and updates, not only API projection.
  with SessionLocal() as db:
   row=db.get(ObservabilityTrace,tid);row.status_message='SENSITIVE-MARKER';row.attributes={**row.attributes,'arguments':'SENSITIVE-MARKER'}
   row.user_agent='SENSITIVE-MARKER';row.ip_address='SENSITIVE-MARKER'
   span=db.get(ObservabilitySpan,upstream['span_id']);span.attributes={'output':'SENSITIVE-MARKER'};span.status_message='SENSITIVE-MARKER'
   db.add(ObservabilityEvent(span_id=span.span_id,name='SENSITIVE-MARKER',message='SENSITIVE-MARKER',attributes={'password':'SENSITIVE-MARKER'},exception_message='SENSITIVE-MARKER',exception_stacktrace='SENSITIVE-MARKER'))
   db.commit()
  with SessionLocal() as db:
   traces=db.execute(select(ObservabilityTrace)).scalars().all();allspans=db.execute(select(ObservabilitySpan)).scalars().all();events=db.execute(select(ObservabilityEvent)).scalars().all()
   payload=[{column.name:getattr(row,column.name) for column in row.__table__.columns} for row in [*traces,*allspans,*events]]
   groups=db.execute(select(conversations)).mappings().all()
   assert 'SENSITIVE-MARKER' not in json.dumps([*payload,*[dict(row) for row in groups]],default=str)
   assert all(row.user_email is None for row in traces)
   from mcpgateway.db import AuditTrail
   captured=db.execute(select(AuditTrail).where(AuditTrail.correlation_id==tid)).scalars().all()
   assert captured and all(row.user_id==expected_user and row.user_email is None for row in captured)
  c.post('/auth/logout',headers=auth).raise_for_status()
 print('Metadata traces passed: real MCP request -> tool -> REST chain, timings, isolated trace IDs, safe DB inserts/updates, scoped search/detail, pagination and permission denial')
finally:mock.shutdown();mock.server_close()
