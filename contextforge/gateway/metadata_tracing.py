"""Local metadata-only request tracing. No request/result/error payloads at rest."""
import logging
import os
import re
from urllib.parse import urlsplit
from sqlalchemy import event
from mcpgateway.db import ObservabilityTrace, ObservabilitySpan, ObservabilityEvent, ObservabilityMetric

logger=logging.getLogger(__name__)
SAFE_ID=re.compile(r'^[A-Za-z0-9_-]{1,64}$')
ROUTE=re.compile(r'^/servers/([A-Za-z0-9_-]{1,64})/(mcp|sse|message)/?$')
NUMERIC={'arguments_count','http.status_code','response_time_ms','http.response_size'}


def scrub(_mapper, _connection, row):
    attrs=row.attributes if isinstance(row.attributes,dict) else {}
    if isinstance(row,ObservabilityTrace):
        path=urlsplit(row.http_url or '').path
        prefix=os.getenv('APP_ROOT_PATH','').rstrip('/')
        if prefix and path.startswith(prefix+'/'):path=path[len(prefix):]
        match=ROUTE.fullmatch(path)
        sid=match.group(1) if match else attrs.get('edgez.server_id')
        sid=sid if isinstance(sid,str) and SAFE_ID.fullmatch(sid) else None
        row.attributes={'edgez.server_id':sid} if sid else {}
        group=attrs.get('edgez.conversation_id')
        if isinstance(group,str) and re.fullmatch(r'[a-f0-9]{64}',group):row.attributes['edgez.conversation_id']=group
        row.resource_attributes={'service.name':'contextforge'}
        row.http_url='/servers/'+sid+'/mcp' if sid else None
        row.http_method=row.http_method if row.http_method in ('GET','POST','DELETE','HEAD','OPTIONS') else None
        row.name=(row.http_method or 'MCP')+' virtual-server request'
        row.status_message=None;row.user_agent=None;row.ip_address=None;row.user_email=None
    elif isinstance(row,ObservabilitySpan):
        row.attributes={k:v for k,v in attrs.items() if k in NUMERIC and isinstance(v,(int,float)) and not isinstance(v,bool)}
        row.name=row.name if row.name in ('http.request','tool.invoke','upstream.request') else 'internal.operation'
        row.resource_name=row.resource_name[:255] if row.resource_type=='tool' and row.resource_name else ('ERP / REST upstream' if row.name=='upstream.request' else None)
        row.status_message=None
    elif isinstance(row,ObservabilityEvent):
        row.name='event';row.attributes={};row.message=None
        row.exception_type=None;row.exception_message=None;row.exception_stacktrace=None
    else:
        row.attributes={};row.name='request.metric';row.unit=None


class IsolatedTraceContext:
    """An untrusted supplied trace ID cannot merge different server requests."""
    def __init__(self,app):self.app=app
    async def __call__(self,scope,receive,send):
        if scope['type']=='http':
            scope={**scope,'headers':[(k,v) for k,v in scope.get('headers',[]) if k.lower() not in (b'traceparent',b'tracestate',b'baggage')]}
        await self.app(scope,receive,send)


def install(app):
    from mcpgateway.edgez_conversations import install as install_conversations
    install_conversations()
    for model in (ObservabilityTrace,ObservabilitySpan,ObservabilityEvent,ObservabilityMetric):
        for action in ('before_insert','before_update'):
            if not event.contains(model,action,scrub):event.listen(model,action,scrub)
    app.add_middleware(IsolatedTraceContext)


def start_upstream(parent_span_id):
    try:
        from mcpgateway.services.observability_service import current_trace_id, ObservabilityService
        tid=current_trace_id.get()
        if tid:return ObservabilityService().start_span(trace_id=tid,parent_span_id=parent_span_id,name='upstream.request',kind='client')
    except Exception:logger.error('Metadata upstream span could not be started')
    return None


def end_upstream(span_id,status_code):
    if not span_id:return
    try:
        from mcpgateway.services.observability_service import ObservabilityService
        status='ok' if isinstance(status_code,int) and 200<=status_code<400 else 'error'
        ObservabilityService().end_span(span_id,status=status,attributes={'http.status_code':status_code} if status_code else {})
    except Exception:logger.error('Metadata upstream span could not be completed')


def mcp_trace_context(function):
    """Restore the trusted ASGI trace across the MCP SDK's task boundary."""
    from functools import wraps
    @wraps(function)
    async def wrapped(*args,**kwargs):
        from mcpgateway.services.observability_service import current_trace_id,current_span_id
        from mcpgateway.transports.streamablehttp_transport import mcp_app
        tokens=[]
        try:
            request=mcp_app.request_context.request
            state=getattr(request,'scope',{}).get('state',{}) if request else {}
            if state.get('trace_id'):
                tokens=[(current_trace_id,current_trace_id.set(state['trace_id'])),
                    (current_span_id,current_span_id.set(state.get('span_id')))]
        except (LookupError,AttributeError):pass
        try:return await function(*args,**kwargs)
        finally:
            for variable,token in reversed(tokens):variable.reset(token)
    return wrapped
