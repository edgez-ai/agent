"""Server-scoped execution audit and retained metrics, without request payloads."""
import logging
import math
import os
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Query, Request, Response
from sqlalchemy import and_, or_, select, delete, func
from sqlalchemy.orm import Session

from mcpgateway.db import AuditTrail, SessionLocal, Server, EmailUser, get_db, ObservabilityTrace, ObservabilitySpan
from mcpgateway.middleware.rbac import get_current_user_with_permissions, require_permission
from mcpgateway.services.metrics_query_service import aggregate_metrics_combined

logger = logging.getLogger(__name__)
ACTION = 'edgez_tool_execution'
RETENTION_DAYS = 30


def record_execution(server_id, name, actor, success, cancelled, duration_ms):
    """Append allowlisted metadata; never accept arguments, results or errors."""
    if os.getenv('EDGEZ_EXECUTION_AUDIT_ENABLED', '').lower() != 'true' or not server_id:
        return
    try:
        duration = float(duration_ms)
        if not math.isfinite(duration) or duration < 0:
            duration = None
    except (TypeError, ValueError):
        duration = None
    try:
        with SessionLocal() as db:
            cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
            # Bound cleanup per invocation; preserve unrelated native audit rows.
            expired = select(AuditTrail.id).where(AuditTrail.action.in_([ACTION,'edgez_finance_policy']), AuditTrail.timestamp < cutoff).limit(100)
            db.execute(delete(AuditTrail).where(AuditTrail.id.in_(expired)))
            server = db.get(Server, server_id)
            from mcpgateway.services.observability_service import current_trace_id
            trace_id=current_trace_id.get()
            trace=db.get(ObservabilityTrace,trace_id) if trace_id else None
            if trace and not (trace.attributes or {}).get('edgez.server_id'):
                trace.attributes={**(trace.attributes or {}),'edgez.server_id':server_id}
            account_id=db.execute(select(EmailUser.id).where(or_(EmailUser.id==actor,EmailUser.email==actor))).scalar_one_or_none() if actor else None
            from mcpgateway.edgez_conversations import attach
            user_id=account_id or str(actor or 'unknown')[:255]
            group=attach(db,trace,server_id,user_id)
            context={'duration_ms':duration,'outcome':'cancelled' if cancelled else ('success' if success else 'failed')}
            if group:context['conversation_id']=group
            db.add(AuditTrail(correlation_id=trace_id, action=ACTION, resource_type='server', resource_id=server_id,
                resource_name=str(name)[:500], user_id='conversation:'+group if group else user_id,
                user_email=None, team_id=server.team_id if server else None,
                success=bool(success and not cancelled), data_classification='internal',
                context=context))
            db.commit()
    except Exception:
        # Do not log exceptions that could include SQL bindings or credentials.
        logger.error('Execution audit persistence failed; inspect gateway storage health')


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def audit_row(row, db=None):
    """Explicit projection prevents native changes/context from leaking secrets."""
    context = row.context if row.action == ACTION and isinstance(row.context, dict) else {}
    duration = context.get('duration_ms')
    if isinstance(duration, bool) or not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration < 0:
        duration = None
    outcome = context.get('outcome')
    if outcome not in ('success', 'failed', 'cancelled'):
        outcome = 'success' if row.success else 'failed'
    from mcpgateway.edgez_conversations import find
    conversation=find(db,context.get('conversation_id'),row.resource_id) if db is not None else None
    return {'id':row.id, 'timestamp':utc(row.timestamp), 'action':row.action,
        'tool':row.resource_name if row.action == ACTION else None,
        'actor':conversation['user_id'] if conversation else (row.user_email or row.user_id), 'outcome':outcome, 'duration_ms':duration}


def organization_audit_enabled():
    return os.getenv('EDGEZ_ORGANIZATION_AUDIT_ENABLED', '').lower() == 'true'


def audit_permission(*legacy_permissions):
    def decorate(handler):
        if not organization_audit_enabled():
            for permission in reversed(legacy_permissions):
                handler = require_permission(permission)(handler)
        return require_permission('servers.read')(handler)
    return decorate


def install(app):
    @app.get('/servers/{server_id}/audit-statistics')
    @audit_permission('admin.metrics', 'audit:read')
    async def server_audit_statistics(server_id: str, request: Request, response: Response,
        days: int = Query(7, ge=1, le=30), limit: int = Query(50, ge=1, le=100),
        before: datetime | None = None, before_id: str | None = Query(None, max_length=64),
        db: Session = Depends(get_db),
        user=Depends(get_current_user_with_permissions)):
        response.headers['Cache-Control'] = 'no-store'
        await authorize_server(server_id, request, db, user)
        from mcpgateway.auth_context import get_scoped_resource_access_context
        email, teams = get_scoped_resource_access_context(request, user)
        if bool(before) != bool(before_id):
            raise HTTPException(422, 'Both cursor fields are required')
        if before:
            before = utc(before)
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        filters = [AuditTrail.resource_type == 'server', AuditTrail.resource_id == server_id,
            AuditTrail.timestamp >= cutoff]
        if teams is not None:
            filters.append(or_(AuditTrail.data_classification.is_(None), AuditTrail.data_classification != 'restricted'))
            account_id=db.execute(select(EmailUser.id).where(EmailUser.email==email)).scalar_one_or_none()
            from mcpgateway.edgez_conversations import conversations
            identities=[value for value in (email,account_id) if value]
            own_groups=select(conversations.c.id).where(conversations.c.user_id.in_(identities),conversations.c.server_id==server_id)
            own = and_(AuditTrail.team_id.is_(None), or_(AuditTrail.user_email==email, AuditTrail.user_id.in_(identities),AuditTrail.context['conversation_id'].as_string().in_(own_groups)))
            filters.append(or_(own, AuditTrail.team_id.in_(teams)) if teams else own)
        if before:
            filters.append(or_(AuditTrail.timestamp < before,
                and_(AuditTrail.timestamp == before, AuditTrail.id < before_id)))
        rows = db.execute(select(AuditTrail).where(*filters).order_by(AuditTrail.timestamp.desc(), AuditTrail.id.desc()).limit(limit+1)).scalars().all()
        more = len(rows)>limit
        items = rows[:limit]
        cursor = {'before':utc(items[-1].timestamp), 'before_id':items[-1].id} if more else None
        metrics = aggregate_metrics_combined(db, 'server', entity_id=server_id).to_dict()
        if metrics['last_execution_time']:
            metrics['last_execution_time'] = utc(metrics['last_execution_time'])
        return {'statistics':metrics, 'events':[audit_row(row,db) for row in items], 'next_cursor':cursor,
            'audit_days':days, 'audit_retention_days':RETENTION_DAYS,
            'audit_enabled':os.getenv('EDGEZ_EXECUTION_AUDIT_ENABLED','').lower()=='true',
            'identity_scope':'gateway', 'statistics_scope':'retained_raw_and_hourly_rollups'}

    @app.get('/servers/{server_id}/transactions')
    @audit_permission('admin.metrics', 'audit:read', 'admin.system_config')
    async def transactions(server_id: str, request: Request, response: Response,
        days: int = Query(1,ge=1,le=7), limit: int = Query(50,ge=1,le=100),
        conversation: str | None = Query(None,pattern='^[a-f0-9]{64}$'),
        q: str = Query('',max_length=100), state: str | None = Query(None,pattern='^(ok|error|running|cancelled)$'),
        before: datetime | None = None, before_id: str | None = Query(None,max_length=64),
        db: Session = Depends(get_db), user=Depends(get_current_user_with_permissions)):
        response.headers['Cache-Control']='no-store'
        await authorize_server(server_id,request,db,user)
        if bool(before)!=bool(before_id):raise HTTPException(422,'Both cursor fields are required')
        filters=[ObservabilityTrace.attributes['edgez.server_id'].as_string()==server_id,
            ObservabilityTrace.start_time >= datetime.now(timezone.utc)-timedelta(days=days)]
        from mcpgateway.edgez_conversations import find,dto
        group=find(db,conversation,server_id)
        if conversation and not group:raise HTTPException(404,'Conversation not found')
        if conversation:filters.append(ObservabilityTrace.attributes['edgez.conversation_id'].as_string()==conversation)
        failed=select(ObservabilitySpan.span_id).where(ObservabilitySpan.trace_id==ObservabilityTrace.trace_id,ObservabilitySpan.status=='error').exists()
        error=or_(ObservabilityTrace.status=='error',failed)
        active=select(ObservabilitySpan.span_id).where(ObservabilitySpan.trace_id==ObservabilityTrace.trace_id,ObservabilitySpan.end_time.is_(None)).exists()
        running=or_(ObservabilityTrace.end_time.is_(None),active)
        cancelled=select(AuditTrail.id).where(AuditTrail.correlation_id==ObservabilityTrace.trace_id,AuditTrail.action==ACTION,AuditTrail.context['outcome'].as_string()=='cancelled').exists()
        if state=='cancelled':filters.append(cancelled)
        if state=='error':filters.extend([error,~cancelled])
        if state=='ok':filters.extend([~error,~running,~cancelled])
        if state=='running':filters.extend([~error,running,~cancelled])
        if q:
            matching=select(ObservabilitySpan.trace_id).where(ObservabilitySpan.resource_type=='tool',ObservabilitySpan.resource_name.contains(q,autoescape=True))
            filters.append(or_(ObservabilityTrace.trace_id.contains(q,autoescape=True),ObservabilityTrace.trace_id.in_(matching)))
        total_filters=list(filters)
        if before:
            filters.append(or_(ObservabilityTrace.start_time<utc(before),and_(ObservabilityTrace.start_time==utc(before),ObservabilityTrace.trace_id<before_id)))
        total=db.execute(select(func.count()).select_from(ObservabilityTrace).where(*total_filters)).scalar_one()
        rows=db.execute(select(ObservabilityTrace).where(*filters).order_by(ObservabilityTrace.start_time.desc(),ObservabilityTrace.trace_id.desc()).limit(limit+1)).scalars().all()
        page=rows[:limit]
        items=[trace_dto(db,row) for row in page]
        cursor={'before':utc(page[-1].start_time),'before_id':page[-1].trace_id} if len(rows)>limit else None
        return {'transactions':items,'next_cursor':cursor,'total_matching':total,'retention_days':7,'capture':'gateway_metadata_only','conversation':dto(group) if group else None,
            'statistics':aggregate_metrics_combined(db,'server',entity_id=server_id).to_dict()}

    @app.get('/servers/{server_id}/conversations')
    @audit_permission('admin.metrics', 'audit:read', 'admin.system_config')
    async def conversation_list(server_id: str, request: Request, response: Response,
        days: int = Query(1,ge=1,le=7), limit: int = Query(50,ge=1,le=100),
        before: datetime | None = None, before_id: str | None = Query(None,pattern='^[a-f0-9]{64}$'),
        db: Session = Depends(get_db),user=Depends(get_current_user_with_permissions)):
        response.headers['Cache-Control']='no-store'
        await authorize_server(server_id,request,db,user)
        if bool(before)!=bool(before_id):raise HTTPException(422,'Both cursor fields are required')
        from mcpgateway.edgez_conversations import conversations,dto
        grouped=select(ObservabilityTrace.attributes['edgez.conversation_id'].as_string().label('id'),
            func.count().label('requests'),func.max(ObservabilityTrace.start_time).label('last_request')).where(
            ObservabilityTrace.attributes['edgez.server_id'].as_string()==server_id,
            ObservabilityTrace.start_time>=datetime.now(timezone.utc)-timedelta(days=days)).group_by(
            ObservabilityTrace.attributes['edgez.conversation_id'].as_string()).subquery()
        statement=select(conversations,grouped.c.requests,grouped.c.last_request).join(grouped,grouped.c.id==conversations.c.id).where(conversations.c.server_id==server_id)
        if before:
            statement=statement.where(or_(grouped.c.last_request<utc(before),and_(grouped.c.last_request==utc(before),conversations.c.id<before_id)))
        rows=db.execute(statement.order_by(grouped.c.last_request.desc(),conversations.c.id.desc()).limit(limit+1)).mappings().all()
        page=rows[:limit]
        cursor={'before':utc(page[-1]['last_request']),'before_id':page[-1]['id']} if len(rows)>limit else None
        return {'conversations':[{**dto(row),'requests':row['requests'],'last_request':utc(row['last_request'])} for row in page],
            'next_cursor':cursor,'retention_days':7}

    @app.get('/servers/{server_id}/transactions/{trace_id}')
    @audit_permission('admin.metrics', 'audit:read', 'admin.system_config')
    async def transaction(server_id: str, trace_id: str, request: Request, response: Response,
        db: Session = Depends(get_db),user=Depends(get_current_user_with_permissions)):
        response.headers['Cache-Control']='no-store'
        await authorize_server(server_id,request,db,user)
        trace=db.execute(select(ObservabilityTrace).where(ObservabilityTrace.trace_id==trace_id,
            ObservabilityTrace.attributes['edgez.server_id'].as_string()==server_id,
            ObservabilityTrace.start_time>=datetime.now(timezone.utc)-timedelta(days=7))).scalar_one_or_none()
        if not trace:raise HTTPException(404,'Transaction not found')
        spans=db.execute(select(ObservabilitySpan).where(ObservabilitySpan.trace_id==trace_id).order_by(ObservabilitySpan.start_time,ObservabilitySpan.span_id).limit(501)).scalars().all()
        return {'transaction':trace_dto(db,trace),'spans':[span_dto(s) for s in spans[:500]],'truncated':len(spans)>500,
            'scope':'ContextForge request, tool and upstream client spans; cloud, Agent and ERP internals are outside this capture'}


async def authorize_server(server_id,request,db,user):
    from mcpgateway.main import server_service, _enforce_scoped_resource_access
    from mcpgateway.auth_context import get_scoped_resource_access_context
    from mcpgateway.services.server_service import ServerNotFoundError
    email,teams=get_scoped_resource_access_context(request,user)
    if organization_audit_enabled():
        # A team-scoped credential is mandatory. Upstream visibility also permits
        # reading public servers, so check the server's actual owning team here.
        server = db.get(Server, server_id)
        if not teams or len(teams) != 1 or server is None or server.team_id != teams[0] or server.visibility not in ('team', 'public'):
            raise HTTPException(404, 'Server not found')
    try:await server_service.get_server(db,server_id,user_email=email,token_teams=teams)
    except ServerNotFoundError:raise HTTPException(404,'Server not found')
    _enforce_scoped_resource_access(request,db,user,'/servers/'+server_id)


def trace_dto(db,row):
    spans=db.execute(select(ObservabilitySpan).where(ObservabilitySpan.trace_id==row.trace_id).order_by(ObservabilitySpan.start_time).limit(501)).scalars().all()
    ends=[utc(span.end_time) for span in spans if span.end_time]
    if row.end_time:ends.append(utc(row.end_time))
    chain_end=max(ends) if ends else None
    duration=max(0,(chain_end-utc(row.start_time)).total_seconds()*1000) if chain_end else None
    running=not row.end_time or any(not span.end_time for span in spans)
    error=row.status=='error' or db.execute(select(ObservabilitySpan.span_id).where(ObservabilitySpan.trace_id==row.trace_id,ObservabilitySpan.status=='error').limit(1)).first() is not None
    cancelled=db.execute(select(AuditTrail.id).where(AuditTrail.correlation_id==row.trace_id,AuditTrail.action==ACTION,AuditTrail.context['outcome'].as_string()=='cancelled').limit(1)).first() is not None
    actor=db.execute(select(AuditTrail.user_id).where(AuditTrail.correlation_id==row.trace_id,AuditTrail.action==ACTION).order_by(AuditTrail.timestamp.desc()).limit(1)).scalar_one_or_none()
    from mcpgateway.edgez_conversations import find,dto
    group=find(db,(row.attributes or {}).get('edgez.conversation_id'),(row.attributes or {}).get('edgez.server_id'))
    identity=group['user_id'] if group else (actor or row.user_email)
    account_id=db.execute(select(EmailUser.id).where(or_(EmailUser.id==identity,EmailUser.email==identity))).scalar_one_or_none() if identity and not group else None
    user_id=group['user_id'] if group else (account_id or identity)
    return {'trace_id':row.trace_id,'name':row.name,'start_time':utc(row.start_time),
        'end_time':chain_end,'duration_ms':duration,'http_duration_ms':row.duration_ms,
        'state':'cancelled' if cancelled else ('error' if error else ('running' if running else 'ok')),
        'http_method':row.http_method,'http_status':row.http_status_code,'user_id':user_id,'conversation':dto(group) if group else None,
        'policy_events':policy_events(db,row.trace_id),
        'tools':sorted({span.resource_name for span in spans if span.resource_type=='tool' and span.resource_name})}


def span_dto(row):
    return {'span_id':row.span_id,'parent_span_id':row.parent_span_id,'name':row.name,
        'kind':row.kind,'service':'ERP / REST upstream' if row.name=='upstream.request' else 'ContextForge',
        'start_time':utc(row.start_time),'end_time':utc(row.end_time) if row.end_time else None,
        'duration_ms':row.duration_ms,'state':row.status,'tool':row.resource_name if row.resource_type=='tool' else None}


def policy_events(db,trace_id):
    rows=db.execute(select(AuditTrail).where(AuditTrail.correlation_id==trace_id,AuditTrail.action=='edgez_finance_policy').order_by(AuditTrail.timestamp).limit(20)).scalars().all()
    return [{'time':utc(row.timestamp),**{key:value for key,value in (row.context or {}).items() if key in {'policy_version','stage','decision','rule_id','mask_counts','model','model_digest','model_checked','duration_ms','config_revision','model_mode','model_category','sample_truncated','would_reject'}}} for row in rows]
