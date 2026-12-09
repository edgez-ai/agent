"""Bounded client correlation metadata, never an authorization source."""
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from functools import wraps
import hashlib
import json
import re

from sqlalchemy import Column, DateTime, MetaData, String, Table, delete, insert, select, update
from sqlalchemy.exc import IntegrityError

metadata = MetaData()
conversations = Table('edgez_conversations', metadata,
    Column('id', String(64), primary_key=True),
    Column('server_id', String(64), nullable=False, index=True),
    Column('user_id', String(255), nullable=False),
    Column('client_session', String(256), nullable=False),
    Column('client_subject', String(256), nullable=True),
    Column('last_seen', DateTime(timezone=True), nullable=False, index=True))
client_metadata = ContextVar('edgez_client_metadata', default=None)


def opaque_id(value):
    return value if isinstance(value, str) and re.fullmatch(r'[!-~]{1,256}', value) else None


def capture_client_metadata(function):
    @wraps(function)
    async def wrapped(ctx, params):
        meta = getattr(params, 'meta', None)
        meta = meta.model_dump(by_alias=True) if hasattr(meta, 'model_dump') else meta
        meta = meta if isinstance(meta, dict) else {}
        value = {'session': opaque_id(meta.get('openai/session')),
            'subject': opaque_id(meta.get('openai/subject'))}
        token = client_metadata.set(value)
        try:
            return await function(ctx, params)
        finally:
            client_metadata.reset(token)
    return wrapped


def install():
    from mcpgateway.db import engine
    # One gateway worker in this deployment. Additive, rerunnable schema only.
    metadata.create_all(engine)


def attach(db, trace, server_id, user_id):
    value = client_metadata.get() or {}
    if not trace or not user_id or not value.get('session'):
        return None
    # Equal client IDs cannot merge different servers, authenticated principals
    # or client subjects. A client ID never selects another user's conversation.
    identity = [server_id, user_id, value['session'], value.get('subject')]
    key = hashlib.sha256(json.dumps(identity, separators=(',', ':')).encode()).hexdigest()
    now = datetime.now(timezone.utc)
    expired = select(conversations.c.id).where(conversations.c.last_seen < now-timedelta(days=30)).limit(100)
    db.execute(delete(conversations).where(conversations.c.id.in_(expired)))
    found = db.execute(select(conversations.c.id).where(conversations.c.id==key)).first()
    if not found:
        try:
            with db.begin_nested():
                db.execute(insert(conversations).values(id=key,server_id=server_id,user_id=user_id,
                    client_session=value['session'],client_subject=value.get('subject'),last_seen=now))
        except IntegrityError:
            # A concurrent call created this same identity-scoped conversation.
            pass
    db.execute(update(conversations).where(conversations.c.id==key).values(last_seen=now))
    trace.attributes={**(trace.attributes or {}),'edgez.conversation_id':key}
    return key


def find(db, key, server_id=None):
    filters=[conversations.c.id==key,conversations.c.last_seen>=datetime.now(timezone.utc)-timedelta(days=30)]
    if server_id:filters.append(conversations.c.server_id==server_id)
    return db.execute(select(conversations).where(*filters)).mappings().first() if key else None


def dto(row):
    return {'id':row['id'],'user_id':row['user_id'],
        'session_id':row['client_session'],'subject_id':row['client_subject'],
        'source':'client_supplied_openai_metadata'}
