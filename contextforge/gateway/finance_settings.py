"""Protected, versioned finance settings persisted beside the native gateway DB."""
from datetime import datetime,timezone
import copy,json
from sqlalchemy import MetaData,Table,Column,String,Integer,Text,select,insert,update,delete
from sqlalchemy.exc import IntegrityError
from fastapi import Depends,HTTPException,Request,Response
from mcpgateway.db import SessionLocal,get_db,AuditTrail,EmailUser
from mcpgateway.middleware.rbac import get_current_user_with_permissions,require_permission
from mcpgateway.edgez_finance_settings_core import DEFAULT,validate,SettingsError

SERVER='0272fa0fa3fd5e64b42898a53615960c'
metadata=MetaData()
head=Table('edgez_finance_policy_settings',metadata,Column('server_id',String(64),primary_key=True),Column('revision',Integer,nullable=False),Column('settings',Text,nullable=False))
history=Table('edgez_finance_policy_revisions',metadata,Column('revision',Integer,primary_key=True),Column('settings',Text,nullable=False),Column('created_at',String(40),nullable=False))

def load(db=None):
    if db is None:
        with SessionLocal() as session:return load(session)
    row=db.execute(select(head).where(head.c.server_id==SERVER)).mappings().one()
    return {'revision':row['revision'],'settings':validate(json.loads(row['settings']))}

def snapshot():return load()

def save(db,expected,value,actor):
    value=validate(value)
    if type(expected)!=int or expected<0:raise SettingsError('Invalid configuration revision')
    serialized=json.dumps(value,ensure_ascii=False,sort_keys=True)
    result=db.execute(update(head).where(head.c.server_id==SERVER,head.c.revision==expected).values(revision=expected+1,settings=serialized))
    if result.rowcount!=1:db.rollback();raise HTTPException(409,'Configuration changed; reload before saving')
    db.execute(insert(history).values(revision=expected+1,settings=serialized,created_at=datetime.now(timezone.utc).isoformat()))
    db.execute(delete(history).where(history.c.revision<expected-28))
    db.add(AuditTrail(action='edgez_finance_policy_config',resource_type='server',resource_id=SERVER,user_id=str(actor),user_email=None,success=True,data_classification='restricted',context={'revision':expected+1,'model_mode':value['model_mode']}))
    db.commit()
    return {'revision':expected+1,'settings':value}

def install(app):
    from mcpgateway.db import engine
    metadata.create_all(engine)
    with SessionLocal() as db:
        if not db.execute(select(head.c.server_id).where(head.c.server_id==SERVER)).first():
            try:db.execute(insert(head).values(server_id=SERVER,revision=0,settings=json.dumps(DEFAULT)));db.commit()
            except IntegrityError:db.rollback()
        # Pin the actual baseline, including legacy revision-zero defaults, so
        # an in-flight post hook cannot silently use a different model mode.
        baseline=load(db)
        if baseline['revision']==0 and not db.execute(select(history.c.revision).where(history.c.revision==0)).first():
            try:
                db.execute(insert(history).values(revision=0,settings=json.dumps(baseline['settings']),created_at=datetime.now(timezone.utc).isoformat()));db.commit()
            except IntegrityError:db.rollback()
    async def authorize(server_id,request,db,user):
        from mcpgateway.edgez_audit import authorize_server
        if server_id!=SERVER:raise HTTPException(404,'Finance policy not found')
        await authorize_server(server_id,request,db,user)
    @app.get('/servers/{server_id}/finance-policy')
    @require_permission('servers.read')
    @require_permission('admin.system_config')
    async def get_policy(server_id:str,request:Request,response:Response,db=Depends(get_db),user=Depends(get_current_user_with_permissions)):
        await authorize(server_id,request,db,user);response.headers['Cache-Control']='no-store'
        revisions=db.execute(select(history).where(history.c.revision>0).order_by(history.c.revision.desc()).limit(30)).mappings().all()
        from mcpgateway.edgez_finance_policy_core import SYSTEM
        from mcpgateway.edgez_finance_settings_core import EXTRA_SYSTEM
        return {**load(db),'base_prompt':SYSTEM+'\n'+EXTRA_SYSTEM,'defaults':copy.deepcopy(DEFAULT),'history':[dict(row)|{'settings':validate(json.loads(row['settings']))} for row in revisions]}
    @app.put('/servers/{server_id}/finance-policy')
    @require_permission('servers.read')
    @require_permission('admin.system_config')
    async def put_policy(server_id:str,request:Request,response:Response,db=Depends(get_db),user=Depends(get_current_user_with_permissions)):
        await authorize(server_id,request,db,user);response.headers['Cache-Control']='no-store'
        raw=bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw)>8192:raise HTTPException(413,'Policy request too large')
        try:
            body=json.loads(raw)
            if not isinstance(body,dict) or set(body)!={'expected_revision','settings'}:raise SettingsError('Invalid update')
            actor=user.get('id') or db.execute(select(EmailUser.id).where(EmailUser.email==user.get('email'))).scalar_one_or_none() or 'administrator'
            return save(db,body['expected_revision'],body['settings'],actor)
        except (SettingsError,ValueError,TypeError):db.rollback();raise HTTPException(422,'Invalid finance policy configuration') from None
