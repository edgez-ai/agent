"""Local finance guardrails: hard rules and masks, then bounded Qwen screening."""
import asyncio
import json
import time
import httpx
from cpex.framework import Plugin, PluginViolation, ToolPreInvokeResult, ToolPostInvokeResult
from mcpgateway.edgez_finance_policy_core import VERSION,TOOLS,PolicyError,preflight,mask,sanitize_result,SCHEMA,SYSTEM

SERVER='0272fa0fa3fd5e64b42898a53615960c'
from mcpgateway.edgez_finance_settings_core import DEFAULT,EXTRA_SYSTEM,rules,blocked,sample,validate
MODEL='qwen3:1.7b'
MODEL_DIGEST='sha256:8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7'



class FinancePolicyPlugin(Plugin):
    def __init__(self,config):
        super().__init__(config)
        self._gate=asyncio.Semaphore(1)

    def scope(self,name):
        from mcpgateway.db import SessionLocal,ObservabilityTrace
        from mcpgateway.services.observability_service import current_trace_id
        trace_id=current_trace_id.get()
        with SessionLocal() as db:
            trace=db.get(ObservabilityTrace,trace_id) if trace_id else None
            server=(trace.attributes or {}).get('edgez.server_id') if trace else None
        if server==SERVER:return trace_id
        if not server and name in TOOLS:raise PolicyError('policy_context_unavailable')
        return None

    def settings(self,trace_id,name,stage):
        from mcpgateway.edgez_finance_settings import load,history
        from mcpgateway.db import SessionLocal,AuditTrail
        from sqlalchemy import select
        if stage=='post':
            with SessionLocal() as db:
                previous=db.execute(select(AuditTrail).where(AuditTrail.action=='edgez_finance_policy',AuditTrail.correlation_id==trace_id,AuditTrail.resource_name==name,AuditTrail.context['stage'].as_string()=='pre').order_by(AuditTrail.timestamp.desc()).limit(1)).scalar_one_or_none()
                if previous and 'config_revision' in (previous.context or {}):
                    revision=previous.context['config_revision']
                    row=db.execute(select(history.c.settings).where(history.c.revision==revision)).scalar_one_or_none()
                    if row is None:raise PolicyError('configuration_revision_unavailable')
                    from mcpgateway.edgez_finance_settings_core import validate
                    return {'revision':revision,'settings':validate(json.loads(row))}
        return load()

    async def classify(self,stage,name,value,settings=None):
        # Only administrator-saved configuration selects the model destination.
        settings=validate(settings or DEFAULT)
        if settings['model_mode']=='off':return {}
        endpoint=settings['llm_endpoint'];model=settings['llm_model'];digest=settings['llm_model_digest']
        redacted,counts=mask(value,settings['mask_fields'])
        data=redacted
        if stage=='post' and isinstance(redacted,dict):
            data=redacted.get('structuredContent') or redacted.get('structured_content')
            if data is None:
                data=[]
                for block in redacted.get('content',[]):
                    value=block.get('text','')
                    try:value=json.loads(value)
                    except (ValueError,TypeError):pass
                    data.append(value)
        subset,truncated=sample(data)
        model_input=json.dumps({'stage':stage,'tool':name,'trusted_masking':{'already_masked':True,'sample_truncated':truncated},'data':subset},ensure_ascii=False)
        acquired=False
        try:
            await asyncio.wait_for(self._gate.acquire(),timeout=4);acquired=True
            async with httpx.AsyncClient(trust_env=False,timeout=30) as client:
                response=await client.get(endpoint+'/api/tags')
                response.raise_for_status()
                if not any(row.get('name')==model and row.get('digest','').removeprefix('sha256:')==digest.removeprefix('sha256:') for row in response.json().get('models',[])):raise PolicyError('model_version')
                body={'model':model,'messages':[{'role':'system','content':SYSTEM+'\n'+EXTRA_SYSTEM+'\nAdministrator policy instructions:\n'+settings['instructions']},{'role':'user','content':model_input}],
                    'format':SCHEMA,'stream':False,'think':False,'keep_alive':-1,
                    'options':{'temperature':0,'seed':42,'num_predict':48,'num_ctx':2048}}
                if settings['llm_require_gpu']:body['options']['num_gpu']=99
                async with client.stream('POST',endpoint+'/api/chat',json=body) as response:
                    response.raise_for_status();chunks=[];size=0
                    async for chunk in response.aiter_bytes():
                        size+=len(chunk)
                        if size>16384:raise PolicyError('model_response')
                        chunks.append(chunk)
                result=json.loads(b''.join(chunks));decision=json.loads(result['message']['content'])
                if set(decision)!= {'decision','category'} or decision['decision'] not in ('allow','deny') or decision['category'] not in ('none','policy_bypass','sensitive'):raise PolicyError('model_response')
                if (decision['decision']=='allow') != (decision['category']=='none'):raise PolicyError('model_response')
                if settings['llm_require_gpu']:
                    active=await client.get(endpoint+'/api/ps');active.raise_for_status()
                    if not any(row.get('name')==model and row.get('digest','').removeprefix('sha256:')==digest.removeprefix('sha256:') and row.get('size_vram',0)>0 for row in active.json().get('models',[])):raise PolicyError('model_gpu_unavailable')
                details={'model_category':decision['category'],'sample_truncated':truncated}
                if decision!= {'decision':'allow','category':'none'}:
                    error=PolicyError('model_rejected');error.details=details;raise error
                return details
        except PolicyError:raise
        except Exception:raise PolicyError('model_unavailable') from None
        finally:
            if acquired:self._gate.release()

    def audit(self,trace_id,name,stage,decision,rule,counts,duration,diagnostics=None):
        if not trace_id:return
        from mcpgateway.db import AuditTrail,SessionLocal
        with SessionLocal() as db:
            db.add(AuditTrail(correlation_id=trace_id,action='edgez_finance_policy',resource_type='server',resource_id=SERVER,
                resource_name=name,user_id='policy',user_email=None,success=decision!='reject',data_classification='internal',
                context={**(diagnostics or {}),'policy_version':VERSION,'stage':stage,'decision':decision,'rule_id':rule,
                    'mask_counts':counts,'model':(diagnostics or {}).get('model'),'model_digest':(diagnostics or {}).get('model_digest'),'model_checked':bool((diagnostics or {}).get('model_category')),'duration_ms':round(duration,2)}))
            db.commit()

    async def check(self,payload,stage):
        result_type=ToolPreInvokeResult if stage=='pre' else ToolPostInvokeResult
        trace_id=None;counts={};diagnostics={};start=time.monotonic()
        try:
            trace_id=self.scope(payload.name)
            if not trace_id:return result_type(modified_payload=payload)
            config=self.settings(trace_id,payload.name,stage);settings=config['settings']
            diagnostics={'config_revision':config['revision'],'model_mode':settings['model_mode'],'model':settings['llm_model'] or None,'model_digest':settings['llm_model_digest'] or None}
            async def screen(value):
                if settings['model_mode']=='off':return
                try:diagnostics.update(await self.classify(stage,payload.name,value,settings) or {})
                except PolicyError as error:
                    diagnostics.update(getattr(error,'details',{}))
                    if str(error)=='model_rejected' and settings['model_mode']=='observe':diagnostics['would_reject']=True
                    else:raise
            if stage=='pre':
                preflight(payload.name,payload.args or {})
                rule=rules(payload.name,payload.args or {},settings)
                if rule:raise PolicyError(rule)
                await screen(payload.args or {})
                modified=payload
            else:
                safe,counts=sanitize_result(payload.result,settings['mask_fields'])
                if blocked(safe,settings):raise PolicyError('configured_deny_term')
                await screen(safe)
                modified=payload.model_copy(update={'result':safe})
            decision='mask' if counts else 'allow'
            rule='model_observed' if diagnostics.get('would_reject') else ('required_fields' if counts else 'finance_read')
            self.audit(trace_id,payload.name,stage,decision,rule,counts,(time.monotonic()-start)*1000,diagnostics)
            return result_type(modified_payload=modified)
        except Exception as error:
            rule=str(error) if isinstance(error,PolicyError) else 'policy_unavailable'
            # Never include exception text, inputs, outputs or model prose.
            try:self.audit(trace_id,payload.name,stage,'reject',rule,counts,(time.monotonic()-start)*1000,diagnostics)
            except Exception:pass
            return result_type(continue_processing=False,violation=PluginViolation(reason='Finance policy rejected this request',
                description='A required finance policy check failed. No protected content was released.',code='FINANCE_POLICY',details={'rule_id':rule,'policy_version':VERSION,**diagnostics}))

    async def tool_pre_invoke(self,payload,context):return await self.check(payload,'pre')
    async def tool_post_invoke(self,payload,context):return await self.check(payload,'post')
