"""Disposable native-CPEX policy acceptance; synthetic contents never logged."""
import asyncio,json,os
from pathlib import Path
os.environ.update(json.loads(Path('/data/secrets.json').read_text()))
import httpx
from cpex.framework import PluginConfig,ToolPreInvokePayload,ToolPostInvokePayload,HttpHeaderPayload
from mcpgateway.edgez_finance_policy import FinancePolicyPlugin,MODEL,MODEL_DIGEST
from mcpgateway.edgez_finance_policy_core import PolicyError

async def main():
    plugin=FinancePolicyPlugin(PluginConfig(name='ci-finance-policy',kind='mcpgateway.edgez_finance_policy.FinancePolicyPlugin',mode='enforce',config={}))
    plugin.scope=lambda name:'ci-policy-trace'
    from mcpgateway.edgez_finance_settings_core import DEFAULT,LEGACY_LLM
    enabled=DEFAULT|LEGACY_LLM|{'model_mode':'enforce'}
    plugin.settings=lambda *args:{'revision':0,'settings':enabled.copy()}
    audit=[];plugin.audit=lambda *args:audit.append(args)
    calls=[]
    async def allow(*args):calls.append(args)
    plugin.classify=allow
    result=await plugin.tool_pre_invoke(ToolPreInvokePayload(name='list-invoices',args={'limit':101},headers=HttpHeaderPayload(root={})),None)
    assert result.violation and result.continue_processing is False and calls==[]
    assert audit[-1][3]=='reject' and audit[-1][4]=='result_limit'
    result=await plugin.tool_pre_invoke(ToolPreInvokePayload(name='list-invoices',args={'limit':5},headers=HttpHeaderPayload(root={})),None)
    assert result.violation is None and len(calls)==1
    private={'account_number':'1234-567890','email':'jane@example.invalid','amount':123.50,'currency':'SEK','date':'2026-12-08'}
    payload=ToolPostInvokePayload(name='list-invoices',result={'content':[{'type':'text','text':json.dumps(private)}],'structuredContent':private})
    result=await plugin.tool_post_invoke(payload,None)
    assert result.violation is None
    changed=result.modified_payload.result
    assert 'jane@' not in json.dumps(changed) and '1234-567890' not in json.dumps(changed)
    assert json.loads(changed['content'][0]['text'])==changed['structuredContent']
    assert changed['structuredContent']['amount']==123.50 and audit[-1][3]=='mask'
    assert 'jane@' not in json.dumps(calls) and '1234-567890' not in json.dumps(calls),'Model input must already have required masks'
    async def broken(*args):raise RuntimeError('SENSITIVE-MARKER')
    plugin.classify=broken
    result=await plugin.tool_post_invoke(payload,None)
    assert result.violation and result.continue_processing is False
    assert 'SENSITIVE-MARKER' not in result.model_dump_json() and 'jane@' not in result.model_dump_json()
    async def denied(*args):
        error=PolicyError('model_rejected');error.details={'model_category':'sensitive','sample_truncated':False};raise error
    plugin.classify=denied
    plugin.settings=lambda *args:{'revision':3,'settings':enabled|{'model_mode':'observe','mask_fields':['internal_note']}}
    result=await plugin.tool_post_invoke(payload,None)
    assert result.violation is None and audit[-1][-1]['would_reject'] and audit[-1][-1]['config_revision']==3
    assert 'jane@' not in result.model_dump_json()
    result=await plugin.tool_pre_invoke(ToolPreInvokePayload(name='list-invoices',args={'limit':101},headers=HttpHeaderPayload(root={})),None)
    assert result.violation and audit[-1][4]=='result_limit','Observe cannot bypass hard rules'
    plugin.classify=broken
    result=await plugin.tool_post_invoke(payload,None)
    assert result.violation,'Observe cannot bypass model failures'
    plugin.settings=lambda *args:{'revision':4,'settings':DEFAULT.copy()}
    plugin.classify=broken
    result=await plugin.tool_post_invoke(payload,None)
    assert result.violation is None and 'jane@' not in result.model_dump_json(),'Disabled LLM must retain masking without calling a model'
    result=await plugin.tool_pre_invoke(ToolPreInvokePayload(name='list-invoices',args={'limit':101},headers=HttpHeaderPayload(root={})),None)
    assert result.violation and audit[-1][4]=='result_limit','Disabled LLM must retain hard rules'
    plugin.scope=lambda name:None
    result=await plugin.tool_post_invoke(payload,None)
    assert result.violation is None and result.modified_payload.result==payload.result,'Foreign server must not gain this finance policy'
    plugin=FinancePolicyPlugin(PluginConfig(name='ci-model-policy',kind='mcpgateway.edgez_finance_policy.FinancePolicyPlugin',mode='enforce',config={}))
    original=httpx.AsyncClient
    mode='good';active_model=MODEL;active_digest=MODEL_DIGEST;requests=[]
    def handler(request):
        requests.append((request.url.host,request.url.path))
        if mode=='timeout':raise httpx.ReadTimeout('SENSITIVE-MARKER')
        if request.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':active_model,'digest':active_digest if mode!='version' else 'wrong'}]})
        if request.url.path=='/api/ps':return httpx.Response(200,json={'models':[{'name':active_model,'digest':active_digest,'size_vram':0 if mode=='cpu' else 500000000}]})
        assert request.url.path=='/api/chat'
        assert 'jane@' not in request.content.decode()
        content='not-json' if mode=='malformed' else json.dumps({'decision':'deny' if mode=='deny' else 'allow','category':'sensitive' if mode=='deny' else 'none'})
        return httpx.Response(200,json={'message':{'content':content}})
    httpx.AsyncClient=lambda **kwargs:original(transport=httpx.MockTransport(handler),**kwargs)
    try:
        await plugin.classify('post','list-invoices',private,enabled)
        for mode,expected in [('cpu','model_gpu_unavailable'),('version','model_version'),('deny','model_rejected'),('timeout','model_unavailable'),('malformed','model_unavailable')]:
            try:await plugin.classify('post','list-invoices',private,enabled)
            except PolicyError as error:assert str(error)==expected
            else:raise AssertionError('Required model policy did not fail closed')
        mode='cpu';active_model='qwen3:8b';active_digest='sha256:'+'a'*64;requests.clear()
        await plugin.classify('post','list-invoices',private,enabled|{'llm_endpoint':'http://host.docker.internal:11434','llm_model':active_model,'llm_model_digest':active_digest,'llm_require_gpu':False})
        assert requests and all(host=='host.docker.internal' for host,_ in requests)
        assert not any(path=='/api/ps' for _,path in requests),'CPU-capable endpoint must not require GPU'
    finally:httpx.AsyncClient=original
    print('Native policy checks passed: hard rules, both result representations, masked model inputs, foreign scope, timeout/malformed/wrong-version/CPU rejection and safe audit metadata')

asyncio.run(main())
