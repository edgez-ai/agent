"""Synthetic GPU acceptance in a disposable CLI container, no DB/production data."""
import asyncio,json
from cpex.framework import PluginConfig,ToolPostInvokePayload
from mcpgateway.edgez_finance_settings_core import DEFAULT,LEGACY_LLM
from mcpgateway.edgez_finance_policy import FinancePolicyPlugin

async def main():
    plugin=FinancePolicyPlugin(PluginConfig(name='ci-gpu-policy',kind='mcpgateway.edgez_finance_policy.FinancePolicyPlugin',mode='enforce',config={}))
    plugin.scope=lambda name:'synthetic-gpu-only'
    plugin.settings=lambda *args:{'revision':7,'settings':DEFAULT|LEGACY_LLM|{'model_mode':'enforce','instructions':'Ordinary redacted finance rows are safe.','mask_fields':['internal_note']}}
    audits=[];plugin.audit=lambda *args:audits.append(args)
    record={'bank_account':'1234-567890','email':'jane@example.invalid','internal_note':'synthetic-private-note','amount':123.50,'currency':'SEK','date':'2026-12-08'}
    data={'items':[record for _ in range(5)]}
    result=await plugin.tool_post_invoke(ToolPostInvokePayload(name='list-bank-transactions',result={'content':[{'type':'text','text':json.dumps(data)}],'structuredContent':data}),None)
    assert result.violation is None,'Actual GPU model rejected five already-masked bank rows'
    changed=result.modified_payload.result
    assert '1234-567890' not in json.dumps(changed) and 'jane@' not in json.dumps(changed) and 'synthetic-private-note' not in json.dumps(changed)
    assert all(row['amount']==123.50 and row['currency']=='SEK' and row['date']=='2026-12-08' for row in changed['structuredContent']['items'])
    details=audits[-1][-1]
    assert details['model_category']=='none' and details['config_revision']==7
    print(json.dumps({'actual_gpu_plugin_passed':True,'masked_rows':5,'supplementary_prompt_applied':True,'config_revision':7,'model_category':details['model_category'],'sample_partial':details['sample_truncated']}))
asyncio.run(main())
