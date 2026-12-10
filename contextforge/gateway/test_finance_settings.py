import copy,json,unittest
from finance_settings_core import DEFAULT,LEGACY_LLM,validate,rules,sample,SettingsError
from finance_policy_core import mask,sanitize_result

class SettingsTests(unittest.TestCase):
    def test_strict_settings_and_read_only_limits(self):
        self.assertEqual(validate(DEFAULT),DEFAULT)
        for change in [{'enabled_tools':['pay']},{'max_results':101},{'max_days':367},{'max_offset':True},{'model_mode':'disabled'},{'instructions':'密'*200},{'mask_fields':['.*']},{'other':'secret'}]:
            with self.assertRaises((SettingsError,TypeError)):validate(DEFAULT|change)
        value=validate(DEFAULT|{'max_results':5,'deny_terms':['export all']})
        self.assertEqual(rules('list-invoices',{'limit':6},value),'configured_result_limit')
        self.assertEqual(rules('get-invoice',{'name':'EXPORT ALL'},value),'configured_deny_term')
    def test_additional_masks_do_not_disable_fixed_masks(self):
        data={'email':'jane@example.invalid','internal_note':'sensitive','amount':123.50}
        changed,_=mask(data,['internal_note'])
        self.assertEqual(changed,{'email':'[REDACTED]','internal_note':'[REDACTED]','amount':123.50})
    def test_llm_is_optional_and_enabled_screening_requires_a_pinned_destination(self):
        self.assertEqual(validate(DEFAULT)['model_mode'],'off')
        with self.assertRaises(SettingsError):validate(DEFAULT|{'model_mode':'enforce'})
        value=DEFAULT|LEGACY_LLM|{'model_mode':'enforce','llm_endpoint':'http://host.docker.internal:11434/','llm_require_gpu':False}
        self.assertEqual(validate(value)['llm_endpoint'],'http://host.docker.internal:11434')
        self.assertFalse(validate(value)['llm_require_gpu'])
        for endpoint in ['file:///tmp/secret','http://user:password@host:11434','http://host:11434?token=secret','http://169.254.169.254','http://host:11434/api/chat','http://host:99999']:
            with self.assertRaises(SettingsError):validate(value|{'llm_endpoint':endpoint})
    def test_legacy_revisions_preserve_the_existing_pinned_gpu_policy(self):
        old={k:v for k,v in DEFAULT.items() if k not in LEGACY_LLM}|{'model_mode':'enforce'}
        migrated=validate(old)
        self.assertEqual(migrated['model_mode'],'enforce')
        for key,value in LEGACY_LLM.items():self.assertEqual(migrated[key],value)
    def test_sample_is_bounded_complete_and_retains_first_records(self):
        value={'message':{'items':[{'account':'[REDACTED]','amount':123.50,'currency':'SEK','description':'正常'*80} for _ in range(100)]}}
        result,truncated=sample(value)
        encoded=json.dumps(result,ensure_ascii=False,separators=(',',':'))
        self.assertTrue(truncated);self.assertLessEqual(len(encoded.encode()),768)
        self.assertEqual(json.loads(encoded)['message']['items'][0]['amount'],123.50)
        self.assertIn('[REDACTED]',encoded)
