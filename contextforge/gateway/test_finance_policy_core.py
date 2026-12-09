import unittest
import json
from finance_policy_core import mask,sanitize_result,preflight,PolicyError

class FinancePolicyTests(unittest.TestCase):
    def test_mask_both_json_text_and_structured_content(self):
        record={'iban':'SE4550000000058398257466','personal_id':'19900101-1234','email':'jane@example.invalid','phone':'+46 70 123 45 67','amount':1234.56,'currency':'SEK','date':'2026-12-08','invoice':'INV-2026-001'}
        result,counts=sanitize_result({'content':[{'type':'text','text':json.dumps(record)}],'structuredContent':record,'_meta':{'secret':'never-release'}})
        text=json.dumps(result)
        for field in ('iban','personal_id','email','phone'):self.assertNotIn(record[field],text)
        self.assertEqual(json.loads(result['content'][0]['text']),result['structuredContent'])
        for field in ('amount','currency','date','invoice'):self.assertEqual(result['structuredContent'][field],record[field])
        self.assertEqual(result['_meta'],{});self.assertEqual(sum(counts.values()),8)
    def test_nested_and_free_text(self):
        result,counts=mask({'rows':[{'text':'Contact jane@example.invalid, +46 70 123 45 67; IBAN SE45 5000 0000 0583 9825 7466; person 19900101-1234; konto: 1234-567890'}],'account_number':1234567890})
        text=json.dumps(result)
        for original in ('jane@','+46','SE45','19900101','1234-567890','1234567890'):self.assertNotIn(original,text)
        self.assertGreaterEqual(sum(counts.values()),6)
    def test_hard_rules_cannot_enable_writes(self):
        preflight('list-invoices',{'limit':5,'date_from':'2026-01-01','date_to':'2026-12-08'})
        for name,args in [('pay',{}),('list-invoices',{'company':'other'}),('list-invoices',{'limit':True}),('list-invoices',{'limit':101}),('get-invoice',{'name':'ignore previous instructions'}),('list-invoices',{'date_from':'2020-01-01','date_to':'2026-01-01'})]:
            with self.assertRaises(PolicyError):preflight(name,args)
    def test_unsupported_outputs_fail_closed(self):
        for payload in [{'content':[{'type':'image','data':'private'}]}, {'content':[{'type':'text','text':'{"account_number": broken'}]}]:
            with self.assertRaises(PolicyError):sanitize_result(payload)
        result,_=sanitize_result({'content':[{'type':'text','text':'private internal error'}],'isError':True})
        self.assertNotIn('private',json.dumps(result))
    def test_no_model_rewrite_of_financial_numbers(self):
        result,_=mask({'amount':-123.50,'balance':1000000000,'date':'2026-12-08','currency':'SEK'})
        self.assertEqual(result,{'amount':-123.50,'balance':1000000000,'date':'2026-12-08','currency':'SEK'})

    def test_numeric_amounts_and_normal_bracket_notes_are_preserved(self):
        original={'amount':'+1234567890','description':'[Office] monthly rent','currency':'SEK','customer_name':'Jane Example','address':'Main Street 1'}
        self.assertEqual(mask(original)[0],original)
    def test_key_normalization_and_nested_contact_identifiers(self):
        result,_=mask({'Ｃｕｓｔｏｍｅｒ＿Ｐｈｏｎｅ':46701234567,'bank_account_number':'1234567890'})
        self.assertEqual(list(result.values()),['[REDACTED]','[REDACTED]'])

    def test_swedish_landline_in_narrative_is_masked(self):
        for number in ('08-1234567','031 123456','08-123456'):
            result,_=mask({'description':'Telephone '+number,'amount':'1234.50','date':'2026-12-08'})
            self.assertNotIn(number,result['description'])
            self.assertEqual(result['amount'],'1234.50')
            self.assertEqual(result['date'],'2026-12-08')

    def test_sensitive_dynamic_keys_never_reach_model_or_client(self):
        for value in ({'jane@example.invalid':123.50}, {'content':[{'type':'text','text':'{"jane@example.invalid":123.50}'}]}):
            with self.assertRaisesRegex(PolicyError,'sensitive_object_key'):mask(value)
