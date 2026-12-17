import copy,tempfile,unittest
from pathlib import Path
import evaluation_orchestra as o
class OrchestraTest(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();p=Path(self.t.name);self.cache=p/'cache'
        f=p/'sha.py';f.write_text('import hashlib\ndef sha(b):return hashlib.sha256(b).hexdigest()\n')
        self.m=o.rac.analyze(f,'fixture',self.cache)
        self.mission={'id':'resoarc-quality-20261215','budget':{'currency':'JPY','total_cap':2000,'reserved':100,'spent_confirmed':200,'allocation':{'orchestra_calibration':450,'other':1550}}}
        self.record={'complete':True,'records':[{'model':'qwen2.5:1.5b','project':'P','name':'sha','expected':'hash','actual':'unknown','match':False},{'model':'qwen2.5:3b','project':'P','name':'sha','expected':'hash','actual':'hash','match':True}]}
    def tearDown(self):self.t.cleanup()
    def plan(self,profile='standard',consent=False):return o.plan(self.m,profile,self.mission,self.record,consent)
    def test_budget(self):self.assertEqual(self.plan()['budget_snapshot']['remaining_jpy'],1700)
    def test_quick(self):self.assertEqual(self.plan('quick')['selected_asset_ids'],[])
    def test_model_choice(self):self.assertEqual(self.plan()['calibration'][0]['model'],'qwen2.5:3b')
    def test_deep(self):self.assertTrue(any(x['stage']=='runtime_evidence' for x in self.plan('deep')['stages']))
    def test_consent_not_authority(self):self.assertFalse(self.plan('deep',True)['paid_execution_allowed'])
    def test_invalid_budget(self):
        self.mission['budget']['total_cap']=100
        with self.assertRaises(ValueError):self.plan()
    def test_tampered_plan(self):
        p=self.plan();p['profile']='deep'
        with self.assertRaises(ValueError):o.run_local(self.m,p,self.cache)
    def test_bad_response(self):
        r=o.run_local(self.m,self.plan(),self.cache,runner=lambda *a,**k:{'labels':[]})
        self.assertEqual(r['results'][0]['status'],'abstained')
    def test_local_result(self):
        def runner(rows,cache,model):
            return {'model':model,'labels':[{'asset_id':rows[0]['id'],'concept':'hash','verified':False}],'paid_api_jpy':0,'source_sent':False,'external_api_used':False}
        r=o.run_local(self.m,self.plan(),self.cache,runner=runner)
        self.assertEqual(r['results'][0]['status'],'ai_hypothesis');self.assertFalse(r['quality_verified']);self.assertFalse(r['reuse_authorized'])
    def test_duplicate_calibration(self):
        self.record['records'].append(copy.deepcopy(self.record['records'][0]))
        with self.assertRaises(ValueError):self.plan()
if __name__=='__main__':unittest.main()
