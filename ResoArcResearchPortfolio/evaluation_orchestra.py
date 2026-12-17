"""Advisory shared evaluation routing. Reuses RAC local classifier; no paid transport.
Quality and Genome consume the same model-bound classification evidence."""
import argparse,datetime as dt,json,sys,math
from pathlib import Path
ROOT=Path(__file__).resolve().parent;BASE=ROOT.parent
sys.path.insert(0,str(BASE/'ResoArcAnalysisCore'))
import rac_core as rac
import rac_semantic as sem
PROFILES={'quick':{'local_limit':0,'independent_review':False,'runtime':False},'standard':{'local_limit':3,'independent_review':True,'runtime':False},'deep':{'local_limit':8,'independent_review':True,'runtime':True}}
MODELS=('qwen2.5:1.5b','qwen2.5:3b')
def budget(mission):
    if mission.get('id')!='resoarc-quality-20261215':raise ValueError('wrong mission')
    b=mission['budget'];a=b['allocation']
    if b['currency']!='JPY' or any(type(x) is not int or x<0 for x in [b['total_cap'],b['spent_confirmed'],b['reserved'],*a.values()]):raise ValueError('invalid budget')
    if sum(a.values())!=b['total_cap']:raise ValueError('allocation mismatch')
    return {'cap_jpy':b['total_cap'],'confirmed_jpy':b['spent_confirmed'],'reserved_jpy':b['reserved'],'remaining_jpy':max(0,b['total_cap']-b['spent_confirmed']-b['reserved']),'orchestra_allocation_jpy':a['orchestra_calibration'],'allocation_remaining_jpy':None,'read_only':True}
def calibration(record):
    if record.get('complete') is not True:raise ValueError('calibration incomplete')
    rows=record['records'];out=[]
    for model in MODELS:
        subset=[r for r in rows if r['model']==model]
        if not subset:continue
        keys={(r['project'],r['name'],r['expected']) for r in subset}
        if len(keys)!=len(subset):raise ValueError('duplicate cases')
        success=[r for r in subset if 'error' not in r and r.get('actual')==r['expected'] and r.get('match') is True]
        durations=[r['evidence']['total_duration_ns']/1e9 for r in subset if 'evidence' in r and isinstance(r['evidence'].get('total_duration_ns'),int)]
        out.append({'model':model,'cases':len(subset),'matches':len(success),'errors':sum('error' in r for r in subset),'mean_seconds':round(sum(durations)/len(durations),3) if durations else None,'task':'metadata_classification','quality_review_calibrated':False})
    if not out:raise ValueError('no calibration')
    return sorted(out,key=lambda r:(-r['matches']/r['cases'],r['errors'],r['mean_seconds'] if r['mean_seconds'] is not None else math.inf,r['model']))
def plan(model,profile,mission,record,external_metadata_consent=False):
    rac.validate(model)
    if profile not in PROFILES or type(external_metadata_consent) is not bool:raise ValueError('profile or consent')
    config=PROFILES[profile];cost=budget(mission);scores=calibration(record)
    candidates=sem.index([model]);eligible=[r for r in candidates if r['concepts']]
    selected=sorted(eligible,key=lambda r:(-len(r['concepts']),r['id']))[:config['local_limit']]
    route=[{'stage':'static_quality_and_genome','engine':'RAC + Quality + Genome','state':'existing_engine','paid_api_jpy':0}]
    if selected:route.append({'stage':'metadata_classification','engine':scores[0]['model'],'state':'local_optional','assets':len(selected),'paid_api_jpy':0})
    if config['independent_review']:route.append({'stage':'independent_quality_review','state':'not_calibrated','engine':None,'paid_api_jpy':None})
    if config['runtime']:route.append({'stage':'runtime_evidence','state':'requires_trusted_test_contract','engine':None,'paid_api_jpy':None})
    route.append({'stage':'external_review','state':'blocked_no_source_consent' if not external_metadata_consent else 'blocked_no_verified_transport_and_reservation','engine':None,'paid_api_jpy':None})
    body={'schema':'evaluation-orchestra/1','model_id':model['model_id'],'profile':profile,'budget_snapshot':cost,'calibration':scores,'calibration_digest':rac.digest(rac.encoded(record)),'stages':route,'selected_asset_ids':[r['id'] for r in selected],'external_metadata_consent':external_metadata_consent,'paid_execution_allowed':False,'quality_score':None,'limitations':['Three known-label cases per model are not a reliable quality-review benchmark.','Budget snapshot is advisory, not reservation authority.','No raw source, paid transport, runtime execution or release authorization.']}
    return {**body,'plan_id':rac.digest(rac.encoded(body))}
def run_local(model,p,cache,runner=sem.local_classify):
    rac.validate(model)
    body={k:v for k,v in p.items() if k!='plan_id'}
    if rac.digest(rac.encoded(body))!=p.get('plan_id') or p['model_id']!=model['model_id'] or p['schema']!='evaluation-orchestra/1' or p['paid_execution_allowed'] is not False:raise ValueError('plan integrity')
    profile=p['profile'];ids=p['selected_asset_ids']
    if profile not in PROFILES or len(ids)>PROFILES[profile]['local_limit'] or len(ids)!=len(set(ids)):raise ValueError('plan scope')
    rows={x['id']:x for x in sem.index([model])}
    if any(i not in rows or not rows[i]['concepts'] for i in ids):raise ValueError('unknown asset')
    model_name=p['calibration'][0]['model']
    if model_name not in MODELS:raise ValueError('model not allowed')
    results=[]
    for ident in ids:
        try:
            r=runner([rows[ident]],Path(cache)/rac.digest(model['project'].encode()),model=model_name)
            label=r['labels'][0]
            if len(r['labels'])!=1 or r.get('model')!=model_name or label.get('asset_id')!=ident or label.get('concept') not in set(rows[ident]['concepts'])|{'unknown'} or label.get('verified') is not False or r.get('paid_api_jpy')!=0 or r.get('source_sent') is not False or r.get('external_api_used') is not False:raise ValueError('untrusted classification')
            results.append({'asset_id':ident,'status':'ai_hypothesis','evidence':r})
        except Exception:
            results.append({'asset_id':ident,'status':'abstained','reason':'local model unavailable or output rejected'})
    return {'schema':'evaluation-orchestra-result/1','model_id':model['model_id'],'plan_id':p['plan_id'],'results':results,'paid_api_jpy':0,'quality_verified':False,'reuse_authorized':False}
def main():
    a=argparse.ArgumentParser();a.add_argument('model');a.add_argument('--mission',required=True);a.add_argument('--calibration',required=True);a.add_argument('--profile',choices=PROFILES,default='standard');a.add_argument('--out',required=True);a.add_argument('--local-run',action='store_true');a.add_argument('--cache',default=str(ROOT/'local-ai-cache'));p=a.parse_args()
    m=rac.load(p.model);v=plan(m,p.profile,rac.load(p.mission),rac.load(p.calibration))
    o=Path(p.out);o.mkdir(parents=True,exist_ok=True);rac.save(o/'plan.json',v)
    if p.local_run:rac.save(o/'result.json',run_local(m,v,p.cache))
    print(json.dumps({'plan_id':v['plan_id'],'profile':p.profile,'selected':len(v['selected_asset_ids']),'budget':v['budget_snapshot'],'paid_execution_allowed':False}))
if __name__=='__main__':main()

