"""RAC local concept retrieval and optional metadata-only local LLM classification."""
import json,re,urllib.request,hashlib,math
from collections import Counter
from pathlib import Path
import rac_core as rac
import rac_preflight as pre
CONCEPTS={
 'cache':{'cache','cached','memo','memoize','hits','misses'},
 'hash':{'hash','sha','sha256','digest','checksum','hashlib'},
 'budget':{'budget','reserve','cost','cap','allocation','spent'},
 'dependency':{'dependency','dependencies','import','graph','closure'},
 'evidence':{'evidence','receipt','audit','provenance','verify','attestation'},
 'search':{'search','query','lookup','filter','index','similarity','fingerprint'},
 'report':{'report','render','html','summary'},
 'storage':{'save','load','sqlite','repository','persist','store','write'},
 'data':{'csv','parse','normalize','json','convert','transform'},
 'ui':{'button','form','dom','input','document','element','click'},
 'security':{'auth','permission','credential','secret','hmac','verify'},
 'recovery':{'retry','recover','rollback','reconcile'},
 'time':{'time','timestamp','datetime','utc','now'}
}
def index(models):
    rows={}
    for m in models:
        rac.validate(m)
        for f in m['files']:
            v=f['features']
            if v['sensitive']:continue
            for s in v['symbols']:
                name=s['name'] or Path(f['path']).name
                terms=pre.words(name)|pre.words(f['path'])
                for ref in s['global_refs']:terms|=pre.words(ref)
                for c in v['calls']:
                    if s['start']<=c['line']<=s['end']:terms|=pre.words(c['target_hint'])
                hits={k:sorted(terms&vs) for k,vs in CONCEPTS.items() if terms&vs}
                ident=rac.digest(rac.encoded([m['model_id'],f['path'],s['start'],s['sha256']]))
                rows[ident]={'id':ident,'model_id':m['model_id'],'project':m['project'],'path':f['path'],'name':name,'start':s['start'],'sha256':s['sha256'],'concepts':hits}
    return list(rows.values())
def retrieve(rows,query,limit=20):
    if not 1<=limit<=100:raise ValueError('limit')
    q=pre.query_terms(query)
    concepts={k for k,vs in CONCEPTS.items() if q&vs}
    found=[]
    for x in rows:
        shared=concepts&x['concepts'].keys()
        direct=q&pre.words(x['name'])
        if shared or direct:
            score=4*len(direct)+sum(len(x['concepts'][k]) for k in shared)
            found.append({**x,'score':score,'matched_concepts':sorted(shared),'reuse_authorized':False})
    found.sort(key=lambda x:(-x['score'],x['project'],x['path'],x['start']))
    return {'query':query,'concepts':sorted(concepts),'matched':len(found),'results':found[:limit],'method':'local evidence concept retrieval','semantic_equivalence':'unverified'}
def local_classify(rows,cache,model='qwen2.5:1.5b'):
    if model not in ('qwen2.5:1.5b','qwen2.5:3b') or len(rows)!=1:raise ValueError('one asset per local request')
    row=rows[0];payload={'name':re.sub(r'[^A-Za-z0-9_]','_',row['name'])[:80],'evidence':row['concepts']}
    if rac.SECRET.search(json.dumps(payload)):raise ValueError('possible secret')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def request(path,data=None,timeout=5):
        req=urllib.request.Request('http://127.0.0.1:11434'+path,data=rac.encoded(data) if data is not None else None,headers={'Content-Type':'application/json'})
        with opener.open(req,timeout=timeout) as resp:return json.loads(resp.read(1024*1024))
    tags=request('/api/tags');matches=[m for m in tags['models'] if m['name']==model]
    if len(matches)!=1:raise ValueError('local model unavailable')
    digest=matches[0]['digest'];key=rac.digest(rac.encoded(['rac-local-classify/0.6.3',digest,row['id'],payload]))
    p=Path(cache)/(key+'.json')
    if p.exists():
        old=rac.load(p)
        if old['cache_key']==key and old['payload_hash']==rac.digest(rac.encoded(old['result'])):return {**old['result'],'cache_hit':True}
    choices=sorted(payload['evidence'])+['unknown']
    prompt='Select the best functional category from the allowed list based on the identifier and evidence terms. Answer ONLY one category word, no punctuation. Allowed: '+', '.join(choices)+'. Metadata: '+json.dumps(payload,ensure_ascii=True)+'\nCategory:'
    response=request('/api/generate',{'model':model,'prompt':prompt,'stream':False,'options':{'temperature':0,'num_predict':12,'num_ctx':2048,'num_thread':2,'stop':['\n']},'keep_alive':0},timeout=90)
    label=response['response'].strip().lower()
    if label not in choices:raise ValueError('local classification output rejected')
    result=[{'asset_id':row['id'],'concept':label,'evidence_terms':payload['evidence'].get(label,[]),'status':'ai_hypothesis','verified':False}]
    out={'schema':'rac-local-classify/0.6','model':model,'model_digest':digest,'labels':result,'prompt_eval_count':response.get('prompt_eval_count'),'eval_count':response.get('eval_count'),'total_duration_ns':response.get('total_duration'),'paid_api_jpy':0,'source_sent':False,'external_api_used':False,'cache_hit':False}
    rac.save(p,{'cache_key':key,'payload_hash':rac.digest(rac.encoded(out)),'result':out});return out
