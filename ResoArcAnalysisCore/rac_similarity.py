"""RAC structural fingerprints. Heuristic candidates, not semantic equivalence."""
import ast,hashlib,json
from collections import Counter,defaultdict
def hashval(x):
    return hashlib.sha256(json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
def fingerprint(node):
    names={}
    def norm(v):
        if isinstance(v,ast.AST):
            fields=[]
            for key,val in ast.iter_fields(v):
                if key in ('type_comment',):continue
                if key in ('id','arg','name') and isinstance(v,(ast.Name,ast.arg,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and isinstance(val,str):
                    val=names.setdefault(val,'v'+str(len(names)))
                fields.append([key,norm(val)])
            return [type(v).__name__,fields]
        if isinstance(v,list):return [norm(x) for x in v]
        if isinstance(v,bytes):return ['bytes',v.hex()]
        if isinstance(v,complex):return ['complex',repr(v)]
        if v is Ellipsis:return ['ellipsis']
        return v
    # Only hashes and node types retained; no literal values exported.
    tree=norm(node)
    seq=[type(n).__name__ for n in ast.walk(node)]
    grams=Counter(hashval(seq[i:i+3])[:16] for i in range(max(0,len(seq)-2)))
    return {'alpha_sha256':hashval(tree),'node_count':len(seq),'shape_grams':dict(grams)}
def similarity(models,min_nodes=25,threshold=.88,max_pairs=300000):
    entries={}
    for m in models:
        for f in m['files']:
            for s in f['features']['symbols']:
                fp=s.get('fingerprint')
                if not fp or fp['node_count']<min_nodes:continue
                key=(m['project'],f['path'],s['start'],s['sha256'])
                entries[key]={'project':m['project'],'path':f['path'],'name':s['name'],'start':s['start'],'sha256':s['sha256'],'fingerprint':fp}
    rows=list(entries.values());matches=[];compared=0;truncated=False
    def brief(a):return {k:v for k,v in a.items() if k!='fingerprint'}
    for i,a in enumerate(rows):
        x=a['fingerprint']
        for b in rows[i+1:]:
            y=b['fingerprint']
            if min(x['node_count'],y['node_count'])/max(x['node_count'],y['node_count'])<.8:continue
            if compared>=max_pairs:truncated=True;break
            compared+=1
            if a['sha256']==b['sha256']:kind='exact_source';score=1.
            elif x['alpha_sha256']==y['alpha_sha256']:kind='normalized_structure';score=1.
            else:
                gx=x['shape_grams'];gy=y['shape_grams'];keys=gx.keys()|gy.keys()
                score=sum(min(gx.get(k,0),gy.get(k,0)) for k in keys)/max(1,sum(max(gx.get(k,0),gy.get(k,0)) for k in keys))
                if score<threshold:continue
                kind='similar_shape'
            matches.append({'left':brief(a),'right':brief(b),'kind':kind,'score':round(score,4),'semantic_equivalence':'unverified'})
        if truncated:break
    return {'schema':'rac-similarity/0.3','eligible_symbols':len(rows),'compared_pairs':compared,'truncated':truncated,'threshold':threshold,'min_nodes':min_nodes,'matches':matches}
