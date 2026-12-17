"""RAC development preflight: query existing immutable ASM snapshots before writing code.
Lexical and structural retrieval only; no semantic equivalence or automatic reuse authorization."""
import argparse,ast,re,json
from collections import Counter
from pathlib import Path,PurePosixPath
import rac_core as rac
from rac_similarity import fingerprint
TERMS={
 'ハッシュ':'hash sha digest checksum','重複':'duplicate dedup unique similarity','類似':'similar similarity match fingerprint',
 '検索':'search query find lookup filter','予算':'budget cost cap reserve allocation','検証':'verify validate check test audit',
 '認証':'auth authenticate login token','暗号':'encrypt crypto hash digest','変換':'convert transform normalize parse',
 'キャッシュ':'cache memoize','依存':'dependency import graph closure','証跡':'evidence receipt provenance audit',
 'ファイル':'file path read write','保存':'save persist store repository','レポート':'report render export',
 '再試行':'retry recovery recover','差分':'diff incremental delta','圧縮':'compress zip archive','画像':'image render',
 '抽出':'extract parse isolate','分類':'classify category triage','同期':'sync reconcile','集計':'aggregate count summary',
 'CSV':'csv delimiter','CSV解析':'csv parse delimiter','権利':'license rights authorization','価格':'price pricing cost'
}
def words(text):
    text=re.sub(r'([a-z0-9])([A-Z])',r'\1 \2',text)
    return set(re.findall(r'[a-z0-9]+',text.casefold()))
def query_terms(query):
    tokens=words(query)
    for phrase,terms in TERMS.items():
        if phrase.casefold() in query.casefold():tokens.update(words(terms))
    return tokens
def index(models):
    rows={}
    for m in models:
        rac.validate(m)
        for f in m['files']:
            for s in f['features']['symbols']:
                name=s['name'] or PurePosixPath(f['path']).name
                k=(m['project'],f['path'],s['start'],s['sha256'])
                rows[k]={'project':m['project'],'model_id':m['model_id'],'path':f['path'],'name':name,'start':s['start'],'end':s['end'],'sha256':s['sha256'],'fingerprint':s.get('fingerprint'),'global_refs':s['global_refs']}
    return list(rows.values())
def search(models,query='',draft=None,limit=20,exclude_project=None):
    if not 1<=limit<=100:raise ValueError('limit')
    if not isinstance(query,str) or len(query)>2000:raise ValueError('query limit')
    q=query_terms(query)
    if not q and draft is None:raise ValueError('nonempty searchable query or draft required')
    fps=[]
    if draft is not None:
        if len(draft.encode())>65536:raise ValueError('draft limit')
        if rac.SECRET.search(draft):raise ValueError('potential secret')
        tree=ast.parse(draft)
        fps=[fingerprint(n) for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))]
        if not fps:raise ValueError('draft must include function or class')
    rows=index(models);results=[]
    for row in rows:
        if row['project']==exclude_project:continue
        n=words(row['name']);p=words(row['path']);refs=set().union(*(words(x) for x in row['global_refs']))
        overlap=q&(n|p|refs)
        lex=(4*len(q&n)+2*len(q&p)+len(q&refs))/(max(1,len(q))*7)
        shape=0;kind=None
        fp=row['fingerprint']
        if fp:
            for other in fps:
                if fp['alpha_sha256']==other['alpha_sha256']:shape=1;kind='normalized_structure';break
                if min(fp['node_count'],other['node_count'])/max(fp['node_count'],other['node_count'])<.8:continue
                x=fp['shape_grams'];y=other['shape_grams'];keys=x.keys()|y.keys()
                score=sum(min(x.get(k,0),y.get(k,0)) for k in keys)/max(1,sum(max(x.get(k,0),y.get(k,0)) for k in keys))
                if score>=.88 and score>shape:shape=score;kind='similar_shape'
        if not overlap and not kind:continue
        result={k:v for k,v in row.items() if k not in ('fingerprint','global_refs')}
        result.update(lexical_score=round(lex,4),structural_score=round(shape,4),match_terms=sorted(overlap),structural_kind=kind,reuse_authorized=False,review_required=True)
        results.append(result)
    results.sort(key=lambda a:(-a['structural_score'],-a['lexical_score'],a['project'],a['path'],a['start']))
    return {'schema':'rac-preflight/0.4','models':sorted({m['model_id'] for m in models}),'indexed_occurrences':len(rows),'matched_occurrences':len(results),'query_terms':sorted(q),'results':results[:limit],'decision':'review_existing_candidates' if results else 'no_candidate_in_selected_snapshots','automatic_block':False,'limitations':['Snapshot lexical and AST retrieval only; no exhaustive search, semantics, license or quality assurance.','No match does not prove feature absence.']}
def main():
    a=argparse.ArgumentParser();a.add_argument('models',nargs='+');a.add_argument('--query',default='');a.add_argument('--draft');a.add_argument('--exclude-project');a.add_argument('--out',required=True);p=a.parse_args()
    v=search([rac.load(x) for x in p.models],p.query,Path(p.draft).read_text(encoding='utf8') if p.draft else None,exclude_project=p.exclude_project)
    rac.save(p.out,v);print(json.dumps({'decision':v['decision'],'indexed':v['indexed_occurrences'],'matches':v['matched_occurrences']}))
if __name__=='__main__':main()
