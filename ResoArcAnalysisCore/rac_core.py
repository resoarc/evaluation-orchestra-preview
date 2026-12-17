"""RAC 0.1: local, evidence-first structural model; never executes inputs."""
import ast, builtins, hashlib, io, json, os, re, stat, symtable, tempfile, tokenize, zipfile
from pathlib import Path, PurePosixPath
from datetime import datetime, timezone
SCHEMA='resoarc-asm/0.1'
from rac_multiformat import enrich, parser_tag
PARSER='rac-multiformat-0.6-'+parser_tag()
from rac_similarity import fingerprint
MAX_FILE=512*1024
MAX_TOTAL=16*1024*1024
MAX_FILES=2000
MAX_ENTRIES=10000
EXT=set('.py .js .ts .jsx .tsx .java .cs .php .go .rs .html .css .json .md .c .cpp .h .sql .rb'.split())
SKIP={'.git','node_modules','venv','.venv','__pycache__','dist','build','logs','backups','secrets','credentials','.wrangler'}
SECRET=re.compile(r'(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:api[_-]?key|password|secret|(?:access[_-]?)?token)\s*[:=]\s*["\x27][^"\x27\r\n]{8,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,})')
def digest(b):return hashlib.sha256(b).hexdigest()
def encoded(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')
def now():return datetime.now(timezone.utc).isoformat()
def save(path,obj):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix='.rac-')
    try:
        with os.fdopen(fd,'wb') as f:f.write(encoded(obj))
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def load(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def link(p):
    return p.is_symlink() or bool(getattr(p.lstat(),'st_file_attributes',0)&0x400)
def safe(rel):
    p=PurePosixPath(rel)
    return bool(p.parts) and not(p.is_absolute() or '\\' in rel or ':' in rel or any(x in ('..','.') or x.startswith('.') or x.lower() in SKIP for x in p.parts))
def collect(target,only):
    target=Path(target)
    if link(target):raise ValueError('linked input')
    target=target.resolve();wanted=set(only);seen=set();skips={};total=0;files=[]
    def skip(reason):skips[reason]=skips.get(reason,0)+1
    def add(rel,size,reader):
        nonlocal total
        if rel in seen:raise ValueError('duplicate path')
        seen.add(rel)
        if not safe(rel):skip('unsafe_or_excluded_path');return
        if wanted and rel not in wanted:return
        if PurePosixPath(rel).suffix.lower() not in EXT:skip('unsupported_type');return
        if re.search(r'(?i)(secret|credential|password|token|private[_-]?key)',PurePosixPath(rel).name):skip('sensitive_filename');return
        if size>MAX_FILE or total+size>MAX_TOTAL or len(files)>=MAX_FILES:skip('budget_limit');return
        b=reader()
        if len(b)>MAX_FILE or total+len(b)>MAX_TOTAL:skip('budget_limit');return
        total+=len(b);files.append((rel,b))
    def read(p):
        with p.open('rb') as f:return f.read(MAX_FILE+1)
    if target.is_dir():
        if wanted:
            if len(wanted)>MAX_FILES:raise ValueError('selection limit')
            for rel in sorted(wanted):
                if not safe(rel):raise ValueError('invalid selected path')
                p=target
                for part in PurePosixPath(rel).parts:
                    p=p/part
                    if not p.exists() or link(p):raise ValueError('missing or linked selection')
                if not p.is_file():raise ValueError('not a file')
                add(rel,p.stat().st_size,lambda:read(p))
        else:
            count=0
            for base,dirs,names in os.walk(target,followlinks=False):
                count+=len(dirs)+len(names)
                if count>MAX_ENTRIES:raise ValueError('entry limit; select paths')
                keep=[]
                for d in sorted(dirs):
                    if d.startswith('.') or d.lower() in SKIP or link(Path(base)/d):skip('excluded_directory')
                    else:keep.append(d)
                dirs[:]=keep
                for name in sorted(names):
                    p=Path(base)/name
                    if link(p) or not p.is_file():skip('linked_or_special');continue
                    add(p.relative_to(target).as_posix(),p.stat().st_size,lambda:read(p))
    elif target.suffix.lower()=='.zip':
        if target.stat().st_size>128*1024*1024:raise ValueError('archive limit')
        with zipfile.ZipFile(target) as z:
            entries=z.infolist()
            if len(entries)>MAX_ENTRIES:raise ValueError('archive entry limit')
            for i in entries:
                if i.is_dir():continue
                if stat.S_ISLNK(i.external_attr>>16) or i.flag_bits&1 or i.file_size>max(4096,i.compress_size*200):skip('unsafe_archive_entry');continue
                def reader():
                    with z.open(i) as f:return f.read(MAX_FILE+1)
                add(i.filename,i.file_size,reader)
    elif target.is_file():add(target.name,target.stat().st_size,lambda:read(target))
    else:raise ValueError('unsupported input')
    if wanted and wanted-seen:raise ValueError('selected path missing or excluded')
    return files,skips
def features(b,ext):
    result={'language':ext.lstrip('.'),'parse_status':'not_supported','symbols':[],'imports':[],'calls':[],'observations':[],'sensitive':False,'lines':0}
    try:
        enc=tokenize.detect_encoding(io.BytesIO(b).readline)[0] if ext=='.py' else 'utf-8-sig'
        s=b.decode(enc)
    except (UnicodeError,SyntaxError,LookupError):
        result['parse_status']='decode_failed';return result
    lines=s.splitlines(keepends=True);result['lines']=len(lines)
    def obs(kind,line):result['observations'].append({'kind':kind,'line':line})
    for n,line in enumerate(lines,1):
        if re.search(r'\b(?:TODO|FIXME|NOT IMPLEMENTED)\b',line,re.I):obs('unfinished_marker',n)
        if SECRET.search(line):obs('credential_pattern',n);result['sensitive']=True
    if SECRET.search(s) and not result['sensitive']:
        obs('credential_pattern',s[:SECRET.search(s).start()].count('\n')+1);result['sensitive']=True
    if result['sensitive']:
        result['parse_status']='sensitive_metadata_only';return result
    if ext!='.py':
        result['symbols']=[{'name':None,'kind':'file','start':1,'end':len(lines),'sha256':digest(s.encode()),'global_refs':['<unresolved>']}]
        return enrich(result,s,ext)
    try:tree=ast.parse(s)
    except (SyntaxError,ValueError,RecursionError) as e:
        result['parse_status']='parse_failed';obs('syntax_error',getattr(e,'lineno',None) or 1);return result
    result['parse_status']='parsed'
    for n in tree.body:
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            start=min([n.lineno]+[d.lineno for d in n.decorator_list]);part=''.join(lines[start-1:n.end_lineno])
            try:
                refs=set()
                def walk(t):
                    refs.update(x.get_name() for x in t.get_symbols() if x.is_global() and x.is_referenced())
                    for c in t.get_children():walk(c)
                walk(symtable.symtable(part,'<unit>','exec'))
                refs=sorted(refs-set(dir(builtins))-{n.name})
            except (SyntaxError,ValueError,RecursionError):refs=['<unresolved>']
            result['symbols'].append({'name':n.name,'kind':type(n).__name__,'start':start,'end':n.end_lineno,'sha256':digest(part.encode()),'global_refs':refs,'fingerprint':fingerprint(n)})
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            for x in n.names:result['imports'].append({'module':x.name,'binding':x.asname or x.name.split('.')[0],'line':n.lineno})
        elif isinstance(n,ast.ImportFrom):
            for x in n.names:result['imports'].append({'module':'.'*n.level+(n.module or ''),'binding':x.asname or x.name,'member':x.name,'line':n.lineno})
        if isinstance(n,ast.Call):
            f=n.func
            if isinstance(f,ast.Name):name=f.id
            elif isinstance(f,ast.Attribute) and isinstance(f.value,ast.Name):name=f.value.id+'.'+f.attr
            else:name='<dynamic>'
            result['calls'].append({'target_hint':name,'line':n.lineno,'resolution':'unverified'})
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
            body=n.body
            if body and isinstance(body[0],ast.Expr) and isinstance(body[0].value,ast.Constant) and isinstance(body[0].value.value,str):body=body[1:]
            if len(body)==1 and (isinstance(body[0],ast.Pass) or isinstance(body[0],ast.Expr) and isinstance(body[0].value,ast.Constant) and body[0].value.value is Ellipsis):obs('empty_function',n.lineno)
        if isinstance(n,ast.Assert) and isinstance(n.test,ast.Constant) and n.test.value is True:obs('constant_true_assert',n.lineno)
        if isinstance(n,ast.ExceptHandler) and len(n.body)==1 and isinstance(n.body[0],ast.Pass):obs('empty_exception_handler',n.lineno)
    return result
def analyze(target,project,cache,only=()):
    files,skips=collect(target,only);records=[];hits=misses=0
    for rel,b in sorted(files):
        h=digest(b);ext=PurePosixPath(rel).suffix.lower();key=digest(encoded([PARSER,ext,h]))
        p=Path(cache)/(key+'.json')
        if p.exists():
            try:
                entry=load(p)
                if entry['key']!=key or entry['payload_hash']!=digest(encoded(entry['features'])):raise ValueError('bad cache')
                f=entry['features'];hits+=1
            except (OSError,ValueError,KeyError,TypeError):f=features(b,ext);misses+=1;save(p,{'key':key,'features':f,'payload_hash':digest(encoded(f))})
        else:
            f=features(b,ext);misses+=1;save(p,{'key':key,'features':f,'payload_hash':digest(encoded(f))})
        records.append({'path':rel,'sha256':h,'bytes':len(b),'file_id':digest(encoded([project,rel,h])),'features':f})
    model={'schema':SCHEMA,'parser':PARSER,'project':project,'scope':{'selected':sorted(only),'skips':skips},'files':records}
    ident=digest(encoded(model))
    return {**model,'model_id':ident,'observed_at':now(),'run':{'cache_hits':hits,'parsed_files':misses,'files_read':len(files),'bytes_read':sum(len(b) for _,b in files)},'limitations':['Static source metadata, no runtime or AI semantics','Imports and calls are hints, not resolved graph edges','JavaScript/JSX and TypeScript/TSX syntax via pinned local TypeScript parser; HTML token counts and JSON shape; other languages file-level only','Secret detection heuristic; local metadata is confidential']}
def validate(model):
    if model['schema']!=SCHEMA:raise ValueError('unsupported schema')
    body={k:model[k] for k in ('schema','parser','project','scope','files')}
    if digest(encoded(body))!=model['model_id']:raise ValueError('model digest mismatch')
    return model
def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('target');p.add_argument('--project',required=True);p.add_argument('--cache',default='cache');p.add_argument('--only',nargs='*',default=[]);p.add_argument('--out',required=True);a=p.parse_args()
    m=analyze(a.target,a.project,a.cache,a.only);save(a.out,m);print(json.dumps({'model_id':m['model_id'],**m['run']}))
if __name__=='__main__':main()
