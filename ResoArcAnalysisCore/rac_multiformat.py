"""RAC multi-format adapter, local only. JavaScript/JSX, TypeScript/TSX, HTML, JSON.
No Java grammar claim; unsupported inputs remain file-level."""
import os,subprocess,json,hashlib,re
from pathlib import Path
from html.parser import HTMLParser
from collections import Counter
ROOT=Path(__file__).resolve().parent
def sha(s):return hashlib.sha256(s.encode('utf8')).hexdigest()
def parser_tag():
    p=ROOT/'parser-tools/node_modules/typescript/package.json'
    try:return 'typescript-'+str(json.loads(p.read_text(encoding='utf8'))['version'])
    except (OSError,ValueError,KeyError):return 'typescript-unavailable'
class HTMLShape(HTMLParser):
    def __init__(self):super().__init__(convert_charrefs=True);self.tags=Counter();self.controls=Counter();self.forms=0
    def handle_starttag(self,tag,attrs):
        self.tags[tag]+=1
        if tag=='form':self.forms+=1
        if tag in ('input','button','select','textarea'):self.controls[tag]+=1
    def handle_startendtag(self,tag,attrs):self.handle_starttag(tag,attrs)
def enrich(result,s,ext):
    if ext in ('.js','.jsx','.ts','.tsx'):
        try:
            proc=subprocess.run(['node',str(ROOT/'rac_typescript.js')],input=json.dumps({'source':s,'ext':ext},ensure_ascii=True),encoding='utf8',capture_output=True,timeout=12,check=True,cwd=ROOT)
            if len(proc.stdout)>8*1024*1024:raise ValueError('parser output bound')
            p=json.loads(proc.stdout)
        except (OSError,ValueError,subprocess.SubprocessError):
            result['parse_status']='parser_unavailable_or_failed';return result
        result['parse_status']=p['status'];result['format_metadata']={'parser':'typescript','version':p.get('version'),'mode':p.get('mode')}
        if p['status'] not in ('parsed_js','parsed_ts'):return result
        # TypeScript ranges use UTF-16 code units; hash the exact source slice.
        raw=s.encode('utf-16-le')
        units=[]
        for u in p['units']:
            a,b=u['range'];part=raw[a*2:b*2].decode('utf-16-le')
            units.append({'name':u['name'],'kind':u['kind'],'start':u['start'],'end':u['end'],'sha256':sha(part),'global_refs':['<unresolved_js_scope>'],'range_utf16':u['range']})
        result['symbols']=units or result['symbols']
        result['imports']=[{**i,'module':i['module'] if re.fullmatch(r'[A-Za-z0-9@._/\\-]{1,256}',i['module']) else '<redacted_module>'} for i in p['imports']]
        result['calls']=p['calls']
    elif ext=='.html':
        h=HTMLShape();h.feed(s);h.close()
        result['parse_status']='html_tokenized'
        result['format_metadata']={'tags':dict(h.tags),'controls':dict(h.controls),'forms':h.forms,'validation':'tokenization_only'}
    elif ext=='.json':
        try:v=json.loads(s)
        except (ValueError,RecursionError):result['parse_status']='json_parse_failed';return result
        counts=Counter();stack=[(v,0)];depth=0
        while stack:
            x,d=stack.pop();depth=max(d,depth);counts[type(x).__name__]+=1
            if isinstance(x,dict):stack.extend((a,d+1) for a in x.values())
            elif isinstance(x,list):stack.extend((a,d+1) for a in x)
        result['parse_status']='json_parsed';result['format_metadata']={'root_type':type(v).__name__,'type_counts':dict(counts),'max_depth':depth}
    return result
