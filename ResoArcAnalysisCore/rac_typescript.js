// Pinned TypeScript syntax parser (no execution, no project loading, no resolution).
const fs=require('fs'),ts=require('./parser-tools/node_modules/typescript');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const src=input.source;
const kinds={'.js':ts.ScriptKind.JS,'.jsx':ts.ScriptKind.JSX,'.ts':ts.ScriptKind.TS,'.tsx':ts.ScriptKind.TSX};
const ext=input.ext,tree=ts.createSourceFile('input'+ext,src,ts.ScriptTarget.Latest,true,kinds[ext]);
if(tree.parseDiagnostics.length){
 process.stdout.write(JSON.stringify({status:'parse_failed_or_unsupported',version:ts.version,diagnostic_count:tree.parseDiagnostics.length}));process.exit(0)
}
const units=[],imports=[],calls=[],seen=new Set();
function line(pos){return tree.getLineAndCharacterOfPosition(pos).line+1}
function name(n){return n&&ts.isIdentifier(n)?n.text:null}
function unit(n,id,kind){if(!id)return;const a=n.getStart(tree),b=n.getEnd(),key=a+':'+b;if(seen.has(key))return;seen.add(key);units.push({name:id,kind,start:line(a),end:line(Math.max(a,b-1)),range:[a,b]})}
function walk(n,depth=0){
 if(depth>300)return;
 if(ts.isFunctionDeclaration(n)||ts.isClassDeclaration(n)||ts.isMethodDeclaration(n))unit(n,name(n.name),ts.SyntaxKind[n.kind]);
 if(ts.isVariableDeclaration(n)&&n.initializer&&(ts.isArrowFunction(n.initializer)||ts.isFunctionExpression(n.initializer)||ts.isClassExpression(n.initializer)))unit(n,name(n.name),ts.SyntaxKind[n.initializer.kind]);
 if(ts.isInterfaceDeclaration(n)||ts.isTypeAliasDeclaration(n))unit(n,name(n.name),ts.SyntaxKind[n.kind]);
 if(ts.isImportDeclaration(n)&&ts.isStringLiteral(n.moduleSpecifier)){
  const m=n.moduleSpecifier.text,ic=n.importClause;
  if(ic&&ic.name)imports.push({module:m,binding:ic.name.text,line:line(n.getStart(tree))});
  if(ic&&ic.namedBindings){const b=ic.namedBindings;if(ts.isNamespaceImport(b))imports.push({module:m,binding:b.name.text,line:line(n.getStart(tree))});else for(const el of b.elements)imports.push({module:m,binding:el.name.text,line:line(n.getStart(tree))});}
 }
 if(ts.isCallExpression(n)){
  let c=n.expression,h='<dynamic>';
  if(ts.isIdentifier(c))h=c.text;
  else if(ts.isPropertyAccessExpression(c)&&ts.isIdentifier(c.expression))h=c.expression.text+'.'+c.name.text;
  calls.push({target_hint:h,line:line(n.getStart(tree)),resolution:'unverified'});
 }
 ts.forEachChild(n,c=>walk(c,depth+1));
}
walk(tree);
process.stdout.write(JSON.stringify({status:ext.startsWith('.ts')?'parsed_ts':'parsed_js',version:ts.version,mode:'syntax_only',units,imports,calls}));
