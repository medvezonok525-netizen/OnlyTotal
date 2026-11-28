const fs=require('fs'),path=require('path');
const load=n=>JSON.parse(fs.readFileSync(path.join(__dirname,'..','databases',n),'utf8'));
const perms=load('suspicious_permissions.json'),fileRules=load('suspicious_files.json'),stringRules=load('suspicious_strings.json'),known=load('known_components.json'),hashDb=load('malware_signatures.json');
function analyze(entries){
 const findings=[],permissions=new Set(),urls=new Set(),strings=[];
 const add=(severity,title,description,p)=>findings.push({severity,title,description,path:p||'package'});
 for(const e of entries){
  const p=e.path, low=p.toLowerCase();
  if(/(^|\/)androidmanifest\.xml$/i.test(p)){
   const txt=e.text||'';
   for(const m of txt.matchAll(/android\.permission\.[A-Z0-9_]+/g))permissions.add(m[0]);
  }
  for(const r of fileRules.patterns){try{if(new RegExp(r.regex,'i').test(p))add(r.severity,'File path indicator',r.reason,p)}catch{}}
  if(e.text){
   for(const r of stringRules.patterns){try{const re=new RegExp(r.regex,'ig');let m,count=0;while((m=re.exec(e.text))&&count++<4){if(r.reason==='Embedded URL'){urls.add(m[0].replace(/[),.;]+$/,''));continue}if(r.reason==='Embedded IPv4-like string')continue;add(r.severity,'Code/string indicator',r.reason+' · '+m[0].slice(0,100),p)}}catch{}}
   const longEncoded=(e.text.match(/[A-Za-z0-9+/]{160,}={0,2}/g)||[]).length;
   if(longEncoded)add('medium','Possible encoded payload',`${longEncoded} long Base64-like string(s); may also be legitimate data`,p);
  }
 }
 for(const p of permissions){if(perms.high.includes(p))add('high','Sensitive Android permission',p);else if(perms.medium.includes(p))add('medium','Sensitive Android permission',p)}
 const hashes=entries.filter(e=>e.sha256).map(e=>({path:e.path,sha256:e.sha256}));
 for(const h of hashes){if(hashDb.sha256.includes(h.sha256))add('high','Known hash indicator','SHA-256 matches locally configured indicator',h.path)}
 // Second pass: correlate multiple high-impact permissions and indicators.
 const highPerms=[...permissions].filter(p=>perms.high.includes(p));
 if(highPerms.length>=3)add('high','Permission combination','Three or more high-risk permissions occur together; inspect app purpose');
 const knownHints=[];
 for(const e of entries){if(e.text)for(const prefix of Object.keys(known.components)){if(e.text.includes(prefix))knownHints.push(prefix)}}
 return {findings,permissions:[...permissions].sort(),urls:[...urls].slice(0,100),hashes,knownHints:[...new Set(knownHints)],passes:['Permission inventory','File and path inspection','String and code indicators','Second-pass correlation']};
}
function score(findings){let n=0;for(const f of findings)n+=f.severity==='high'?25:f.severity==='medium'?10:f.severity==='low'?3:1;return Math.min(100,n)}
module.exports={analyze,score};