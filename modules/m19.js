/* Module 19: Malware analysis, from the defender's side
   Taught as triage and detection: what a file is, what it is likely to do, and how to turn that into blocks and detections.
   No sample here is real malware. Every "sample" is a few kilobytes of bytes generated in this file, built to show what
   analysts look for. Domains use the reserved .example TLD; addresses come from RFC 5737 documentation ranges.
   Sources: Lenny Zeltser's four stages; NIST SP 800-83 Rev. 1; YARA and YARA-X docs (YARA-X 1.0 stable, June 2025);
   Mandiant FLARE's capa and FLOSS; Microsoft Learn (macros from the internet blocked by default, Autoruns);
   MITRE ATT&CK v19 technique pages (checked December 2026). */
{
const {esc,h,$,$$}=CFM;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const ZEL='https://zeltser.com/mastering-4-stages-of-malware-analysis/';
const N83='https://csrc.nist.gov/pubs/sp/800/83/r1/final';
const YDOC='https://yara.readthedocs.io/en/stable/writingrules.html';
const YX='https://virustotal.github.io/yara-x/blog/yara-x-is-stable';
const YXD='https://virustotal.github.io/yara-x/docs/writing_rules/differences-with-yara/';
const CAPA='https://github.com/mandiant/capa';
const FLOSS='https://github.com/mandiant/flare-floss';
const PEF='https://learn.microsoft.com/en-us/windows/win32/debug/pe-format';
const MACRO='https://learn.microsoft.com/en-us/microsoft-365-apps/security/internet-macros-blocked';
const AUTOR='https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns';
const VTP='https://docs.virustotal.com/docs/private-scanning';
const CHEF='https://gchq.github.io/CyberChef/';
const SIGS='https://filesig.search.org/';

/* ---------- synthetic corpus ---------- */
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)&255};
const A=s=>[...s].map(c=>c.charCodeAt(0)&255);
const W=s=>[...s].flatMap(c=>[c.charCodeAt(0)&255,0]);
const RUN='Software\\Microsoft\\Windows\\CurrentVersion\\Run';
const DEC=x=>({hex:[0x8A,0x04,0x0E,0x34,0x5C,0x88,0x04,0x0E,x]});
function pe(seed,size,{packed=false,secs=['.text','.rdata','.data','.rsrc'],parts=[]}){
  const r=rng(seed),b=new Uint8Array(size);
  b[0]=0x4D;b[1]=0x5A;b[2]=0x90;b[0x3C]=0x80;
  A('This program cannot be run in DOS mode.\r\r\n$').forEach((x,i)=>b[0x4E+i]=x);
  A('PE\0\0').forEach((x,i)=>b[0x80+i]=x);b[0x84]=0x4C;b[0x85]=0x01;b[0x86]=secs.length;b[0x94]=0xE0;
  secs.forEach((s,i)=>A(s).forEach((x,j)=>b[0x178+i*40+j]=x));
  for(let i=0x400;i<size;i++)b[i]=packed?r():(i%4096<3000?0x80|(r()&63):0);
  let p=0x1000;
  for(const part of parts){const bytes=typeof part==='string'?A(part):part.w?W(part.w):part.hex;
    p+=packed?40+(r()&63):180+(r()&255);if(p+bytes.length+2>=size)break;bytes.forEach((x,i)=>b[p+i]=x);p+=bytes.length;b[p++]=0;if(part.w)b[p++]=0}
  return b}
const txt=s=>new Uint8Array(A(s));
function zip(seed,size){const r=rng(seed),b=new Uint8Array(size);for(let i=0;i<size;i++)b[i]=r();
  [...A('PK\x03\x04\x14\x00\x06\x00\x08\x00'),...Array(16).fill(0),0x13,0,0,0,...A('[Content_Types].xml')].forEach((x,i)=>b[i]=x);return b}
const PACKIMP=['KERNEL32.DLL','LoadLibraryA','GetProcAddress','VirtualProtect','ExitProcess'];
const CORPUS=[
 {n:'Q3_invoice.pdf.exe',fam:'NightOwl',what:'NightOwl loader, sent as an email attachment',b:()=>pe(11,49152,{parts:['Mozilla/4.0 (compatible; NightOwl/2.3)','http://cdn-sync.example/gate.php','Global\\nowl_5512',RUN,'OneDriveSync','C:\\Users\\Public\\owlsvc.exe','InternetOpenUrlA','HttpSendRequestA','CreateMutexA','RegSetValueExA','CopyFileA',DEC(0x41)]})},
 {n:'nightowl_a.exe',fam:'NightOwl',what:'Older NightOwl build',b:()=>pe(12,45056,{parts:['Mozilla/4.0 (compatible; NightOwl/2.1)','http://update-check.example/gate.php','Global\\nowl_7731',RUN,'InternetOpenUrlA','CreateMutexA','RegSetValueExA',DEC(0x41)]})},
 {n:'nightowl_b.exe',fam:'NightOwl',what:'NightOwl build that contacts an IP address',b:()=>pe(13,47104,{parts:['Mozilla/4.0 (compatible; NightOwl/2.2)','http://203.0.113.45/gate.php','Global\\nowl_9020',RUN,'InternetOpenUrlA','CreateMutexA',DEC(0x47)]})},
 {n:'svc_cache.dll',fam:'NightOwl',what:'NightOwl, packed with UPX',b:()=>pe(14,40960,{packed:true,secs:['UPX0','UPX1','.rsrc'],parts:PACKIMP})},
 {n:'lockpick.exe',fam:'Lockpick',what:'Lockpick ransomware',b:()=>pe(15,61440,{parts:['vssadmin delete shadows /all /quiet','CryptGenKey','CryptEncrypt','FindFirstFileW','FindNextFileW','MoveFileExW',{w:'.lockpk'},{w:'README_RESTORE.txt'}]})},
 {n:'README_RESTORE.txt',fam:'Lockpick',what:'Lockpick ransom note',b:()=>txt('YOUR FILES HAVE BEEN ENCRYPTED.\r\nEvery document now ends in .lockpk and cannot be opened.\r\nTo get them back, visit http://lockpick-help.example and enter your ID: 4F2A-99C1.\r\nDo not rename the files or use recovery tools.\r\n')},
 {n:'acme_updater.exe',fam:null,what:'Legitimate auto-updater (signed)',b:()=>pe(21,53248,{parts:['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AcmeUpdater/5.4','http://updates.acme.example/latest.json',RUN,'AcmeUpdater','InternetOpenUrlW','WinVerifyTrust','RegSetValueExW']})},
 {n:'backup_agent.exe',fam:null,what:'Legitimate backup agent',b:()=>pe(22,57344,{parts:['vssadmin create shadow /for=C:','CryptGenKey','CryptEncrypt','FindFirstFileW','FindNextFileW',{w:'BackupSet.bak'}]})},
 {n:'tiny_tool.exe',fam:null,what:'Legitimate utility, packed with UPX to save space',b:()=>pe(23,36864,{packed:true,secs:['UPX0','UPX1','.rsrc'],parts:[...PACKIMP,'TinyTool 1.4']})},
 {n:'Q3_report.pdf',fam:null,what:'Ordinary PDF report',b:()=>txt('%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Annots [<< /A << /S /URI /URI (http://www.acme.example/q3) >> >>] >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n')},
 {n:'install.sh',fam:null,what:'Vendor install script',b:()=>txt('#!/bin/sh\n# Acme CLI installer\nset -e\ncurl -fsSL http://get.acme.example/cli.tar.gz | tar xz -C /usr/local/bin\necho "Installed acme"\n')},
 {n:'handbook.docx',fam:null,what:'Word document (a compressed ZIP container)',b:()=>zip(31,12288)}];
const BYTES={};const bytesOf=n=>BYTES[n]||(BYTES[n]=CORPUS.find(c=>c.n===n).b());
const L1=b=>{let s='';for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode.apply(null,b.subarray(i,i+8192));return s};
const STR={};const strOf=n=>STR[n]||(STR[n]=L1(bytesOf(n)));

/* ---------- triage ---------- */
const MAGIC=[[[0x4D,0x5A],'Windows executable (PE)',['exe','dll','sys','scr','cpl','ocx']],[[0x7F,0x45,0x4C,0x46],'Linux executable (ELF)',['','so','elf','bin','o']],[[0x25,0x50,0x44,0x46],'PDF document',['pdf']],[[0x50,0x4B,0x03,0x04],'ZIP container (also DOCX, XLSX, PPTX, JAR, APK)',['zip','docx','xlsx','pptx','jar','apk','odt']],[[0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1],'OLE2 compound file (old Office, MSI)',['doc','xls','ppt','msi']],[[0x4C,0,0,0,1,0x14,2,0],'Windows shortcut (LNK)',['lnk']],[[0x89,0x50,0x4E,0x47],'PNG image',['png']],[[0xFF,0xD8,0xFF],'JPEG image',['jpg','jpeg']],[[0x1F,0x8B],'gzip archive',['gz','tgz']],[[0x23,0x21],'Script with a shebang line',['sh','py','pl','']],[[0xCF,0xFA,0xED,0xFE],'macOS executable (Mach-O)',['','dylib']]];
function magic(b){for(const [sig,t,ex] of MAGIC)if(sig.every((x,i)=>b[i]===x))return{t,ex};
  let pr=0;const n=Math.min(b.length,4096);for(let i=0;i<n;i++){const x=b[i];if(x===9||x===10||x===13||(x>31&&x<127))pr++}
  return n&&pr/n>0.95?{t:'Plain text',ex:['txt','log','csv','md','ps1','js','vbs','bat','cmd','html','json','xml','']}:{t:'Unknown binary data',ex:null}}
function entropy(b,s=0,e=b.length){if(e<=s)return 0;const c=new Array(256).fill(0);for(let i=s;i<e;i++)c[b[i]]++;let H=0;const n=e-s;for(const x of c)if(x){const p=x/n;H-=p*Math.log2(p)}return H}
function strings(b,min=6,cap=4194304){const out=[],n=Math.min(b.length,cap);let s='';
  for(let i=0;i<n;i++){const x=b[i];if(x>31&&x<127)s+=String.fromCharCode(x);else{if(s.length>=min)out.push(s);s=''}}if(s.length>=min)out.push(s);
  for(let i=0;i<n-1;){let w='',j=i;while(j<n-1&&b[j]>31&&b[j]<127&&b[j+1]===0){w+=String.fromCharCode(b[j]);j+=2}if(w.length>=min){out.push(w+'  (UTF-16)');i=j}else i++}
  return out}
const IND=[[/https?:\/\/[^\s"'<>)]+/i,'URL'],[/\b(?:\d{1,3}\.){3}\d{1,3}\b/,'IP address'],[/CurrentVersion\\Run/i,'Run key (autostart)'],[/^Global\\/,'Named mutex'],[/vssadmin\s+delete|shadowcopy\s+delete/i,'Deletes backups'],[/^(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread)$/,'Injection API'],[/^(InternetOpenUrl[AW]?|URLDownloadToFile[AW]?|HttpSendRequest[AW]?)$/,'Web API'],[/^(CryptEncrypt|CryptGenKey)$/,'Crypto API'],[/^(LoadLibraryA|GetProcAddress|VirtualProtect)$/,'Loader API'],[/powershell.*-e(nc|ncodedcommand)?\s/i,'Encoded PowerShell'],[/^[A-Z]:\\Users\\Public\\/i,'Odd file path']];
const tagOf=s=>{for(const [re,t] of IND)if(re.test(s.replace(/  \(UTF-16\)$/,'')))return t;return null};
const defang=s=>s.replace(/^(\w+):\/\/([^\/]+)/,(m,p,host)=>p.replace(/t/gi,'x')+'://'+host.replace(/\./g,'[.]'));
function peSections(b){if(b[0]!==0x4D||b[1]!==0x5A||b.length<0x40)return[];const o=b[0x3C]|b[0x3D]<<8|b[0x3E]<<16|b[0x3F]<<24;
  if(o<0||o+24>b.length||b[o]!==0x50||b[o+1]!==0x45||b[o+2]||b[o+3])return[];const ns=b[o+6]|b[o+7]<<8,opt=b[o+20]|b[o+21]<<8,st=o+24+opt,out=[];
  for(let i=0;i<Math.min(ns,24);i++){const p=st+i*40;if(p+8>b.length)break;let s='';for(let j=0;j<8&&b[p+j];j++)s+=String.fromCharCode(b[p+j]);out.push(s)}return out}
function analyse(name,b){
  const m=magic(b),ext=(/\.([A-Za-z0-9]{1,5})$/.exec(name)||[,''])[1].toLowerCase(),dbl=/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip)\.(exe|scr|com|pif|js|jse|vbs|vbe|bat|cmd|lnk|hta|iso|img)$/i.test(name);
  const blocks=64,step=Math.max(1,Math.ceil(b.length/blocks)),ent=[];for(let i=0;i<b.length;i+=step)ent.push(entropy(b,i,Math.min(b.length,i+step)));
  const H=entropy(b),secs=peSections(b),str=strings(b),hits=str.map(s=>[s,tagOf(s)]).filter(x=>x[1]);
  const notes=[];
  if(m.ex&&ext&&!m.ex.includes(ext))notes.push(['bad',`The name says .${ext}, but the first bytes say ${m.t}. A disguised file type is a strong warning sign (ATT&CK <a href="${ATT('T1036/007')}">T1036.007</a> for double extensions).`]);
  if(dbl)notes.push(['bad','Double extension: Windows hides known extensions by default, so the user sees only the first one.']);
  const packer=secs.some(s=>/^UPX/.test(s));
  if(packer)notes.push(['warn',`Section names ${secs.filter(s=>/^UPX/.test(s)).join(', ')} come from the UPX packer. Packing hides strings and code (<a href="${ATT('T1027/002')}">T1027.002</a>), but legitimate tools are packed too: it is a reason to look closer, not a verdict.`]);
  if(H>7.2&&!packer)notes.push(['warn',m.t.startsWith('ZIP')||m.t.startsWith('gzip')||/image/.test(m.t)?'High entropy, which is normal for compressed formats.':'High entropy across the file suggests compressed or encrypted content.']);
  const tags=[...new Set(hits.map(x=>x[1]))];
  if(tags.includes('Run key (autostart)'))notes.push(['warn',`Contains a Run key path: it may set itself to start at logon (<a href="${ATT('T1547/001')}">T1547.001</a>).`]);
  if(tags.includes('Deletes backups'))notes.push(['bad',`Contains a command that deletes shadow copies, a common ransomware step (<a href="${ATT('T1490')}">T1490</a>).`]);
  if(tags.includes('Crypto API')&&!tags.includes('Deletes backups'))notes.push(['info','Uses Windows crypto APIs. Backup and security tools do too; it matters only alongside other signs.']);
  if(!notes.length)notes.push(['info','Nothing stands out in a quick static look. That is not the same as safe: check the hash against threat intelligence and watch behaviour in a sandbox if the file came from an untrusted source.']);
  return{name,size:b.length,type:m.t,ext,dbl,H,ent,secs,str,hits,notes,packer,mismatch:!!(m.ex&&ext&&!m.ex.includes(ext))}}
const entSvg=ent=>{const w=520,hh=80,top=18,bw=w/ent.length,y72=top+hh-7.2/8*hh,T=(x,y,t,a='start')=>`<text x="${x}" y="${y}" text-anchor="${a}" style="font:12px Inter,sans-serif;fill:var(--muted);stroke:var(--panel)">${t}</text>`;return`<svg viewBox="0 0 ${w} ${top+hh+20}" style="width:100%;max-width:520px;display:block;margin:10px 0" role="img" aria-label="Entropy across the file, block by block">${ent.map((e,i)=>`<rect x="${(i*bw).toFixed(2)}" y="${(top+hh-e/8*hh).toFixed(1)}" width="${Math.max(1,bw-1).toFixed(2)}" height="${(e/8*hh).toFixed(1)}" fill="${e>7.2?'var(--red)':'var(--ip)'}"/>`).join('')}<line x1="0" x2="${w}" y1="${y72}" y2="${y72}" stroke="var(--muted)" stroke-dasharray="3 3"/>${T(0,12,'Entropy per block (red: above 7.2 bits per byte)')}${T(0,top+hh+16,'start of file')}${T(w,top+hh+16,'end','end')}</svg>`};
const hexHead=b=>CFM.hexdump([...b.subarray(0,64)]);
function triage(box){
  box.className='panel';
  box.innerHTML=`<h3>Triage a file in your browser</h3><p class="mini" style="margin:0 0 8px">Pick a built-in sample or one of your own files. Everything runs on this page; nothing is uploaded. These samples are harmless bytes built to look like real cases.</p>
<div class="row" style="margin-bottom:8px"><select class="ts mono" aria-label="Built-in sample" style="min-width:0;flex:1 1 220px">${CORPUS.map(c=>`<option>${esc(c.n)}</option>`).join('')}</select><label class="toggle" style="font-family:Inter,sans-serif;display:inline-flex;align-items:center;gap:6px;cursor:pointer;padding:4px 12px;min-width:0">Your own file<input type="file" class="tf" style="position:absolute;width:1px;height:1px;opacity:0"></label></div>
<div class="tout" aria-live="polite"></div>`;
  const out=$('.tout',box);
  const show=async(name,b)=>{const a=analyse(name,b);let hash='';try{const d=await crypto.subtle.digest('SHA-256',b);hash=[...new Uint8Array(d)].map(x=>x.toString(16).padStart(2,'0')).join('')}catch(e){hash=CFM.sha256([...b])}
    a.hash=hash;
    const col={bad:'var(--red)',warn:'var(--app)',info:'var(--muted)'};
    out.innerHTML=`<div class="tablebox"><table class="stack"><tbody>
<tr><td><b>File</b></td><td class="mono" style="overflow-wrap:anywhere">${esc(name)} · ${b.length.toLocaleString()} bytes</td></tr>
<tr><td><b>SHA-256</b></td><td class="mono" style="overflow-wrap:anywhere;font-size:12px">${hash}</td></tr>
<tr><td><b>Real type</b></td><td>${esc(a.type)}${a.mismatch?' <b class="no">does not match the name</b>':''}</td></tr>
<tr><td><b>Entropy</b></td><td>${a.H.toFixed(2)} bits per byte (0 = all the same byte, 8 = looks random)</td></tr>
${a.secs.length?`<tr><td><b>PE sections</b></td><td class="mono">${a.secs.map(esc).join(' ')}</td></tr>`:''}</tbody></table></div>
${entSvg(a.ent)}
<h4 style="margin:12px 0 4px">What stands out</h4><ul style="margin:0 0 8px;padding-left:20px">${a.notes.map(([k,t])=>`<li style="color:${col[k]}"><span style="color:var(--ink)">${t}</span></li>`).join('')}</ul>
<h4 style="margin:12px 0 4px">Interesting strings (${a.hits.length} of ${a.str.length})</h4>
${a.hits.length?`<div class="tablebox"><table class="stack"><tbody>${a.hits.slice(0,25).map(([s,t])=>`<tr><td>${esc(t)}</td><td class="mono" style="overflow-wrap:anywhere;font-size:12px">${esc(t==='URL'?defang(s):s)}</td></tr>`).join('')}</tbody></table></div><p class="mini">URLs are shown defanged (hxxp, [.]) so nobody clicks them by accident.</p>`:'<p class="mini">None of the patterns this page looks for.</p>'}
<details><summary>First 64 bytes</summary><pre class="mono" style="font-size:12px;overflow:auto">${esc(hexHead(b))}</pre></details>
<details><summary>All strings (first 200)</summary><pre class="mono" style="font-size:12px;overflow:auto;max-height:260px">${esc(a.str.slice(0,200).join('\n'))}</pre></details>`;
    return a};
  $('.ts',box).onchange=e=>show(e.target.value,bytesOf(e.target.value));
  $('.tf',box).onchange=async e=>{const f=e.target.files[0];if(!f)return;if(f.size>50*1048576){out.innerHTML='<p class="no">That file is over 50 MB; pick a smaller one.</p>';return}
    out.innerHTML='<p class="mini">Reading…</p>';show(f.name,new Uint8Array(await f.arrayBuffer()))};
  box._show=n=>show(n,bytesOf(n));show(CORPUS[0].n,bytesOf(CORPUS[0].n));
}
const triageTest=async box=>{const f=[];
  let a=await box._show('Q3_invoice.pdf.exe');if(a.mismatch||!a.dbl)f.push('triage: invoice should flag a double extension (its real extension, .exe, matches)');
  if(!a.hits.some(x=>x[1]==='Run key (autostart)'))f.push('triage: invoice Run key not found');
  if(a.hash!==CFM.sha256([...bytesOf('Q3_invoice.pdf.exe')]))f.push('triage: Web Crypto hash differs from CFM.sha256');
  a=await box._show('svc_cache.dll');if(!a.packer||a.H<7.5)f.push('triage: packed DLL should show UPX and high entropy');
  a=await box._show('Q3_report.pdf');if(a.mismatch||a.type!=='PDF document')f.push('triage: PDF misidentified');
  a=await box._show('handbook.docx');if(a.mismatch||!a.type.startsWith('ZIP')||a.packer)f.push('triage: DOCX should be a ZIP, not packed');
  a=await box._show('lockpick.exe');if(!a.str.some(x=>x.startsWith('.lockpk')))f.push('triage: UTF-16 strings not extracted');
  if(defang('http://cdn-sync.example/gate.php')!=='hxxp://cdn-sync[.]example/gate.php')f.push('triage: defang wrong: '+defang('http://cdn-sync.example/gate.php'));
  await box._show('Q3_invoice.pdf.exe');return f};

/* ---------- YARA subset ---------- */
function ylex(src){const T=[];let i=0,line=1;const err=m=>{throw new Error(`Line ${line}: ${m}`)};
  while(i<src.length){const c=src[i];
    if(c==='\n'){line++;i++;continue}if(/\s/.test(c)){i++;continue}
    if(src.startsWith('//',i)){while(i<src.length&&src[i]!=='\n')i++;continue}
    if(src.startsWith('/*',i)){const e=src.indexOf('*/',i+2);if(e<0)err('unclosed comment');line+=(src.slice(i,e).match(/\n/g)||[]).length;i=e+2;continue}
    const prev=T[T.length-1];
    if(c==='{'&&prev&&prev.v==='='){const e=src.indexOf('}',i);if(e<0)err('unclosed hex string');T.push({k:'hex',v:src.slice(i+1,e),line});line+=(src.slice(i,e).match(/\n/g)||[]).length;i=e+1;continue}
    if(c==='/'&&prev&&prev.v==='='){let j=i+1,s='';while(j<src.length&&src[j]!=='/'){if(src[j]==='\\'){s+=src[j]+src[j+1];j+=2;continue}if(src[j]==='\n')err('unclosed regular expression');s+=src[j++]}j++;let fl='';while(/[is]/.test(src[j]||'')){fl+=src[j++]}T.push({k:'re',v:s,fl,line});i=j;continue}
    if(c==='"'){let j=i+1,s='';while(j<src.length&&src[j]!=='"'){if(src[j]==='\n')err('unclosed text string');if(src[j]==='\\'){const n=src[j+1];if(n==='x'){s+=String.fromCharCode(parseInt(src.substr(j+2,2),16));j+=4;continue}s+=n==='n'?'\n':n==='t'?'\t':n==='r'?'\r':n;j+=2;continue}s+=src[j++]}T.push({k:'str',v:s,line});i=j+1;continue}
    let m;
    if((m=/^[$#@][A-Za-z0-9_]*\*?/.exec(src.slice(i)))){T.push({k:'sid',v:m[0],line});i+=m[0].length;continue}
    if((m=/^(0x[0-9a-fA-F]+|\d+)(KB|MB)?/.exec(src.slice(i)))){let v=m[1].startsWith('0x')?parseInt(m[1],16):parseInt(m[1],10);if(m[2])v*=m[2]==='KB'?1024:1048576;T.push({k:'num',v,line});i+=m[0].length;continue}
    if((m=/^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i)))){T.push({k:'id',v:m[0],line});i+=m[0].length;continue}
    if((m=/^(==|!=|<=|>=|\.\.|[{}()=:,<>])/.exec(src.slice(i)))){T.push({k:'p',v:m[0],line});i+=m[0].length;continue}
    err(`unexpected character "${c}"`)}
  return T}
const reEsc=x=>'\\x'+x.toString(16).padStart(2,'0');
function hexRe(src,line){const s=src.replace(/\s+/g,' ').trim();let out='',i=0;const err=m=>{throw new Error(`Line ${line}: hex string: ${m}`)};
  while(i<s.length){const c=s[i];if(c===' '){i++;continue}
    if(c==='['){const e=s.indexOf(']',i);if(e<0)err('unclosed jump');const j=s.slice(i+1,e).replace(/\s/g,'');let m;
      if((m=/^(\d+)$/.exec(j)))out+=`[\\s\\S]{${m[1]}}`;else if((m=/^(\d*)-(\d*)$/.exec(j)))out+=`[\\s\\S]{${m[1]||0},${m[2]}}`;else err(`bad jump [${j}]`);i=e+1;continue}
    if(c==='('||c==='|')err('alternatives ( | ) are real YARA syntax but not supported in this simulator');
    const pr=s.substr(i,2);if(!/^[0-9A-Fa-f?]{2}$/.test(pr))err(`"${pr}" is not a hex byte`);
    if(pr==='??')out+='[\\s\\S]';else if(pr[1]==='?'){const hi=parseInt(pr[0],16);out+=`[${reEsc(hi*16)}-${reEsc(hi*16+15)}]`}
    else if(pr[0]==='?'){const lo=parseInt(pr[1],16);out+='(?:'+Array.from({length:16},(_,k)=>reEsc(k*16+lo)).join('|')+')'}
    else out+=reEsc(parseInt(pr,16));i+=2}
  if(!out)err('empty');return out}
function textRe(v,mods){const bytes=A(v);const asc=bytes.map(reEsc).join(''),wid=bytes.map(x=>reEsc(x)+'\\x00').join('');
  let src=mods.has('wide')?(mods.has('ascii')?`(?:${asc}|${wid})`:wid):asc;
  if(mods.has('fullword'))src=`(?<![A-Za-z0-9_])${src}(?![A-Za-z0-9_])`;return src}
function yparse(src){const T=ylex(src);let i=0;const rules=[];
  const pk=()=>T[i],nx=()=>T[i++],err=m=>{const t=T[Math.min(i,T.length-1)];throw new Error(`Line ${t?t.line:'?'}: ${m}`)};
  const want=v=>{const t=nx();if(!t||t.v!==v)err(`expected "${v}"${t?` but found "${t.v}"`:''}`);return t};
  while(i<T.length){while(pk()&&(pk().v==='private'||pk().v==='global'))i++;
    want('rule');const nm=nx();if(!nm||nm.k!=='id')err('expected a rule name');const rule={name:nm.v,meta:{},strs:[],cond:null};
    if(pk()&&pk().v===':'){i++;while(pk()&&pk().k==='id')i++}
    want('{');
    while(pk()&&pk().v!=='}'){const s=nx();if(s.k!=='id')err(`unexpected "${s.v}"`);want(':');
      if(s.v==='meta'){while(pk()&&pk().k==='id'&&T[i+1]&&T[i+1].v==='='){const k=nx().v;i++;const v=nx();rule.meta[k]=v.v}}
      else if(s.v==='strings'){while(pk()&&pk().k==='sid'&&pk().v[0]==='$'){const id=nx().v;if(id==='$'||id.endsWith('*'))err('give each string a name such as $a');if(rule.strs.some(x=>x.id===id))err(`duplicate string ${id}`);want('=');const v=nx();if(!v||!['str','hex','re'].includes(v.k))err(`${id} needs a "text", {hex} or /regex/ value`);
          const mods=new Set();while(pk()&&pk().k==='id'&&['nocase','wide','ascii','fullword','xor','base64','base64wide','private'].includes(pk().v)){const md=nx().v;if(['xor','base64','base64wide'].includes(md))err(`the ${md} modifier is real YARA but not supported in this simulator`);if(md!=='private')mods.add(md)}
          if(v.k!=='str'&&(mods.has('wide')||mods.has('nocase')&&v.k==='hex'))err(`${id}: that modifier does not apply to ${v.k==='hex'?'hex strings':'regular expressions'} here`);
          let re;if(v.k==='str'){if(!v.v)err(`${id} is empty`);re=textRe(v.v,mods)}else if(v.k==='hex')re=hexRe(v.v,v.line);else re=v.v;
          let rx;try{rx=new RegExp(re,'g'+(mods.has('nocase')||v.fl&&v.fl.includes('i')?'i':'')+(v.fl&&v.fl.includes('s')?'s':''))}catch(e){err(`${id}: ${e.message}`)}
          rule.strs.push({id,rx,src:v.k==='str'?`"${v.v}"`:v.k==='hex'?`{ ${v.v.trim()} }`:`/${v.v}/`,mods:[...mods]})}}
      else if(s.v==='condition'){const used=new Set();rule.cond=pexpr(rule,used);rule.strs.forEach(x=>{if(!used.has(x.id))err(`unreferenced string ${x.id}: YARA rejects strings the condition never uses`)})}
      else err(`unknown section "${s.v}"`)}
    want('}');if(!rule.cond)err(`rule ${rule.name} has no condition`);rules.push(rule)}
  if(!rules.length)throw new Error('No rule found. A rule starts with: rule Name {');
  return rules;
  function pexpr(rule,used){return por()
    function por(){let l=pand();while(pk()&&pk().v==='or'){i++;const r=pand(),a=l;l=c=>tru(a(c))||tru(r(c))}return l}
    function pand(){let l=pnot();while(pk()&&pk().v==='and'){i++;const r=pnot(),a=l;l=c=>tru(a(c))&&tru(r(c))}return l}
    function pnot(){if(pk()&&pk().v==='not'){i++;const a=pnot();return c=>!tru(a(c))}return pcmp()}
    function pcmp(){const l=prim();const t=pk();if(t&&['==','!=','<','>','<=','>='].includes(t.v)){i++;const r=prim(),op=t.v;return c=>{const a=num(l(c)),b=num(r(c));return op==='=='?a===b:op==='!='?a!==b:op==='<'?a<b:op==='>'?a>b:op==='<='?a<=b:a>=b}}return l}
    function setOf(){const t=pk();if(t&&t.v==='them'){i++;rule.strs.forEach(s=>used.add(s.id));return rule.strs.map(s=>s.id)}
      want('(');const ids=[];do{const s=nx();if(!s||s.k!=='sid'||s.v[0]!=='$')err('expected a string such as $a or $a*');
        const m=s.v.endsWith('*')?rule.strs.filter(x=>x.id.startsWith(s.v.slice(0,-1))):rule.strs.filter(x=>x.id===s.v);if(!m.length)err(`${s.v} matches no string`);m.forEach(x=>{used.add(x.id);ids.push(x.id)})}while(pk()&&pk().v===','&&i++);want(')');return ids}
    function prim(){const t=nx();if(!t)err('condition ended early');
      if(t.v==='('){const e=por();want(')');return e}
      if(t.v==='true')return()=>true;if(t.v==='false')return()=>false;
      if(t.v==='filesize')return c=>c.size;
      if(t.k==='num'&&!(pk()&&pk().v==='of'))return()=>t.v;
      if(t.k==='num'||['any','all','none'].includes(t.v)){want('of');const ids=setOf(),q=t.k==='num'?t.v:t.v;return c=>{const n=ids.filter(id=>c.m[id].length).length;return q==='any'?n>0:q==='all'?n===ids.length:q==='none'?n===0:n>=q}}
      if(/^uint(8|16|32)(be)?$/.test(t.v)){want('(');const e=por();want(')');const w=+t.v.match(/\d+/)[0]/8,be=t.v.endsWith('be');return c=>{const o=num(e(c));if(o<0||o+w>c.b.length)return 0;let v=0;for(let k=0;k<w;k++)v+=c.b[o+k]*2**(8*(be?w-1-k:k));return v}}
      if(t.k==='sid'){const id='$'+t.v.slice(1);if(t.v.endsWith('*'))err('wildcards work only inside "of ( )"');const s=rule.strs.find(x=>x.id===id);if(!s)err(`undefined string ${t.v}`);used.add(id);
        if(t.v[0]==='#')return c=>c.m[id].length;if(t.v[0]==='@')err('@offsets are real YARA but not supported here; use "$a at N"');
        if(pk()&&pk().v==='at'){i++;const e=prim();return c=>c.m[id].includes(num(e(c)))}
        if(pk()&&pk().v==='in'){i++;want('(');const a=prim();want('..');const b=prim();want(')');return c=>c.m[id].some(o=>o>=num(a(c))&&o<=num(b(c)))}
        return c=>c.m[id].length>0}
      err(`unexpected "${t.v}" in condition`)}
  }}
const tru=v=>typeof v==='number'?v!==0:!!v,num=v=>typeof v==='boolean'?+v:v;
function scan(rule,name){const s=strOf(name),b=bytesOf(name),m={};
  for(const x of rule.strs){const o=[];x.rx.lastIndex=0;let r;while((r=x.rx.exec(s))&&o.length<500){o.push(r.index);if(r[0].length===0)x.rx.lastIndex++}m[x.id]=o}
  return{hit:tru(rule.cond({b,size:b.length,m})),strs:Object.keys(m).filter(k=>m[k].length)}}
function runYara(src){const rules=yparse(src);const fams=new Set(rules.map(r=>r.meta.family?String(r.meta.family):'*'));
  const rows=CORPUS.map(c=>{const res=rules.map(r=>({r:r.name,...scan(r,c.n)}));const hit=res.some(x=>x.hit);
    const target=fams.has('*')?!!c.fam:fams.has(c.fam);return{c,res,hit,target}});
  const tp=rows.filter(r=>r.hit&&r.target).length,fp=rows.filter(r=>r.hit&&!r.target).length,fn=rows.filter(r=>!r.hit&&r.target).length;
  return{rules,rows,tp,fp,fn,fams}}
const YR={
broad:`rule Suspicious_HTTP
{
    strings:
        $a = "http://"
    condition:
        $a
}`,
upx:`rule Packed_UPX
{
    strings:
        $u0 = "UPX0"
        $u1 = "UPX1"
    condition:
        uint16(0) == 0x5A4D and all of ($u*)
}`,
api:`rule Lockpick_by_API
{
    meta:
        family = "Lockpick"
    strings:
        $c = "CryptEncrypt"
    condition:
        $c
}`,
owl:`rule NightOwl_Strings
{
    meta:
        family = "NightOwl"
        author = "you"
    strings:
        $ua    = "NightOwl/"
        $mutex = "Global\\\\nowl_"
        $gate  = "/gate.php"
    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and 2 of them
}`,
owlhex:`rule NightOwl_Decoder
{
    meta:
        family = "NightOwl"
        description = "XOR 0x5C decoding loop; the next instruction differs between builds"
    strings:
        $dec = { 8A 04 0E 34 5C 88 04 0E ?? }
    condition:
        uint16(0) == 0x5A4D and $dec
}`,
lock:`rule Lockpick_Ransomware
{
    meta:
        family = "Lockpick"
    strings:
        $vss  = "delete shadows" nocase
        $ext  = ".lockpk" wide ascii
        $note = "README_RESTORE" wide ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}`};
const YLAB={broad:'Too broad: "http://"',upx:'Packer only',api:'One API',owl:'NightOwl strings',owlhex:'NightOwl hex',lock:'Lockpick'};
function yaraLab(box){
  box.className='panel';
  box.innerHTML=`<h3>Write a YARA rule, test it on ${CORPUS.length} files</h3><p class="mini" style="margin:0 0 8px">A real subset of YARA syntax: text, hex and regex strings; nocase, wide, ascii and fullword; conditions with and, or, not, of, #count, at, filesize and uint16(0). Add <span class="mono">family = "..."</span> under meta to say which family the rule is meant to catch.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">${Object.keys(YR).map(k=>`<button type="button" class="toggle yp" data-k="${k}" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${YLAB[k]}</button>`).join('')}</div>
<textarea class="mono yt" rows="15" spellcheck="false" aria-label="YARA rule" style="width:100%;box-sizing:border-box;font-size:13px"></textarea>
<p class="fb ys" style="margin:6px 0"></p><div class="tablebox"><table class="stack"><thead><tr><th>File</th><th>What it really is</th><th>Strings found</th><th>Result</th></tr></thead><tbody class="yr"></tbody></table></div>`;
  const ta=$('.yt',box);
  const draw=()=>{let r;try{r=runYara(ta.value)}catch(e){$('.ys',box).className='fb ys no';$('.ys',box).textContent=e.message;$('.yr',box).innerHTML='';return null}
    const tgt=r.fams.has('*')?'any malicious file':[...r.fams].join(' or ');
    $('.ys',box).className='fb ys '+(r.fp===0&&r.tp>0?'ok':r.fp>=r.tp?'no':'');
    $('.ys',box).innerHTML=`Target: <b>${esc(tgt)}</b>. ${r.tp+r.fp} matches: ${r.tp} true positives, ${r.fp} false positives; missed ${r.fn}.`;
    $('.yr',box).innerHTML=r.rows.map(x=>{const lab=x.hit?(x.target?'TP':'FP'):(x.target?'missed':'');const s=[...new Set(x.res.flatMap(y=>y.strs))];
      return`<tr style="${x.c.fam?'box-shadow:inset 3px 0 0 var(--red)':''}"><td class="mono" style="font-size:12px;overflow-wrap:anywhere">${esc(x.c.n)}</td><td style="font-size:14px">${esc(x.c.what)}</td><td class="mono" style="font-size:12px">${s.map(esc).join(' ')||'·'}</td><td><b style="color:${lab==='TP'?'var(--tcp)':lab?'var(--red)':'var(--muted)'}">${lab||'·'}</b></td></tr>`}).join('');
    return{tp:r.tp,fp:r.fp,fn:r.fn}};
  ta.addEventListener('input',()=>{$$('.yp',box).forEach(x=>x.classList.remove('on'));draw()});
  box.addEventListener('click',e=>{const b=e.target.closest('.yp');if(!b)return;$$('.yp',box).forEach(x=>x.classList.toggle('on',x===b));ta.value=YR[b.dataset.k];draw()});
  ta.value=YR.owl;$('.yp[data-k="owl"]',box).classList.add('on');draw();box._run=v=>{ta.value=v;return draw()};
}
const yaraTest=box=>{const f=[],eq=(a,b)=>a&&a.tp===b[0]&&a.fp===b[1]&&a.fn===b[2];
  const exp={broad:[4,3,2],upx:[1,1,5],api:[1,1,1],owl:[3,0,1],owlhex:[3,0,1],lock:[1,0,1]};
  Object.entries(exp).forEach(([k,v])=>{const r=box._run(YR[k]);if(!eq(r,v))f.push(`yara: ${k} expected TP/FP/FN ${v}, got ${r?[r.tp,r.fp,r.fn]:'error: '+$('.ys',box).textContent}`)});
  let r=box._run(YR.lock.replace(/ wide ascii/g,''));if(!eq(r,[0,0,2]))f.push('yara: without "wide" Lockpick should be missed');
  r=box._run(YR.owlhex.replace('?? }','41 }'));if(!eq(r,[2,0,2]))f.push('yara: exact last byte should miss nightowl_b');
  r=box._run('rule t { meta: family = "NightOwl" strings: $a = "nowl_" condition: #a == 1 and $a in (0..65536) }');if(!eq(r,[3,0,1]))f.push('yara: #count / in failed '+JSON.stringify(r));
  r=box._run('rule t { strings: $a = "PE" condition: $a at 128 }');if(!r||r.tp+r.fp!==8)f.push('yara: "at" should find the PE header in all 8 executables');
  r=box._run('rule t { strings: $a = /owl(svc|_[0-9]{4})/ condition: $a }');if(!eq(r,[3,0,3]))f.push('yara: regex failed '+JSON.stringify(r));
  if(box._run('rule t { strings: $a = "x" $b = "y" condition: $a }')!==null)f.push('yara: unreferenced string should error');
  if(box._run('rule t { strings: $a = "x" condition: $b }')!==null)f.push('yara: undefined string should error');
  if(box._run('rule t { strings: $a = "x" xor condition: $a }')!==null)f.push('yara: xor should be reported unsupported');
  if(box._run('rule t { strings: $a = { 4D 5Z } condition: $a }')!==null)f.push('yara: bad hex should error');
  box._run(YR.owl);$$('.yp',box).forEach(x=>x.classList.toggle('on',x.dataset.k==='owl'));return f};

/* ---------- case lab ---------- */
const S='Q3_invoice.pdf.exe';
const LCMD={
help:{o:`Case 2291: a user reported an odd attachment.
The mail gateway kept a copy, and the sandbox has
already run it once. Nothing here can execute.

  ls, ls report, cat case-notes.txt
  file ${S}
  sha256sum ${S}
  strings -n 8 ${S}
  capa ${S}
  cat report/processes.txt
  cat report/network.txt
  cat report/files.txt
  cat report/registry.txt
  cat rules/nightowl.yar
  yara rules/nightowl.yar ${S}`},
ls:{o:`${S}  case-notes.txt  report/  rules/`},
'ls report':{o:'files.txt  network.txt  processes.txt  registry.txt'},
'cat case-notes.txt':{o:`Reported by: finance user, 09:12
Subject: "Q3 invoice - overdue"   From: billing@vendor-payments.example
User says: double-clicked the attachment, nothing seemed to happen.
Task: what is it, what did it do, and what do we block and hunt for?`},
['file '+S]:{o:`${S}: PE32 executable (GUI) Intel 80386, for MS Windows`,x:'The name ends in .pdf.exe, but this is a program. Windows hides known extensions by default, so the user saw "Q3_invoice.pdf".'},
'cat report/processes.txt':{o:`Sandbox run: Windows 11 VM, 5 minutes, simulated internet
PID   PARENT  IMAGE                        COMMAND LINE
4120  3988    OUTLOOK.EXE
5216  4120    Q3_invoice.pdf.exe           "C:\\Users\\analyst\\AppData\\Local\\Temp\\Q3_invoice.pdf.exe"
5340  5216    cmd.exe                      cmd.exe /c copy /y Q3_invoice.pdf.exe C:\\Users\\Public\\owlsvc.exe
5402  5216    reg.exe                      reg add HKCU\\${RUN} /v OneDriveSync /t REG_SZ /d C:\\Users\\Public\\owlsvc.exe /f
5517  5216    owlsvc.exe                   C:\\Users\\Public\\owlsvc.exe
Mutex created by 5216 and 5517: Global\\nowl_5512`,x:'Outlook started it, it copied itself somewhere every user can write, and set a Run value so it starts at each logon.'},
'cat report/network.txt':{o:`DNS   query  cdn-sync.example  A  ->  203.0.113.45
HTTP  POST   http://cdn-sync.example/gate.php   User-Agent: Mozilla/4.0 (compatible; NightOwl/2.3)
      repeated every 60 s (5 times during the run), 212-byte body each time
No other hosts contacted.`,x:'A regular check-in to the same URL is beaconing: the program is asking a command server for instructions.'},
'cat report/files.txt':{o:`CREATED  C:\\Users\\Public\\owlsvc.exe        49,152 bytes  same SHA-256 as the attachment
READ     C:\\Windows\\System32\\drivers\\etc\\hosts
No user documents were modified.`},
'cat report/registry.txt':{o:`SET  HKCU\\${RUN}\\OneDriveSync = "C:\\Users\\Public\\owlsvc.exe"`,x:'The value name imitates a real product to blend in.'},
['capa '+S]:{o:`ATT&CK Tactic        ATT&CK Technique
Command and Control  Application Layer Protocol::Web Protocols T1071.001
Persistence          Boot or Logon Autostart Execution::Registry Run Keys / Startup Folder T1547.001
Stealth              Obfuscated Files or Information T1027

Capability                                   Namespace
send HTTP request                            communication/http/client
create mutex                                 host-interaction/mutex
persist via Run registry key                 persistence/registry/run
encode data using XOR                        data-manipulation/encoding/xor
copy file                                    host-interaction/file-system/copy`,x:'capa reads the code statically and names capabilities. It agrees with what the sandbox saw, and adds the XOR decoding the sandbox could not show.'},
'cat rules/nightowl.yar':{o:YR.owl.replace(/\\\\/g,'\\\\')},
['yara rules/nightowl.yar '+S]:{o:`NightOwl_Strings ${S}`,x:'Your team\'s rule from the YARA section matches: this is a known family.'}};
const lfb=c=>{
  if(c==='sha256sum '+S)return{o:`${CFM.sha256([...bytesOf(S)])}  ${S}`,x:'A real SHA-256 of this page\'s sample bytes: the same value the triage tool at the top shows.'};
  if(/^strings( -n \d+)? /.test(c)&&c.endsWith(S)){const n=+((/-n (\d+)/.exec(c)||[,6])[1]);return{o:strings(bytesOf(S),n).filter(s=>!/^This program/.test(s)).join('\n'),x:'Look for a user agent, a URL, a mutex, a registry path, a file path and API names.'}}
  if(/^(file|sha256sum|capa|strings|yara)\b/.test(c))return{e:`Try it on ${S}.`};
  if(/^cat /.test(c))return{e:`${c.slice(4)}: No such file. Type ls.`};return null};

/* ---------- hero image ---------- */
const STAGES=[['Fully automated','Sandboxes and scanners give a quick report.','Minutes'],['Static properties','Hashes, file type, strings, headers, without running it.','Minutes to an hour'],['Interactive behaviour','Run it in an isolated lab and watch what it does.','Hours'],['Manual code reversing','Disassemble and read the code (module 20).','Days']];
const heroSvg=()=>`<svg viewBox="0 0 520 300" style="width:100%;height:auto" role="img" aria-label="The four stages of malware analysis as a pyramid: fully automated at the base, then static properties, interactive behaviour, and manual code reversing at the top">
${STAGES.map(([t,d,tm],i)=>{const y=212-i*66,w=500-i*80,x=(520-w)/2,fill=['#1d5fa8','#0f7a5c','#b4231a','#4b5a68'][i];return`<path d="M${x} ${y+58} L${x+w} ${y+58} L${x+w-35} ${y} L${x+35} ${y} Z" fill="${fill}"/><text x="260" y="${y+27}" text-anchor="middle" style="font:700 15px Inter,sans-serif;fill:#fff;stroke:${fill}">${t}</text><text x="260" y="${y+46}" text-anchor="middle" style="font:12px Inter,sans-serif;fill:#fff;stroke:${fill}">${tm}</text>`}).join('')}
<text x="260" y="292" text-anchor="middle" style="font:12px Inter,sans-serif;fill:var(--muted);stroke-width:0">After Lenny Zeltser, "Mastering 4 Stages of Malware Analysis"</text></svg>`;

CFM.register({id:19,title:'Malware analysis',
intro:`<p class="lead">When a suspicious file turns up, defenders need three answers fast: what is it, what does it do, and what do we block and hunt for? Malware analysis is how you get them, safely.</p><p>You will triage files in your browser, work a real-looking case from a sandbox report, and write YARA rules that catch a family without flagging good software. All samples here are harmless bytes made for teaching.</p>`,
hero:{t:'custom',render:triage,test:triageTest},
sections:[
{id:'stages',title:'How analysts work',nav:'Stages',cols:true,blocks:[
{t:'html',h:`${heroSvg()}<p>Lenny Zeltser's <a href="${ZEL}">four stages</a> go from fast and shallow to slow and deep. Most files never need the top: automated and static triage answer "is it bad, and what are its indicators?" Teams go further only when they need to know exactly what a sample can do.</p>`},
{t:'html',h:`<h3>Where analysis fits</h3><p><a href="${N83}">NIST SP 800-83 Rev. 1</a> places malware analysis inside incident handling: identify which hosts are infected, contain them, eradicate and recover. Analysis feeds every step: the hashes, domains and behaviours you extract become blocks and searches across the whole estate (module 17).</p>
<h3>Lab rules</h3><ul><li>A dedicated virtual machine with snapshots, reverted after every run.</li><li>No shared folders or clipboard with your real machine.</li><li>Host-only networking, or a simulated internet such as INetSim or FakeNet-NG, so the sample can't reach real servers.</li><li>Samples stored in password-protected archives so nothing opens them by accident.</li><li>Indicators shared <b>defanged</b>: hxxp://cdn-sync[.]example.</li></ul>`},
{t:'sort',title:'Safe handling',intro:'Is each practice safe for a malware lab?',itemLabel:'Practice',options:['Safe','Unsafe'],items:[
['Analyse in a VM and revert to a clean snapshot after each run',0,'Each run starts clean, and anything the sample changed is thrown away.'],
['Route the VM\'s traffic to a simulated internet',0,'You see what it tries to contact without letting it reach a real server.'],
['Write indicators as hxxp://cdn-sync[.]example in reports',0,'Defanging stops chat apps and email from turning them into clickable links.'],
['Search a public multi-scanner by hash before uploading anything',0,'A hash lookup reveals nothing about the file\'s contents.'],
['Open the attachment on your work laptop "just to see"',1,'That is how infections start. Analysis belongs in an isolated lab.'],
['Turn on shared folders between the analysis VM and your host',1,'It gives the sample a path out of the lab.'],
['Upload a confidential contract to a public scanner to check it',1,'Public submissions are shared with other users; VirusTotal offers private scanning for exactly this reason.'],
['Let the sample talk to the real internet from the office network',1,'It could download more malware, leak data, or tell the attacker it is being analysed.']]}]},
{id:'static',title:'Static triage: look without running',nav:'Static',cols:true,blocks:[
{t:'html',h:`<h3>File type comes from bytes, not the name</h3><div class="tablebox"><table class="stack"><thead><tr><th>First bytes</th><th>Meaning</th></tr></thead><tbody>
<tr><td class="mono">4D 5A ("MZ")</td><td>Windows executable or DLL (<a href="${PEF}">PE format</a>)</td></tr>
<tr><td class="mono">7F 45 4C 46</td><td>Linux executable (ELF)</td></tr>
<tr><td class="mono">25 50 44 46 ("%PDF")</td><td>PDF</td></tr>
<tr><td class="mono">50 4B 03 04 ("PK")</td><td>ZIP, and everything built on it: DOCX, XLSX, JAR, APK</td></tr>
<tr><td class="mono">D0 CF 11 E0</td><td>Old Office documents and MSI installers</td></tr>
<tr><td class="mono">23 21 ("#!")</td><td>Script with an interpreter line</td></tr></tbody></table></div><p class="mini">More in <a href="${SIGS}">Gary Kessler's file signatures table</a>, now hosted by SEARCH.</p>
<h3>Hashes</h3><p>A SHA-256 hash names one exact file: perfect for lookups and blocking, but changing a single byte gives a new hash. Fuzzy hashes (ssdeep, TLSH) and import hashes group files that are <i>similar</i>, which helps link variants of a family.</p>`},
{t:'html',h:`<h3>Entropy and packing</h3><p>Entropy measures how random bytes look, from 0 to 8 bits per byte. Code and text sit around 4 to 6. Compressed or encrypted data is close to 8. A Windows program that is nearly 8 throughout, with few readable strings and only a handful of imports such as LoadLibrary and GetProcAddress, is probably <a href="${ATT('T1027/002')}">packed</a>: the real code is unpacked in memory at run time. Try <span class="mono">svc_cache.dll</span> and <span class="mono">tiny_tool.exe</span> in the triage tool: both are packed, only one is malicious.</p>
<h3>Strings and imports</h3><p>Readable strings often give away URLs, file paths, registry keys and messages. The functions a program imports from Windows hint at what it can do. No single import is malicious, since normal software uses all of them: what matters is the combination and the context.</p>`},
{t:'sort',title:'What could this combination do?',intro:'Match each set of clues to the capability it most likely means.',itemLabel:'Clues',options:['Process injection (T1055)','Run key persistence (T1547.001)','Download from the web (T1105)','Encrypt files for ransom (T1486)','Packed (T1027.002)'],items:[
['VirtualAllocEx, WriteProcessMemory, CreateRemoteThread',0,'Allocate memory in another process, write into it, start a thread there: the classic injection trio. Debuggers use them too.'],
['RegSetValueEx plus a string ending in \\CurrentVersion\\Run',1,'Writing a value under Run makes a program start at every logon.'],
['URLDownloadToFile, then CreateProcess on a file in %TEMP%',2,'Fetch a second stage and run it: ingress tool transfer.'],
['FindFirstFile, FindNextFile, CryptEncrypt, and the string "README_RESTORE"',3,'Walk the disk, encrypt, leave a note. Backup software walks and encrypts too, but does not leave ransom notes.'],
['Only LoadLibraryA, GetProcAddress, VirtualProtect; sections named UPX0 and UPX1',4,'A tiny import table and packer section names: the real imports are resolved after unpacking.']]}]},
{id:'dynamic',title:'Dynamic analysis: watch it run',nav:'Dynamic',cols:true,blocks:[
{t:'html',h:`<p>A sandbox runs the sample in an instrumented virtual machine and records what changes. It is Zeltser's first and third stages combined: fast, and based on real behaviour.</p><div class="tablebox"><table class="stack"><tbody>
<tr><td><b>Processes</b></td><td>What started it and what it started. Office or a mail client launching a program or script is a red flag on its own.</td></tr>
<tr><td><b>Files</b></td><td>Copies of itself, dropped payloads, encrypted or deleted files.</td></tr>
<tr><td><b>Registry</b></td><td>Run keys, services, scheduled tasks: how it survives a reboot.</td></tr>
<tr><td><b>Network</b></td><td>DNS lookups, URLs, user agents and timing. Regular check-ins are beaconing.</td></tr>
<tr><td><b>Memory</b></td><td>Unpacked code and decrypted strings that never touch the disk.</td></tr></tbody></table></div>`},
{t:'html',h:`<h3>What a clean report does not prove</h3><ul><li>Malware can check whether it runs in a virtual machine or sandbox and behave normally if so (<a href="${ATT('T1497')}">T1497</a>).</li><li>It may wait, sleep for hours, or need a click, a reboot, or a domain-joined machine.</li><li>A sandbox sees one run, in one environment, for a few minutes.</li></ul><p>So read a quiet report as "nothing observed", not "safe". Static clues, threat intelligence and where the file came from still count.</p>
<h3>Stop it before analysis is needed</h3><p>Office now <a href="${MACRO}">blocks macros in files from the internet by default</a>, based on the Mark of the Web that Windows adds to downloads and attachments. Keep that default, block risky attachment types at the mail gateway, and show file extensions on managed machines.</p>`}]},
{id:'lab',title:'Lab: work case 2291',nav:'Lab',blocks:[
{t:'terminal',prompt:'analyst@lab:~/case-2291$',start:'help',cmds:LCMD,fallback:lfb,intro:'<p>The attachment is on an isolated analysis machine. Nothing here runs it: you read the sandbox report and inspect the file.</p>',
chips:['help','cat case-notes.txt','file '+S,'sha256sum '+S,'strings -n 8 '+S,'capa '+S,'cat report/processes.txt','cat report/network.txt','cat report/files.txt','cat report/registry.txt','yara rules/nightowl.yar '+S],
testCmds:['ls','ls report','cat rules/nightowl.yar','strings '+S,'cat secrets.txt'],expectErr:['cat secrets.txt']},
{t:'check',title:'Your findings',intro:'Everything you need is in the terminal above.',qs:[
{q:'What kind of file is the attachment really?',ph:'file type',mode:'ci',ans:['pe','pe32','exe','executable','windows executable','pe32 executable','program'],ok:'Correct: a Windows program disguised as a PDF with a double extension.',hint:'Run file on it.'},
{q:'Which domain does it beacon to?',ph:'domain',mode:'ci',ans:['cdn-sync.example','cdn-sync[.]example'],ok:'Correct. Block it at DNS and the proxy, and search past logs for any other host that contacted it.',hint:'cat report/network.txt'},
{q:'Which IP address did that domain resolve to?',ph:'IP',mode:'ci',ans:['203.0.113.45'],ok:'Correct. IPs change faster than domains, so pair this with the domain block.',hint:'The DNS line.'},
{q:'What is the name of the Run value it creates?',ph:'value name',mode:'ci',ans:['OneDriveSync'],ok:'Correct: a name chosen to look like a real product. Autoruns and EDR can find it on other machines.',hint:'cat report/registry.txt'},
{q:'Where does it copy itself?',ph:'full path',mode:'ci',ans:['C:\\Users\\Public\\owlsvc.exe'],ok:'Correct. Hunt for this path, and for any program running from C:\\Users\\Public.',hint:'cat report/files.txt'},
{q:'Which mutex name could you hunt for on other hosts?',ph:'mutex',mode:'ci',ans:['Global\\nowl_5512','nowl_5512'],ok:'Correct. Malware creates a mutex so only one copy runs; responders can look for it in memory.',hint:'Bottom of processes.txt, or strings.'},
{q:'Which ATT&CK sub-technique is its persistence?',ph:'Txxxx.xxx',mode:'ci',ans:['T1547.001'],ok:'Correct: Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder.',hint:'capa lists it.'}]}]},
{id:'yara',title:'YARA: describe a family, then hunt for it',nav:'YARA',blocks:[
{t:'html',h:`<p><a href="${YDOC}">YARA</a> rules describe files with strings and a condition, and scanners use them on email gateways, file shares, endpoints and memory. A good rule catches every member of a family and nothing else. The NightOwl rules below are the starting point; try each preset and watch the true and false positives change.</p>
<p class="mini">In June 2025 VirusTotal declared <a href="${YX}">YARA-X 1.0 stable</a>, a rewrite in Rust, and put the original YARA into maintenance mode: critical fixes only. Rules are largely compatible; the <a href="${YXD}">differences page</a> lists what changed.</p>`},
{t:'custom',render:yaraLab,test:yaraTest},
{t:'html',h:`<h3>Things to try</h3><ul><li><b>Lockpick</b>: delete <span class="mono">wide ascii</span> from the strings. Windows programs often store text as UTF-16, so the rule goes blind.</li><li><b>NightOwl hex</b>: change <span class="mono">??</span> to <span class="mono">41</span>. Wildcards let one rule survive small build differences.</li><li><b>Packer only</b> catches a legitimate tool: packing is not malice.</li><li>No rule catches the packed NightOwl DLL. Teams scan memory after it unpacks, or write a rule for the unpacked code.</li></ul>`}]},
{id:'response',title:'From analysis to defence',nav:'Response',blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>What you found</th><th>What to do with it</th><th>How long it lasts</th></tr></thead><tbody>
<tr><td>SHA-256 hashes</td><td>Block in EDR and the mail gateway; search for the file everywhere</td><td>Until the next build: one byte changes the hash</td></tr>
<tr><td>Domains and IPs</td><td>Block at DNS, proxy and firewall; search past logs for earlier contact</td><td>Days to weeks</td></tr>
<tr><td>Host artifacts: mutex, Run value, file path</td><td>Hunt across endpoints; build the cleanup checklist</td><td>Often the whole campaign</td></tr>
<tr><td>Behaviour: Outlook starts a program from Temp, which writes a Run key</td><td>Detection rules (module 16) that do not depend on any one sample</td><td>Longest: attackers must change how they operate</td></tr>
<tr><td>YARA rule for the family</td><td>Scan file shares, mail archives and memory</td><td>Until the code is substantially rewritten</td></tr>
<tr><td>How it got in</td><td>Block .exe attachments, keep macro and Mark-of-the-Web defaults, train users to report</td><td>Prevents the next family too</td></tr></tbody></table></div>
<p>The further down the table, the more it costs an attacker to get around. Module 23 returns to this idea as the "pyramid of pain".</p>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'YARA and YARA-X',w:'The standard pattern language for describing malware families.',h:'Rules combine text, hex and regex strings with a boolean condition. YARA-X is the Rust rewrite and successor; the original is in maintenance mode.',c:['yara -s rules.yar suspicious/','yr scan --print-strings rules.yar suspicious/'],r:'Each line is a rule name and a matching file; the print-strings options show which strings matched and where.',sec:'Sweep shares, mail archives or a memory image for a family found in one incident.',src:[[YDOC,'YARA: writing rules'],[YX,'YARA-X is stable']]},
{n:'capa',w:'Mandiant FLARE\'s tool that names what a program can do.',h:'It analyses PE, ELF and .NET files, shellcode, and some sandbox reports, and matches code features against a library of rules mapped to ATT&CK and the Malware Behavior Catalog.',c:['capa sample.exe','capa -v sample.exe'],r:'The top table lists ATT&CK techniques; the next lists capabilities such as "persist via Run registry key". -v shows where in the code each was found.',sec:'Fast static answers to "what could this do?" without running it.',src:[[CAPA,'capa on GitHub']]},
{n:'FLOSS',w:'Like strings, but it also recovers strings the malware hides.',h:'Besides plain ASCII and UTF-16 strings, it emulates code to recover stack strings, tight strings and strings built by decoding functions.',c:['floss sample.exe','floss --string-type decoded -- sample.exe','floss -j sample.exe > strings.json'],r:'Output is grouped by type; decoded strings often reveal hidden URLs, file names and commands.',sec:'Extract indicators that plain strings misses.',src:[[FLOSS,'FLOSS on GitHub']]},
{n:'CyberChef',w:'GCHQ\'s browser-based tool for decoding and transforming data.',h:'Chain operations into a recipe: from Base64, XOR with a key, decompress, extract URLs, defang. It runs in your browser.',c:['From Base64 → XOR (key 5C) → Extract URLs → Defang URL'],r:'Each step\'s output feeds the next; the result pane shows the final data.',sec:'Decode obfuscated scripts and configs found during triage.',src:[[CHEF,'CyberChef']]},
{n:'VirusTotal',w:'A multi-scanner and threat-intelligence service run by Google.',h:'Look up a hash, domain, IP or URL to see scanner verdicts, sandbox behaviour and relations to other files. Public uploads are shared with the community; Private Scanning keeps files within your organisation.',c:['Search by SHA-256 before uploading anything'],r:'Detections from many engines, first-seen dates, and related domains and files.',sec:'Check whether a file is already known; never upload confidential documents to the public service.',src:[[VTP,'VirusTotal: Private Scanning']]},
{n:'Autoruns',w:'Sysinternals\' tool that lists everything set to start automatically on Windows.',h:'It covers Run keys, services, scheduled tasks, drivers, WMI and more, can verify signatures and hide Microsoft entries. autorunsc is the command-line version.',c:['autorunsc -a * -c -h -s -m'],r:'CSV of every autostart entry with hashes and signature status; unsigned entries in user-writable paths deserve a look.',sec:'Find persistence like the OneDriveSync value on real machines.',src:[[AUTOR,'Microsoft Learn: Autoruns']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'A file named report.pdf.exe starts with the bytes 4D 5A. What is it?',o:['A PDF','A Windows executable','A ZIP archive','A text file'],a:1,e:'MZ marks a PE file; the double extension is a disguise.',s:PEF},
{q:'Why is a SHA-256 hash a weak long-term indicator?',o:['It can be reversed','Changing one byte gives a completely different hash','It is too long to share','Scanners cannot use it'],a:1,e:'Hashes are exact; behaviours and families last longer.',s:N83},
{q:'Entropy near 8 bits per byte across a Windows program most likely means:',o:['It is a text file','It is packed, compressed or encrypted','It is signed','It is a driver'],a:1,e:'Packing hides the real code until run time. Legitimate tools can be packed too.',s:ATT('T1027/002')},
{q:'A sandbox report shows no malicious behaviour. What should you conclude?',o:['The file is safe','Nothing was observed in that run; it may detect the sandbox or need conditions it did not get','The sandbox is broken','Delete the report'],a:1,e:'Malware can check for virtual machines or wait (T1497).',s:ATT('T1497')},
{q:'Why add "wide" to a YARA text string?',o:['To make it case-insensitive','To match UTF-16 text, common in Windows programs','To match whole words','To speed up scanning'],a:1,e:'wide matches each character followed by a zero byte.',s:YDOC},
{q:'Which finding helps defenders the longest?',o:['A file hash','A C2 IP address','A behaviour such as Outlook launching a program that writes a Run key','The file name'],a:2,e:'Behaviour-based detections survive new builds and infrastructure.',s:ZEL}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[ZEL,'Lenny Zeltser','Mastering 4 Stages of Malware Analysis'],[N83,'NIST SP 800-83 Rev. 1','Guide to Malware Incident Prevention and Handling for Desktops and Laptops'],[YDOC,'YARA documentation','Writing YARA rules'],[YX,'VirusTotal','YARA-X is stable (June 2025)'],[YXD,'VirusTotal','Differences between YARA-X and YARA'],[CAPA,'Mandiant FLARE','capa'],[FLOSS,'Mandiant FLARE','FLOSS'],[PEF,'Microsoft Learn','PE format'],[SIGS,'Gary Kessler and SEARCH','GCK file signatures table'],[MACRO,'Microsoft Learn','Macros from the internet are blocked by default in Office'],[AUTOR,'Microsoft Learn','Autoruns'],[VTP,'VirusTotal','Private Scanning'],[CHEF,'GCHQ','CyberChef'],
[ATT('T1036/007'),'MITRE ATT&CK T1036.007','Double File Extension'],[ATT('T1027/002'),'MITRE ATT&CK T1027.002','Software Packing'],[ATT('T1547/001'),'MITRE ATT&CK T1547.001','Registry Run Keys / Startup Folder'],[ATT('T1497'),'MITRE ATT&CK T1497','Virtualization/Sandbox Evasion'],[ATT('T1490'),'MITRE ATT&CK T1490','Inhibit System Recovery'],[ATT('T1055'),'MITRE ATT&CK T1055','Process Injection'],[ATT('T1105'),'MITRE ATT&CK T1105','Ingress Tool Transfer'],[ATT('T1486'),'MITRE ATT&CK T1486','Data Encrypted for Impact']
]}]}
]});
}
