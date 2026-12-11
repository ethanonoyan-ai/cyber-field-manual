/* Module 23: Threat intelligence and hunting
   The intelligence cycle and the Diamond Model, the Pyramid of Pain, mapping a report to ATT&CK, sharing with STIX 2.1 and TLP 2.0,
   a hypothesis-driven hunt over synthetic Sysmon logs with a small query language, and turning the hunt into Sigma rules.
   Sources checked December 2026: David Bianco's Pyramid of Pain (2013, updated 2014); FIRST TLP 2.0; OASIS STIX 2.1;
   MITRE ATT&CK v19.2 (technique IDs and tactics checked on attack.mitre.org); CISA Best Practices for MITRE ATT&CK Mapping;
   Splunk PEAK threat hunting framework; SigmaHQ rule docs and sigma-cli README; NIST SP 800-150; MISP; OpenCTI; ATT&CK Navigator.
   "Paper Lantern", lanternload, corp.example and every host, user and address here are fictional (RFC 5737 / RFC 2606 ranges). */
{
const {esc,h,$,$$}=CFM;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const POP='https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html';
const TLP='https://www.first.org/tlp/';
const STIX='https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html';
const MISP='https://www.misp-project.org/';
const OCTI='https://github.com/OpenCTI-Platform/opencti';
const NAV='https://mitre-attack.github.io/attack-navigator/';
const ATTV='https://attack.mitre.org/resources/versions/';
const CMAP='https://www.cisa.gov/news-events/news/best-practices-mitre-attckr-mapping';
const PEAK='https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html';
const SIGMA='https://sigmahq.io/docs/basics/rules.html';
const SCLI='https://github.com/SigmaHQ/sigma-cli';
const SYSMON='https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon';
const SP150='https://csrc.nist.gov/pubs/sp/800/150/final';
const DIAMOND='https://apps.dtic.mil/sti/citations/ADA586960';

/* ---------- hero: the Pyramid of Pain against an adversary who adapts ---------- */
const LAYERS=[
 {n:'Hash values',p:'Trivial',ex:'SHA-256 of Q4_bonus_plan.docm',d:'Change one byte and the hash changes. Still worth blocking, because it is cheap for you too, but it buys minutes.'},
 {n:'IP addresses',p:'Easy',ex:'198.51.100.24',d:'Attackers rent new servers, use proxies and cloud hosting. An IP block lasts until the next lease.'},
 {n:'Domain names',p:'Simple',ex:'cdn.paper-lantern.example',d:'A new domain costs a few dollars and minutes, though it needs registering and hosting.'},
 {n:'Network / host artifacts',p:'Annoying',ex:'A 60-second HTTPS beacon; a Run key named LanternSvc',d:'Specific traces the tool leaves: URI patterns, user agents, file and registry names. Changing them means editing and retesting their tooling.'},
 {n:'Tools',p:'Challenging',ex:'The lanternload loader, any build',d:'Detecting the tool itself (by behaviour, not hash) forces them to find or write a new one and learn to use it.'},
 {n:'TTPs',p:'Tough!',ex:'Office documents that launch encoded PowerShell',d:'Detect the behaviour and they must change how they operate: new tradecraft, new training. That is the most expensive change of all.'}];
const MOVES=[
 {k:'rc',label:'Recompile the loader',kills:[0],say:'New build, new hash.'},
 {k:'in',label:'Move to new servers and domains',kills:[1,2],say:'New IPs and domains, same everything else.'},
 {k:'tl',label:'Switch to a different tool',kills:[0,3,4],say:'A new tool brings new hashes and new artifacts.'}];
function hero(box){box.className='panel';
  box.innerHTML=`<h3>Your detections vs. an adversary who adapts</h3><p class="mini" style="margin:0 0 8px">You have one detection at every level of <a href="${POP}">David Bianco's Pyramid of Pain</a> for a fictional group called Paper Lantern. Tap a level to read it, then make the adversary adapt and see which detections survive.</p>
<svg class="psv" viewBox="0 0 560 270" style="width:100%;height:auto;max-width:620px;display:block;margin:0 auto" role="img" aria-label="Pyramid of Pain with six levels"></svg>
<div class="pd" aria-live="polite" style="min-height:5.5em;margin:6px 0"></div>
<div class="row" style="flex-wrap:wrap;gap:6px">${MOVES.map(m=>`<button type="button" class="mv" data-k="${m.k}">${esc(m.label)}</button>`).join('')}<button type="button" class="pr">Reset</button></div>
<p class="fb ps" aria-live="polite" style="margin:8px 0 0"></p>`;
  let sel=5;const done=new Set();
  const dead=()=>{const s=new Set();MOVES.filter(m=>done.has(m.k)).forEach(m=>m.kills.forEach(i=>s.add(i)));return s};
  const draw=()=>{const D=dead();let g='';
    LAYERS.forEach((L,i)=>{const lvl=5-i,y=10+lvl*42,wb=520-i*62,wt=520-(i+1)*62,cx=280;
      const pts=`${cx-wb/2},${y+40} ${cx+wb/2},${y+40} ${cx+wt/2},${y} ${cx-wt/2},${y}`;const off=D.has(i);
      g+=`<g class="pl" data-i="${i}" style="cursor:pointer"><polygon points="${pts}" fill="${off?'var(--soft)':i===sel?'var(--red)':'var(--panel)'}" stroke="${i===sel?'var(--red)':'var(--line)'}" stroke-width="2"/>
<text x="${cx}" y="${y+19}" text-anchor="middle" style="font:700 14px Inter,sans-serif;fill:${off?'var(--muted)':i===sel?'#fff':'var(--ink)'};stroke:none;${off?'text-decoration:line-through':''}">${esc(L.n)}</text>
<text x="${cx}" y="${y+34}" text-anchor="middle" style="font:12px Inter,sans-serif;fill:${off?'var(--muted)':i===sel?'#fff':'var(--muted)'};stroke:none">${off?'detection bypassed':esc(L.p)}</text></g>`});
    $('.psv',box).innerHTML=g;const L=LAYERS[sel];
    $('.pd',box).innerHTML=`<p style="margin:2px 0"><b>${esc(L.n)}</b>: pain to change is <b>${esc(L.p)}</b>. Paper Lantern example: <span class="mono">${esc(L.ex)}</span></p><p style="margin:2px 0">${L.d}</p>`;
    $$('.mv',box).forEach(b=>{b.disabled=done.has(b.dataset.k)});
    const alive=6-D.size;
    $('.ps',box).innerHTML=done.size?`${[...done].map(k=>MOVES.find(m=>m.k===k).say).join(' ')} <b>${alive} of 6</b> detections still fire.${alive===1&&!D.has(5)?' Only the TTP detection survived every cheap change: that is why hunting and detection engineering aim at behaviour.':''}`:'<b>6 of 6</b> detections fire. Pick an adversary move.';
    return alive};
  box.addEventListener('click',e=>{const p=e.target.closest('.pl');if(p){sel=+p.dataset.i;draw()}const m=e.target.closest('.mv');if(m){done.add(m.dataset.k);draw()}});
  $('.pr',box).onclick=()=>{done.clear();draw()};draw();
  box._m=k=>{done.add(k);return draw()};box._r=()=>{done.clear();sel=5;return draw()}}
const heroTest=box=>{const f=[];if(box._r()!==6)f.push('pyramid: should start with 6');if(box._m('rc')!==5)f.push('pyramid: recompile should leave 5');
  if(box._m('in')!==3)f.push('pyramid: new infrastructure should leave 3');if(box._m('tl')!==1)f.push('pyramid: new tool should leave only TTPs');
  if(!/Only the TTP/.test($('.ps',box).textContent))f.push('pyramid: TTP message missing');if($$('.psv polygon',box).length!==6)f.push('pyramid: 6 layers expected');box._r();return f};

/* ---------- Diamond Model drawing ---------- */
const diamond=`<svg viewBox="0 0 560 300" style="width:100%;height:auto;max-width:560px" role="img" aria-label="Diamond Model: adversary, capability, infrastructure and victim, filled in for Paper Lantern">
<path d="M280 46 L470 150 L280 254 L90 150 Z" fill="none" stroke="var(--line)" stroke-width="2"/><path d="M280 46 L280 254 M90 150 L470 150" stroke="var(--line)" stroke-dasharray="5 5"/>
${[[280,24,'Adversary','Paper Lantern (fictional)'],[470,186,'Capability','lanternload, macro lures'],[90,186,'Infrastructure','paper-lantern.example'],[280,278,'Victim','Finance staff, corp.example']].map(([x,y,a,b])=>`<text x="${x}" y="${y}" text-anchor="middle" style="font:700 15px Inter,sans-serif;fill:var(--ink);stroke:var(--panel)">${a}</text><text x="${x}" y="${y+17}" text-anchor="middle" style="font:12px Inter,sans-serif;fill:var(--muted);stroke:var(--panel)">${b}</text>`).join('')}
${[[280,46],[470,150],[280,254],[90,150]].map(([x,y])=>`<circle cx="${x}" cy="${y}" r="7" fill="var(--red)"/>`).join('')}</svg>`;

/* ---------- ATT&CK mapping lab ---------- */
const TECH={'T1566.001':['Spearphishing Attachment','Initial Access'],'T1566.002':['Spearphishing Link','Initial Access'],'T1204.002':['Malicious File','Execution'],
 'T1059.001':['PowerShell','Execution'],'T1059.003':['Windows Command Shell','Execution'],'T1053.005':['Scheduled Task','Persistence'],'T1547.001':['Registry Run Keys / Startup Folder','Persistence'],
 'T1082':['System Information Discovery','Discovery'],'T1033':['System Owner/User Discovery','Discovery'],'T1071.001':['Web Protocols','Command and Control'],'T1105':['Ingress Tool Transfer','Command and Control']};
const TACS=['Initial Access','Execution','Persistence','Discovery','Command and Control'];
const REPORT=[
 ['Finance staff received emails with a macro-enabled Word document attached, styled as a bonus plan.','T1566.001'],
 ['Nothing happened unless the recipient opened the document and clicked Enable Content.','T1204.002'],
 ['The macro started PowerShell with a hidden window and an encoded command.','T1059.001'],
 ['That PowerShell downloaded the lanternload loader from paper-lantern.example.','T1105'],
 ['lanternload added a value under HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run so it restarts at every logon.','T1547.001'],
 ['It ran systeminfo to collect the operating system version and installed patches.','T1082'],
 ['It then contacted cdn.paper-lantern.example over HTTPS every 60 seconds for instructions.','T1071.001']];
function mapLab(box){box.className='panel';
  const opts=Object.keys(TECH).sort();
  box.innerHTML=`<h3>Map the Paper Lantern report</h3><p class="mini" style="margin:0 0 8px">Pick the technique for each behaviour. Correct answers light up a mini ATT&CK layer below, the way <a href="${NAV}">ATT&CK Navigator</a> shades a matrix.</p>
<ol class="mrl" style="padding-left:1.2em;margin:0">${REPORT.map(([s],i)=>`<li style="margin:0 0 10px;overflow-wrap:anywhere"><span>${esc(s)}</span><br><select class="ms" data-i="${i}" style="margin-top:4px;max-width:100%;width:100%"><option value="">Choose a technique</option>${opts.map(o=>`<option value="${o}">${o} ${esc(TECH[o][0])}</option>`).join('')}</select> <span class="mf mini"></span></li>`).join('')}</ol>
<div class="mx" style="display:flex;flex-wrap:wrap;gap:8px;margin-top:6px"></div><p class="fb mt" aria-live="polite" style="margin:8px 0 0"></p>`;
  const draw=()=>{let n=0;const lit=new Set();
    $$('.ms',box).forEach(s=>{const i=+s.dataset.i,v=s.value,ok=v===REPORT[i][1],fb=s.parentNode.querySelector('.mf');
      if(ok){n++;lit.add(v)}fb.textContent=!v?'':ok?'✓ '+TECH[v][1]:v&&TECH[v][1]!==TECH[REPORT[i][1]][1]?'✗ wrong tactic: what is the attacker trying to achieve here?':'✗ right tactic, different technique'});
    $('.mx',box).innerHTML=TACS.map(t=>`<div style="flex:1 1 150px;min-width:0;border:1px solid var(--line);border-radius:8px;padding:6px"><b style="font-size:13px">${t}</b>${Object.keys(TECH).filter(k=>TECH[k][1]===t).map(k=>`<div class="mono" style="font-size:12px;margin-top:4px;padding:3px 5px;border-radius:4px;${lit.has(k)?'background:var(--red);color:#fff':'color:var(--muted)'}">${k} ${esc(TECH[k][0])}</div>`).join('')}</div>`).join('');
    $('.mt',box).innerHTML=n===REPORT.length?'<b>Layer complete.</b> Seven techniques across five tactics. Next question for a defender: which of these can you detect today? That gap list is your hunting backlog.':`${n} of ${REPORT.length} mapped.`;return n};
  box.addEventListener('change',e=>{if(e.target.matches('.ms'))draw()});draw();
  box._set=a=>{$$('.ms',box).forEach((s,i)=>s.value=a[i]||'');return draw()}}
const mapTest=box=>{const f=[];if(box._set(REPORT.map(r=>r[1]))!==7)f.push('mapping: all correct should give 7');if($$('.mx [style*="var(--red)"]',box).length!==7)f.push('mapping: 7 cells should be lit');
  if(!/complete/.test($('.mt',box).textContent))f.push('mapping: completion message missing');const w=REPORT.map(r=>r[1]);w[2]='T1059.003';
  if(box._set(w)!==6)f.push('mapping: one wrong should give 6');if(!/right tactic/.test($$('.mf',box)[2].textContent))f.push('mapping: tactic hint missing');box._set([]);return f};

/* ---------- STIX 2.1 bundle checker ---------- */
const U=n=>`7c2e4b1a-5d3f-4e8a-9b6c-1f0a2d3e4b${n.toString(16).padStart(2,'0')}`;
const TS='2026-11-02T09:00:00.000Z';
const so=(type,n,extra)=>Object.assign({type,spec_version:'2.1',id:`${type}--${U(n)}`,created:TS,modified:TS},extra);
const AP=(n,name,ext)=>so('attack-pattern',n,{name,external_references:[{source_name:'mitre-attack',external_id:ext,url:ATT(ext.replace('.','/'))}]});
const rel=(n,s,t,r)=>so('relationship',n,{relationship_type:r,source_ref:s.id,target_ref:t.id});
function bundle(){const is=so('intrusion-set',1,{name:'Paper Lantern',description:'Fictional group used in this lab.'}),
  mw=so('malware',2,{name:'lanternload',is_family:true,malware_types:['downloader']}),
  a1=AP(3,'Spearphishing Attachment','T1566.001'),a2=AP(4,'PowerShell','T1059.001'),a3=AP(5,'Registry Run Keys / Startup Folder','T1547.001'),
  ind=so('indicator',6,{name:'Paper Lantern C2 domain',indicator_types:['malicious-activity'],pattern:"[domain-name:value = 'cdn.paper-lantern.example']",pattern_type:'stix',valid_from:TS});
  return {type:'bundle',id:`bundle--${U(0)}`,objects:[is,mw,a1,a2,a3,ind,rel(7,is,mw,'uses'),rel(8,is,a1,'uses'),rel(9,is,a2,'uses'),rel(10,mw,a3,'uses'),rel(11,ind,mw,'indicates')]}}
const PRESETS={valid:['Valid bundle',b=>b],
 nofrom:['Indicator without valid_from',b=>{delete b.objects[5].valid_from;return b}],
 dangle:['Relationship to a missing object',b=>{b.objects[10].target_ref='malware--'+U(99);return b}],
 badid:['Malformed id',b=>{b.objects[1].id='malware--lanternload';b.objects[6].target_ref='malware--lanternload';b.objects[9].source_ref='malware--lanternload';b.objects[10].target_ref='malware--lanternload';return b}]};
const RID=/^([a-z0-9-]+)--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const RTS=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;
function stixCheck(txt){const E=[],W=[];let b;try{b=JSON.parse(txt)}catch(e){return{E:['Not valid JSON: '+e.message],W,o:[],r:[]}}
  if(b.type!=='bundle')E.push('Top level: type must be "bundle".');if(!RID.test(b.id||'')||!String(b.id).startsWith('bundle--'))E.push('Top level: id must be bundle--<UUID>.');
  if(!Array.isArray(b.objects))return{E:E.concat('Top level: objects must be a list.'),W,o:[],r:[]};
  const ids=new Set(),NAMED=['intrusion-set','attack-pattern','threat-actor','campaign','identity','tool'];
  b.objects.forEach((o,i)=>{const at=`Object ${i+1} (${o&&o.type||'no type'})`;if(!o||typeof o.type!=='string'){E.push(`${at}: type is required.`);return}
    if(o.spec_version!=='2.1')E.push(`${at}: spec_version must be "2.1".`);
    const m=RID.exec(o.id||'');if(!m)E.push(`${at}: id "${o.id}" is not <type>--<UUID>.`);else if(m[1]!==o.type)E.push(`${at}: id prefix "${m[1]}" does not match type.`);
    if(ids.has(o.id))E.push(`${at}: duplicate id.`);ids.add(o.id);
    ['created','modified'].forEach(k=>{if(!RTS.test(o[k]||''))E.push(`${at}: ${k} must be a UTC timestamp such as ${TS}.`)});
    if(o.created&&o.modified&&o.modified<o.created)E.push(`${at}: modified is earlier than created.`);
    if(o.type==='indicator')['pattern','pattern_type','valid_from'].forEach(k=>{if(o[k]==null)E.push(`${at}: ${k} is required for an indicator.`)});
    if(o.type==='malware'){if(typeof o.is_family!=='boolean')E.push(`${at}: is_family (true or false) is required.`);if(o.is_family&&!o.name)E.push(`${at}: name is required when is_family is true.`)}
    if(NAMED.includes(o.type)&&!o.name)E.push(`${at}: name is required.`);
    if(o.type==='relationship')['relationship_type','source_ref','target_ref'].forEach(k=>{if(!o[k])E.push(`${at}: ${k} is required.`)})});
  const objs=b.objects.filter(o=>o&&o.type!=='relationship'),rels=b.objects.filter(o=>o&&o.type==='relationship');
  rels.forEach(r=>['source_ref','target_ref'].forEach(k=>{if(r[k]&&!ids.has(r[k]))W.push(`Relationship ${r.relationship_type||''}: ${k} ${r[k]} is not in this bundle. That is allowed, but a reader who lacks that object cannot resolve it.`)}));
  return{E,W,o:objs,r:rels}}
function stixLab(box){box.className='panel';
  box.innerHTML=`<h3>Read and check a STIX 2.1 bundle</h3><p class="mini" style="margin:0 0 8px">This is how the Paper Lantern intelligence travels between tools such as MISP and OpenCTI. Edit the JSON or load a broken version, then check it against the rules in the <a href="${STIX}">STIX 2.1 standard</a>.</p>
<div class="row" style="flex-wrap:wrap;gap:6px;margin-bottom:6px"><select class="sp" aria-label="Load an example">${Object.entries(PRESETS).map(([k,[l]])=>`<option value="${k}">${esc(l)}</option>`).join('')}</select><button type="button" class="go sc">Check bundle</button></div>
<textarea class="st mono" rows="12" spellcheck="false" aria-label="STIX bundle JSON" style="width:100%;box-sizing:border-box;font-size:12px;font-variant-ligatures:none"></textarea>
<div class="sr" aria-live="polite" style="margin-top:6px"></div><svg class="sg" viewBox="0 0 520 320" style="width:100%;height:auto;max-width:600px" role="img" aria-label="Graph of the objects and relationships in the bundle"></svg>`;
  const load=k=>{$('.st',box).value=JSON.stringify(PRESETS[k][1](bundle()),null,2)};
  const run=()=>{const R=stixCheck($('.st',box).value);
    $('.sr',box).innerHTML=(R.E.length?`<p class="fb" style="color:var(--red);margin:4px 0"><b>${R.E.length} error${R.E.length>1?'s':''}</b></p><ul style="margin:0 0 6px;padding-left:1.2em">${R.E.map(e=>`<li>${esc(e)}</li>`).join('')}</ul>`:`<p class="fb" style="margin:4px 0"><b>Valid.</b> ${R.o.length} objects and ${R.r.length} relationships.</p>`)+(R.W.length?`<ul class="mini" style="margin:0;padding-left:1.2em">${R.W.map(w=>`<li>Warning: ${esc(w)}</li>`).join('')}</ul>`:'');
    const N=R.o,pos={},ROW={'intrusion-set':0,'threat-actor':0,'campaign':0,'malware':1,'tool':1,'indicator':1},rows=[[],[],[]];N.forEach(o=>rows[ROW[o.type]??2].push(o));
    rows.forEach((r,ri)=>r.forEach((o,i)=>{pos[o.id]=[ri===1&&r.length===2?[110,410][i]:(i+0.5)*520/r.length,40+ri*115]}));
    const col={'intrusion-set':'var(--red)','malware':'var(--ink)','indicator':'#b26b00','attack-pattern':'var(--muted)'};
    let g=`<defs><marker id="sa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="var(--muted)"/></marker></defs>`;
    R.r.forEach(r=>{const s=pos[r.source_ref],t=pos[r.target_ref];if(!s||!t)return;const dx=t[0]-s[0],dy=t[1]-s[1],L=Math.hypot(dx,dy)||1,k=(L-30)/L;
      g+=`<line x1="${s[0]}" y1="${s[1]}" x2="${s[0]+dx*k}" y2="${s[1]+dy*k}" stroke="var(--muted)" stroke-width="1.5" marker-end="url(#sa)"/><text x="${(s[0]+t[0])/2}" y="${(s[1]+t[1])/2-4}" text-anchor="middle" style="font:italic 12px Inter,sans-serif;fill:var(--muted);stroke:var(--panel)">${esc(r.relationship_type||'')}</text>`});
    N.forEach(o=>{const [x,y]=pos[o.id];g+=`<circle cx="${x}" cy="${y}" r="9" fill="${col[o.type]||'var(--line)'}"/><text x="${x}" y="${y+24}" text-anchor="middle" style="font:700 13px Inter,sans-serif;fill:var(--ink);stroke:var(--panel)">${esc((s=>s.length>21?s.slice(0,20)+'…':s)(String(o.name||o.type)))}</text><text x="${x}" y="${y+39}" text-anchor="middle" style="font:11px 'JetBrains Mono',monospace;fill:var(--muted);stroke:var(--panel)">${esc(o.type)}</text>`});
    $('.sg',box).innerHTML=g;return R};
  $('.sp',box).onchange=e=>{load(e.target.value);run()};$('.sc',box).onclick=run;load('valid');run();
  box._p=k=>{$('.sp',box).value=k;load(k);return run()}}
const stixTest=box=>{const f=[];let R=box._p('valid');if(R.E.length||R.W.length||R.o.length!==6||R.r.length!==5)f.push('stix: valid bundle should give 6 objects, 5 relationships, no errors');
  if($$('.sg circle',box).length!==6)f.push('stix: graph should draw 6 nodes');
  R=box._p('nofrom');if(!R.E.some(e=>/valid_from/.test(e)))f.push('stix: missing valid_from not caught');
  R=box._p('dangle');if(R.E.length||!R.W.length)f.push('stix: dangling ref should be a warning only');
  R=box._p('badid');if(!R.E.some(e=>/not <type>--<UUID>/.test(e)))f.push('stix: malformed id not caught');
  if(stixCheck('{').E.length!==1)f.push('stix: bad JSON not caught');box._p('valid');return f};

/* ---------- synthetic Sysmon data for the hunt ---------- */
const b64u=s=>btoa([...s].map(c=>c+'\0').join(''));
const WIN='C:\\Windows\\',S32=WIN+'System32\\',OFF='C:\\Program Files\\Microsoft Office\\root\\Office16\\',PS=S32+'WindowsPowerShell\\v1.0\\powershell.exe';
const CHROME='C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',DEPLOY='C:\\Program Files\\Acme\\DeployAgent\\deployagent.exe';
const LS='C:\\Users\\m.okafor\\AppData\\Roaming\\Lantern\\lsvc.exe';
const DATA=(()=>{let s=20261102;const rnd=()=>{s|=0;s=s+0x6D2B79F5|0;let t=Math.imul(s^s>>>15,1|s);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296};
  const t=(H,M,S,ms)=>`2026-11-02 ${String(H).padStart(2,'0')}:${String(M).padStart(2,'0')}:${String(S).padStart(2,'0')}.${String(ms).padStart(3,'0')}`;
  const rt=(h0,span,off=0)=>{const m=off+Math.floor(rnd()*span);return t(h0+Math.floor(m/60),m%60,Math.floor(rnd()*60),Math.floor(rnd()*1000))};
  const users=['a.khan','b.osei','c.lindqvist','d.moreau','e.tanaka','f.alvarez','g.novak','h.reid','i.petrov','j.lee','k.mensah','l.rossi','m.chen','n.walsh','o.haddad','p.silva','q.nguyen','r.fischer','s.kowalski','t.obi','u.sato','v.dubois','w.ahmed','x.larsen'];
  const hosts=users.map((u,i)=>['WS-'+(101+i),u]).concat([['FIN-LT-031','m.okafor'],['IT-ADM-02','adm.reyes']]);
  const P=[],N=[],D=[];
  const p=(Computer,u,UtcTime,ParentImage,Image,CommandLine,mal)=>P.push({UtcTime,Computer,User:u.includes('\\')?u:'CORP\\'+u,ParentImage,Image,CommandLine,mal:!!mal});
  const deploy=new Set(['WS-103','WS-108','WS-112','WS-119','WS-122']);
  hosts.forEach(([H,u],i)=>{
    p(H,'NT AUTHORITY\\SYSTEM',rt(7,30),S32+'services.exe',S32+'svchost.exe','C:\\Windows\\system32\\svchost.exe -k netsvcs -p');
    p(H,u,rt(7,20,40),WIN+'explorer.exe',OFF+'OUTLOOK.EXE','"'+OFF+'OUTLOOK.EXE"');
    p(H,u,rt(7,20,40),WIN+'explorer.exe',CHROME,'"'+CHROME+'"');
    D.push({UtcTime:rt(8,20),Computer:H,Image:OFF+'OUTLOOK.EXE',QueryName:'outlook.office365.com',QueryResults:'203.0.113.10'});
    D.push({UtcTime:rt(8,90),Computer:H,Image:CHROME,QueryName:'intranet.corp.example',QueryResults:'10.0.0.15'});
    N.push({UtcTime:rt(8,90),Computer:H,Image:OFF+'OUTLOOK.EXE',DestinationIp:'203.0.113.10',DestinationPort:'443',DestinationHostname:'outlook.office365.com'});
    N.push({UtcTime:rt(8,90),Computer:H,Image:CHROME,DestinationIp:'10.0.0.15',DestinationPort:'443',DestinationHostname:'intranet.corp.example'});
    if(i%2===0&&H!=='FIN-LT-031')p(H,u,rt(9,60),OFF+'OUTLOOK.EXE',OFF+'WINWORD.EXE','"'+OFF+'WINWORD.EXE" /n "C:\\Users\\'+u+'\\Documents\\minutes-'+(i+3)+'.docx"');
    if(i%3===0)p(H,u,rt(9,60),WIN+'explorer.exe',OFF+'EXCEL.EXE','"'+OFF+'EXCEL.EXE"');
    if(deploy.has(H))p(H,'NT AUTHORITY\\SYSTEM',rt(10,20),DEPLOY,PS,'powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand '+b64u('Get-HotFix | Export-Csv C:\\ProgramData\\Acme\\hotfix.csv'))});
  p('WS-117','q.nguyen',t(9,58,12,401),OFF+'EXCEL.EXE',WIN+'splwow64.exe','C:\\Windows\\splwow64.exe 12288');
  p('IT-ADM-02','adm.reyes',t(9,30,2,118),WIN+'explorer.exe',S32+'cmd.exe','"C:\\Windows\\system32\\cmd.exe"');
  p('IT-ADM-02','adm.reyes',t(9,31,40,552),S32+'cmd.exe',PS,'powershell.exe -NoProfile -File C:\\Scripts\\weekly-report.ps1');
  p('IT-ADM-02','adm.reyes',t(9,33,5,907),S32+'cmd.exe',S32+'reg.exe','reg.exe query HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run');
  const F='FIN-LT-031',FU='m.okafor';
  p(F,FU,t(9,41,17,208),OFF+'OUTLOOK.EXE',OFF+'WINWORD.EXE','"'+OFF+'WINWORD.EXE" /n "C:\\Users\\m.okafor\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\7KQ2M1ZD\\Q4_bonus_plan.docm"',1);
  p(F,FU,t(9,41,29,663),OFF+'WINWORD.EXE',PS,'powershell.exe -nop -w hidden -enc '+b64u("$u='https://paper-lantern.example/k'; # lab sample: a real loader would download and start the next stage from $u"),1);
  p(F,FU,t(9,41,51,20),PS,LS,'"'+LS+'" -k netsvc',1);
  p(F,FU,t(9,42,3,417),LS,S32+'reg.exe','reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v LanternSvc /t REG_SZ /d "'+LS+' -k netsvc" /f',1);
  p(F,FU,t(9,42,40,95),LS,S32+'cmd.exe','cmd.exe /c systeminfo',1);
  p(F,FU,t(9,42,40,311),S32+'cmd.exe',S32+'systeminfo.exe','systeminfo',1);
  D.push({UtcTime:t(9,41,33,12),Computer:F,Image:PS,QueryName:'paper-lantern.example',QueryResults:'198.51.100.23'});
  D.push({UtcTime:t(9,42,14,870),Computer:F,Image:LS,QueryName:'cdn.paper-lantern.example',QueryResults:'198.51.100.24'});
  N.push({UtcTime:t(9,41,33,240),Computer:F,Image:PS,DestinationIp:'198.51.100.23',DestinationPort:'443',DestinationHostname:'paper-lantern.example'});
  for(let k=0;k<12;k++){const sec=15+k*60;N.push({UtcTime:t(9,42+Math.floor(sec/60),sec%60,100+k*7),Computer:F,Image:LS,DestinationIp:'198.51.100.24',DestinationPort:'443',DestinationHostname:'cdn.paper-lantern.example'})}
  const base=x=>x.split('\\').pop();
  P.forEach(e=>{e.ProcessName=base(e.Image);e.ParentName=base(e.ParentImage)});N.forEach(e=>e.ProcessName=base(e.Image));D.forEach(e=>e.ProcessName=base(e.Image));
  return{proc:P,net:N,dns:D}})();
const FIELDS={proc:['UtcTime','Computer','User','ParentImage','Image','CommandLine','ParentName','ProcessName'],net:['UtcTime','Computer','Image','ProcessName','DestinationIp','DestinationPort','DestinationHostname'],dns:['UtcTime','Computer','Image','ProcessName','QueryName','QueryResults']};

/* ---------- a tiny pipe query language ---------- */
const splitPipes=q=>{const out=[];let cur='',inq=false;for(const c of q){if(c==='"')inq=!inq;if(c==='|'&&!inq){out.push(cur.trim());cur=''}else cur+=c}out.push(cur.trim());return out};
const table=(rows,cols)=>{if(!rows.length)return'(no results)';const w=cols.map(c=>Math.max(c.length,...rows.slice(0,40).map(r=>String(r[c]).length)));
  const line=r=>cols.map((c,i)=>String(r[c]).padEnd(w[i])).join('  ').trimEnd();
  return[line(Object.fromEntries(cols.map(c=>[c,c]))),cols.map((c,i)=>'-'.repeat(w[i])).join('  '),...rows.slice(0,40).map(line)].join('\n')+(rows.length>40?`\n... ${rows.length-40} more rows (add | head N or a where)`:'')};
function query(q){const st=splitPipes(q);const src=st[0].toLowerCase();
  if(!DATA[src])return{e:`Unknown source "${st[0]}". Start with proc, net or dns. Type help.`};
  let rows=DATA[src].slice(),cols=FIELDS[src].filter(c=>!['ParentImage','Image'].includes(c)),fields=FIELDS[src].slice(),counted=false;
  const need=f=>{const m=fields.find(x=>x.toLowerCase()===f.toLowerCase());if(!m)throw new Error(`No field "${f}" here. Fields: ${fields.join(', ')}`);return m};
  try{for(const s of st.slice(1)){let m;
    if((m=s.match(/^where\s+(\w+)\s*(==|!=|contains|startswith|endswith)\s*(?:"([^"]*)"|(\S+))$/i))){const f=need(m[1]),op=m[2].toLowerCase(),v=(m[3]??m[4]).toLowerCase();
      rows=rows.filter(r=>{const x=String(r[f]).toLowerCase();return op==='=='?x===v:op==='!='?x!==v:op==='contains'?x.includes(v):op==='startswith'?x.startsWith(v):x.endsWith(v)})}
    else if(/^count$/i.test(s)){rows=[{count:rows.length}];fields=cols=['count'];counted=true}
    else if((m=s.match(/^count\s+by\s+([\w,\s]+)$/i))){const by=m[1].split(/[\s,]+/).filter(Boolean).map(need),g=new Map();
      rows.forEach(r=>{const k=by.map(b=>r[b]).join('\u0001');if(!g.has(k))g.set(k,Object.assign({count:0},Object.fromEntries(by.map(b=>[b,r[b]]))));g.get(k).count++});
      rows=[...g.values()].sort((a,b)=>b.count-a.count||by.map(f=>String(a[f])).join().localeCompare(by.map(f=>String(b[f])).join()));fields=cols=['count',...by];counted=true}
    else if((m=s.match(/^sort\s+(\w+)(?:\s+(asc|desc))?$/i))){const f=need(m[1]),d=(m[2]||'asc').toLowerCase()==='desc'?-1:1;
      rows=rows.slice().sort((a,b)=>(typeof a[f]==='number'?a[f]-b[f]:String(a[f]).localeCompare(String(b[f])))*d||0)}
    else if((m=s.match(/^head\s+(\d+)$/i)))rows=rows.slice(0,+m[1]);
    else if((m=s.match(/^table\s+([\w,\s]+)$/i)))cols=m[1].split(/[\s,]+/).filter(Boolean).map(need);
    else if((m=s.match(/^distinct\s+(\w+)$/i))){const f=need(m[1]);rows=[...new Set(rows.map(r=>r[f]))].sort().map(v=>({[f]:v}));fields=cols=[f]}
    else throw new Error(`Cannot read "${s}". Stages: where, count, count by, sort, head, table, distinct.`)}}
  catch(err){return{e:err.message}}
  return{o:counted&&cols.length===1?String(rows[0].count):table(rows,cols)}}
const HP='hunt>';
const HCMD={help:{o:`Hunt over one morning of Sysmon logs
from 26 fictional hosts.

Sources
  proc  process creation (event 1)
  net   network connections (event 3)
  dns   DNS queries (event 22)

Stages, joined with |
  where <field> <op> "<value>"
    op: == != contains
        startswith endswith
  count
  count by <field>,<field>
  sort <field> [asc|desc]
  head <n>
  table <field>,<field>
  distinct <field>

Matching ignores case. ProcessName
and ParentName are the file names
from Image and ParentImage.
Type fields to list every field.`},
 fields:{o:Object.entries(FIELDS).map(([k,v])=>`${k.padEnd(5)} ${v.join(', ')}`).join('\n')}};
const HCHIPS=['proc | count','proc | count by ParentName,ProcessName | sort count asc | head 12','proc | where ParentName == "WINWORD.EXE" | table UtcTime,Computer,User,ProcessName',
 'proc | where CommandLine contains "-enc" | count by Computer,ParentName','proc | where Computer == "FIN-LT-031" | sort UtcTime | table UtcTime,ParentName,ProcessName',
 'dns | where Computer == "FIN-LT-031" | table UtcTime,ProcessName,QueryName,QueryResults','net | where ProcessName == "lsvc.exe" | table UtcTime,DestinationIp,DestinationPort',
 'proc | where ProcessName == "reg.exe" | table Computer,CommandLine','net | count by ProcessName,DestinationIp | sort count asc'];

/* ---------- Sigma subset: YAML reader, conditions, matching ---------- */
function yparse(src){const L=[];src.replace(/\t/g,'  ').split('\n').forEach((raw,n)=>{const l=raw.replace(/\s+#(?=(?:[^']*'[^']*')*[^']*$).*$/,'');if(l.trim()&&!/^\s*#/.test(l))L.push({ind:l.match(/^ */)[0].length,t:l.trim(),n:n+1})});
  let i=0;const sc=s=>{s=s.trim();if(/^'.*'$/.test(s))return s.slice(1,-1).replace(/''/g,"'");if(/^".*"$/.test(s))return s.slice(1,-1);if(/^\[.*\]$/.test(s))return s.slice(1,-1).split(',').map(sc).filter(x=>x!=='');if(/^(true|false)$/i.test(s))return s.toLowerCase()==='true';if(/^-?\d+$/.test(s))return+s;return s};
  const blk=ind=>{if(L[i].t.startsWith('- ')||L[i].t==='-'){const a=[];while(i<L.length&&L[i].ind===ind&&L[i].t.startsWith('-')){a.push(sc(L[i].t.slice(1)));i++}return a}
    const o={};while(i<L.length&&L[i].ind===ind){const m=L[i].t.match(/^([^:'"]+?):(?:\s+(.*))?$/);if(!m)throw new Error(`line ${L[i].n}: expected "key: value"`);const k=m[1].trim();i++;
      if(m[2]!=null&&m[2]!=='')o[k]=sc(m[2]);else if(i<L.length&&(L[i].ind>ind||(L[i].ind===ind&&L[i].t.startsWith('- '))))o[k]=blk(L[i].ind);else o[k]=null}
    if(i<L.length&&L[i].ind>ind)throw new Error(`line ${L[i].n}: unexpected indentation`);return o};
  if(!L.length)throw new Error('The rule is empty.');const r=blk(L[0].ind);if(i<L.length)throw new Error(`line ${L[i].n}: unexpected indentation`);return r}
const wild=p=>{let r='';for(let k=0;k<p.length;k++){const c=p[k];if(c==='\\'&&'*?\\'.includes(p[k+1]||'')){r+=p[k+1].replace(/[.*+?^${}()|[\]\\]/g,'\\$&');k++}else if(c==='*')r+='.*';else if(c==='?')r+='.';else r+=c.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')}return new RegExp('^'+r+'$','is')};
const MODS=['contains','startswith','endswith','all'];
function compileSel(name,sel){if(!sel||typeof sel!=='object'||Array.isArray(sel))throw new Error(`Selection "${name}" must be a map of fields. This lab does not support keyword lists.`);
  const tests=Object.entries(sel).map(([k,v])=>{const [f,...mods]=k.split('|');const bad=mods.find(m=>!MODS.includes(m));if(bad)throw new Error(`Modifier "${bad}" is not supported in this lab (contains, startswith, endswith, all).`);
    const vals=(Array.isArray(v)?v:[v]).map(x=>{let p=String(x);if(mods.includes('contains'))p='*'+p+'*';else if(mods.includes('startswith'))p=p+'*';else if(mods.includes('endswith'))p='*'+p;return wild(p)});
    return{f,all:mods.includes('all'),vals}});
  return ev=>tests.every(t=>{const x=ev[t.f];if(x==null)return false;return t.all?t.vals.every(r=>r.test(String(x))):t.vals.some(r=>r.test(String(x)))})}
function compileCond(cond,sels){const toks=String(cond).match(/\(|\)|\b1 of [\w*]+|\ball of [\w*]+|[\w*]+/gi)||[];let k=0;
  const pat=p=>{const re=p==='them'?/^/:wild(p);const ns=Object.keys(sels).filter(n=>re.test(n));if(!ns.length)throw new Error(`No selection matches "${p}".`);return ns};
  const atom=()=>{const t=toks[k++];if(t==null)throw new Error('The condition ended too early.');
    if(t==='('){const e=or();if(toks[k++]!==')')throw new Error('Missing ) in the condition.');return e}
    let m;if((m=t.match(/^(1|all) of (.+)$/i))){const ns=pat(m[2]);return m[1]==='1'?ev=>ns.some(n=>sels[n](ev)):ev=>ns.every(n=>sels[n](ev))}
    if(/^(and|or|not)$/i.test(t))throw new Error(`Unexpected "${t}" in the condition.`);if(!sels[t])throw new Error(`The condition uses "${t}", which is not defined under detection.`);return sels[t]};
  const not=()=>{if(/^not$/i.test(toks[k]||'')){k++;const e=not();return ev=>!e(ev)}return atom()};
  const and=()=>{let e=not();while(/^and$/i.test(toks[k]||'')){k++;const a=e,b=not();e=ev=>a(ev)&&b(ev)}return e};
  const or=()=>{let e=and();while(/^or$/i.test(toks[k]||'')){k++;const a=e,b=and();e=ev=>a(ev)||b(ev)}return e};
  const e=or();if(k<toks.length)throw new Error(`Could not read the condition near "${toks[k]}".`);return e}
function sigmaRun(src){let r;try{r=yparse(src)}catch(e){return{err:e.message}}
  if(!r||typeof r!=='object'||!r.detection||typeof r.detection!=='object')return{err:'A Sigma rule needs a detection: section.'};
  const ls=r.logsource||{};if(ls.category&&ls.category!=='process_creation')return{err:`This lab only has process_creation events (Sysmon event 1), not ${ls.category}.`};
  const {condition,...rest}=r.detection;if(!condition)return{err:'detection: needs a condition.'};
  try{const sels=Object.fromEntries(Object.entries(rest).map(([n,s])=>[n,compileSel(n,s)]));const c=compileCond(condition,sels);
    const unknown=[...new Set(Object.values(rest).flatMap(s=>Object.keys(s).map(k=>k.split('|')[0])).filter(f=>!FIELDS.proc.includes(f)))];
    const hits=DATA.proc.filter(c);return{hits,mal:hits.filter(e=>e.mal).length,ben:hits.filter(e=>!e.mal).length,unknown,title:r.title||'(untitled)'}}
  catch(e){return{err:e.message}}}
const SR={
office:['Office app spawns a shell',String.raw`title: Office application spawns a shell
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
      - '\POWERPNT.EXE'
    Image|endswith:
      - '\powershell.exe'
      - '\cmd.exe'
      - '\wscript.exe'
  condition: selection
level: high`,[1,0]],
broad:['Any PowerShell (too broad)',String.raw`title: PowerShell started
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
  condition: selection
level: low`,[1,6]],
enc:['Encoded PowerShell',String.raw`title: Encoded PowerShell command line
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  condition: selection
level: medium`,[1,5]],
encf:['Encoded PowerShell, tuned',String.raw`title: Encoded PowerShell command line
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  filter_deploy:
    ParentImage: 'C:\Program Files\Acme\DeployAgent\deployagent.exe'
    User: 'NT AUTHORITY\SYSTEM'
  condition: selection and not filter_deploy
level: medium`,[1,0]],
run:['Run key added with reg.exe',String.raw`title: Run key added with reg.exe
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\reg.exe'
    CommandLine|contains|all:
      - ' add '
      - '\CurrentVersion\Run'
  condition: selection
level: medium`,[1,0]]};
function sigmaLab(box){box.className='panel';
  box.innerHTML=`<h3>Run Sigma rules against the hunt data</h3><p class="mini" style="margin:0 0 8px">Pick a rule or write your own, then run it over the same process-creation events. A good rule fires on the attack and stays quiet elsewhere. This lab supports the core of the <a href="${SIGMA}">Sigma format</a>: field maps, lists, the contains, startswith, endswith and all modifiers, * wildcards, and conditions with and, or, not, parentheses, 1 of and all of.</p>
<div class="row" style="flex-wrap:wrap;gap:6px;margin-bottom:6px"><select class="gp" aria-label="Load a rule">${Object.entries(SR).map(([k,[l]])=>`<option value="${k}">${esc(l)}</option>`).join('')}</select><button type="button" class="go gr">Run rule</button></div>
<textarea class="gt mono" rows="14" spellcheck="false" aria-label="Sigma rule" style="width:100%;box-sizing:border-box;font-size:12px;font-variant-ligatures:none"></textarea>
<div class="go2" aria-live="polite" style="margin-top:6px"></div>`;
  const run=()=>{const R=sigmaRun($('.gt',box).value),o=$('.go2',box);
    if(R.err){o.innerHTML=`<p class="fb" style="color:var(--red);margin:4px 0"><b>Rule error:</b> ${esc(R.err)}</p>`;return R}
    const verdict=R.mal&&!R.ben?'Clean: it catches the attack and nothing else in this data.':R.mal?`Noisy: ${R.ben} benign event${R.ben>1?'s':''} would also alert. Look at what they share and filter it narrowly.`:R.ben?'It misses the attack and alerts on benign activity.':'No hits at all.';
    o.innerHTML=`<p class="fb" style="margin:4px 0"><b>${R.hits.length} hit${R.hits.length===1?'':'s'}</b>: ${R.mal} in the attack chain, ${R.ben} benign. ${verdict}</p>${R.unknown.length?`<p class="mini" style="margin:2px 0">Field${R.unknown.length>1?'s':''} not in this data: ${esc(R.unknown.join(', '))}. Fields are case-sensitive in Sigma.</p>`:''}${R.hits.length?`<div class="tablebox"><table class="stack"><thead><tr><th>Host</th><th>Parent → process</th><th>Command line</th></tr></thead><tbody>${R.hits.slice(0,10).map(e=>`<tr><td class="mono">${esc(e.Computer)}${e.mal?' <b style="color:var(--red)">attack</b>':''}</td><td class="mono">${esc(e.ParentName)} → ${esc(e.ProcessName)}</td><td class="mono" style="word-break:break-all">${esc(e.CommandLine.length>90?e.CommandLine.slice(0,90)+'…':e.CommandLine)}</td></tr>`).join('')}</tbody></table></div>`:''}`;return R};
  const load=k=>{$('.gt',box).value=SR[k][1]};$('.gp',box).onchange=e=>{load(e.target.value);run()};$('.gr',box).onclick=run;load('office');run();
  box._run=src=>{$('.gt',box).value=src;return run()};box._p=k=>{$('.gp',box).value=k;load(k);return run()}}
const sigmaTest=box=>{const f=[];Object.entries(SR).forEach(([k,[l,,exp]])=>{const R=box._p(k);if(R.err||R.mal!==exp[0]||R.ben!==exp[1])f.push(`sigma: "${l}" gave ${R.err||[R.mal,R.ben]} not ${exp}`)});
  if(!box._run('title: x\ndetection:\n  sel:\n    Image|re: x\n  condition: sel').err)f.push('sigma: unsupported modifier not rejected');
  if(!box._run('detection:\n  sel:\n    Image: x\n  condition: nope').err)f.push('sigma: undefined selection not rejected');
  let R=box._run('detection:\n  selection_a:\n    ProcessName: lsvc.exe\n  selection_b:\n    ProcessName: systeminfo.exe\n  condition: 1 of selection_*');if(R.err||R.mal!==2)f.push('sigma: "1 of" failed');
  R=box._run('detection:\n  sel:\n    Image|endswith: \'\\reg.exe\'\n    CommandLine|contains: \'\\CurrentVersion\\Run\'\n  condition: sel');if(R.err||R.mal!==1||R.ben!==1)f.push('sigma: without |all the reg query should be a false positive');
  R=box._run('detection:\n  sel:\n    ParentImage: \'*\\EXCEL.EXE\'\n  condition: sel');if(R.err||R.ben!==1)f.push('sigma: wildcard match failed');
  box._p('office');return f};

CFM.register({id:23,title:'Threat intel and hunting',
intro:`<p class="lead">Threat intelligence tells you what adversaries do; hunting checks whether they are doing it to you; detection engineering makes sure you notice next time without having to look.</p><p>You will make an adversary adapt against your detections, map a report to ATT&CK, check a STIX bundle, hunt through a morning of Sysmon logs for a fictional intrusion called Paper Lantern, and turn what you find into Sigma rules.</p>`,
hero:{t:'custom',render:hero,test:heroTest},
sections:[
{id:'intel',title:'What intelligence is for',nav:'Intel',cols:true,blocks:[
{t:'html',h:`<p>Intelligence is information that has been analysed to answer a question someone needs answered. Raw feeds of IP addresses are data; "this group targets finance staff with macro documents, and here is how to spot it" is intelligence.</p>
<div class="tablebox"><table class="stack"><thead><tr><th>Level</th><th>Answers</th><th>For</th><th>Lifespan</th></tr></thead><tbody>
<tr><td><b>Strategic</b></td><td>Who is likely to target us, and why? What does it mean for risk?</td><td>Leadership, risk owners</td><td>Months to years</td></tr>
<tr><td><b>Operational</b></td><td>Which campaigns are active, how do they work, what do they want?</td><td>Incident response, hunt teams</td><td>Weeks to months</td></tr>
<tr><td><b>Tactical</b></td><td>Which techniques and indicators should we detect or block now?</td><td>SOC, detection engineers</td><td>Hours (IOCs) to months (TTPs)</td></tr></tbody></table></div>
<p>Good programmes start from <b>requirements</b>: written questions such as "Are groups that target our sector using techniques we cannot detect?" Collection, analysis and sharing follow from those, and consumers' feedback refines them. That loop is the intelligence cycle.</p>`},
{t:'html',h:`<h3>The Diamond Model</h3><p>Every intrusion event has four parts: an <b>adversary</b> uses a <b>capability</b> over <b>infrastructure</b> against a <b>victim</b>. Knowing one corner lets you pivot to the others: the C2 domain (infrastructure) leads to other malware samples that used it (capability), which lead to other victims.</p>${diamond}<p class="mini">From Caltagirone, Pendergast and Betz, <a href="${DIAMOND}">The Diamond Model of Intrusion Analysis</a> (2013). The example is fictional.</p>`}]},
{id:'pyramid',title:'Indicators and the Pyramid of Pain',nav:'Pyramid',blocks:[
{t:'html',h:`<p>Bianco's point: the value of an indicator is how much pain it causes the adversary when you deny it to them. Hashes, IPs and domains are easy to share and quick to block, and just as quick to change. Behaviour (TTPs) is hard to detect but expensive to change. Use both: indicators for fast containment, behaviour for detections that last.</p>`},
{t:'sort',title:'Place each Paper Lantern indicator on the pyramid',intro:'From the fictional report used throughout this module.',itemLabel:'Indicator',options:LAYERS.map(l=>l.n),items:[
['SHA-256 of Q4_bonus_plan.docm',0,'A file hash: one changed byte and it is useless.'],
['198.51.100.24',1,'An IP address.'],
['cdn.paper-lantern.example',2,'A domain name.'],
['HTTPS beacons every 60 seconds to /k',3,'A network artifact: a trace of how the tool talks.'],
['A Run key value named LanternSvc',3,'A host artifact: the exact name is a detail they can change in their tooling.'],
['The lanternload loader, recognised by its behaviour in any build',4,'A tool: detecting it in every build forces a new tool.'],
['Office documents that start PowerShell with encoded commands',5,'A TTP: how they operate, whatever the tool or infrastructure.'],
['Persisting through per-user Run keys, whatever the value name',5,'Also a TTP. Compare it with the LanternSvc artifact above.']]}]},
{id:'attack',title:'Map a report to ATT&CK',nav:'ATT&CK',blocks:[
{t:'html',h:`<p>MITRE ATT&CK (currently <a href="${ATTV}">v19</a>) is a shared vocabulary for adversary behaviour: tactics are the goal (why), techniques are how. Mapping a report turns prose into something you can compare against your detections. <a href="${CMAP}">CISA's mapping guidance</a> suggests a simple order: find the behaviour, research it, decide the tactic first, then the technique and sub-technique.</p>`},
{t:'custom',render:mapLab,test:mapTest}]},
{id:'share',title:'Share it: STIX 2.1 and TLP',nav:'Share',blocks:[
{t:'html',h:`<p>Intelligence is only useful when it reaches people who can act on it. <a href="${SP150}">NIST SP 800-150</a> covers how to set up sharing relationships; two standards make the sharing itself work:</p>
<ul><li><b>STIX 2.1</b> (OASIS) is a JSON format for threat intelligence: objects such as intrusion-set, malware, attack-pattern and indicator, joined by relationship objects (uses, indicates, attributed-to). Indicators carry patterns like <span class="mono">[domain-name:value = 'cdn.paper-lantern.example']</span>. TAXII is the companion protocol for exchanging STIX over HTTPS.</li>
<li><b>TLP 2.0</b> (FIRST) tells recipients how far they may pass something on. It is a sharing boundary, not a classification scheme.</li></ul>`},
{t:'custom',render:stixLab,test:stixTest},
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Label</th><th>Recipients may share with</th></tr></thead><tbody>
<tr><td class="mono"><b>TLP:RED</b></td><td>No one. For the eyes and ears of the individual recipients only; in a meeting, only those present.</td></tr>
<tr><td class="mono"><b>TLP:AMBER</b></td><td>Their own organisation and its clients, on a need-to-know basis.</td></tr>
<tr><td class="mono"><b>TLP:AMBER+STRICT</b></td><td>Their own organisation only.</td></tr>
<tr><td class="mono"><b>TLP:GREEN</b></td><td>Their community, but not public channels.</td></tr>
<tr><td class="mono"><b>TLP:CLEAR</b></td><td>Anyone, subject to copyright. CLEAR replaced WHITE in TLP 2.0 (August 2022).</td></tr></tbody></table></div><p class="mini">Source: <a href="${TLP}">FIRST TLP 2.0</a>. To share more widely than the label allows, ask the source for permission.</p>`},
{t:'sort',title:'Which label fits?',intro:'You are the source. Choose the most open label that still protects what needs protecting.',itemLabel:'Situation',options:['TLP:RED','TLP:AMBER','TLP:AMBER+STRICT','TLP:GREEN','TLP:CLEAR'],items:[
['A victim tells a small call of responders, by name, how they were breached; it must go no further',0,'Only the people on the call.'],
['Paper Lantern IOCs your managed-security clients need to block on their own networks',1,'AMBER includes clients by default.'],
['Details of a breach at your company that must not leave it, not even to clients',2,'AMBER+STRICT: organisation only.'],
['A Sigma rule for the lure behaviour, for members of your sector ISAC',3,'Useful to the whole community, not meant for public posting.'],
['A public advisory with mitigations for a widely exploited product',4,'Anyone may read and share it.']]}]},
{id:'hunt',title:'Hunt: a morning of Sysmon logs',nav:'Hunt',blocks:[
{t:'html',h:`<p>Hunting is a proactive search for threats your alerts missed. Splunk's <a href="${PEAK}">PEAK framework</a> (Prepare, Execute, Act with Knowledge) describes three kinds of hunt: <b>hypothesis-driven</b>, <b>baseline</b> (exploring what normal looks like, then the outliers) and <b>model-assisted</b> (using a machine-learning model to surface anomalies). This lab combines the first two. The data comes from <a href="${SYSMON}">Sysmon</a>, Microsoft's free system-monitoring driver.</p>`},
{t:'steps',title:'One hypothesis-driven hunt',steps:[
{m:'Prepare: the hypothesis',tag:'Prepare',d:'A new report says Paper Lantern sends finance staff macro documents that start PowerShell. Hypothesis: "If Paper Lantern reached us, an Office process started PowerShell or cmd on one of our hosts in the last 7 days."'},
{m:'Prepare: the data',tag:'Prepare',d:'You need process-creation events with parent and child names (Sysmon event 1 or EDR telemetry), DNS and network events to follow up, and to know how long they are kept.'},
{m:'Execute: stack and search',tag:'Execute',d:'Count parent → child pairs across the fleet and read the rarest. Rare is a lead, not a verdict: a pair seen once can be harmless.'},
{m:'Execute: pivot',tag:'Execute',d:'On a suspicious host, read events in time order, then follow the network and DNS trail to infrastructure. Each answer is a Diamond Model pivot.'},
{m:'Act: escalate',tag:'Act',d:'Confirmed malicious activity goes to incident response (module 17) with the evidence: host, user, times, IOCs.'},
{m:'Act: keep the knowledge',tag:'Act',d:'Write a detection so this never needs a manual hunt again, record the hunt and what normal looked like, and share indicators with the right TLP.'}],src:`From <a href="${PEAK}">Splunk's PEAK threat hunting framework</a>.`},
{t:'terminal',prompt:HP,start:'help',cmds:HCMD,fallback:query,intro:'<p>Start with a stack count, then pivot. Every query runs over the synthetic data in your browser.</p>',chips:['fields',...HCHIPS],
testCmds:['help','proc | where Foo == "x"','proc | frobnicate','proc | where ProcessName == "nothing.exe"'],expectErr:['proc | where Foo == "x"','proc | frobnicate']},
{t:'check',title:'Hunt findings',intro:'Everything you need is in the logs above.',qs:[
{q:'Which host ran PowerShell started by Word?',ph:'host',mode:'ci',ans:['FIN-LT-031'],ok:'Correct. The stack count showed WINWORD.EXE → powershell.exe exactly once.',hint:'Filter on ParentName == "WINWORD.EXE".'},
{q:'Which user was signed in?',ph:'user',mode:'ci',ans:['m.okafor','corp\\m.okafor'],ok:'Correct. Talk to them and find the email: other recipients may have it too.',hint:'Add User to the table.'},
{q:'Which domain did that PowerShell look up?',ph:'domain',mode:'ci',ans:['paper-lantern.example'],ok:'Correct: infrastructure from the report.',hint:'dns, filtered to the host.'},
{q:'Which IP does lsvc.exe keep contacting?',ph:'IP',mode:'ci',ans:['198.51.100.24'],ok:'Correct. Block it, but remember where it sits on the pyramid.',hint:'net, filtered on ProcessName.'},
{q:'Every how many seconds does it beacon?',ph:'seconds',mode:'ci',ans:['60'],ok:'Correct: regular intervals are a classic beacon sign, and a network artifact.',hint:'Compare the UtcTime of consecutive connections.'},
{q:'What is the name of the Run key value it created?',ph:'value name',mode:'ci',ans:['LanternSvc'],ok:'Correct. Removing it is part of eradication.',hint:'Look at reg.exe command lines; /v names the value.'},
{q:'How many hosts ran encoded PowerShell from the deployment agent?',ph:'number',mode:'ci',ans:['5'],ok:'Correct: benign, and exactly why encoded-command rules need tuning.',hint:'Count by Computer,ParentName where CommandLine contains "-enc".'},
{q:'What started splwow64.exe on WS-117, a pair seen only once?',ph:'process',mode:'ci',ans:['EXCEL.EXE','excel'],ok:'Correct. splwow64 is Windows\' 64-bit print driver host: Excel printing. Rare but harmless.',hint:'Filter on ProcessName == "splwow64.exe".'}]}]},
{id:'sigma',title:'Turn the hunt into detections',nav:'Sigma',blocks:[
{t:'html',h:`<p>Sigma is an open, vendor-neutral format for log detections, written in YAML. One rule converts into queries for many SIEMs with <a href="${SCLI}">sigma-cli</a>, so a rule written once can be shared (with a TLP label) and run anywhere. Within a selection, different fields must all match (AND); a list of values matches if any one does (OR); the condition line combines selections.</p>`},
{t:'custom',render:sigmaLab,test:sigmaTest}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'MISP',w:'Open-source threat intelligence platform for storing, correlating and sharing indicators, developed with CIRCL and a large community.',h:'Events hold attributes (domains, IPs, hashes) and objects; tags apply taxonomies such as TLP, and galaxies attach ATT&CK techniques. Instances sync with each other, and data exports to formats including STIX.',c:['Create an event, add attributes such as domain, ip-dst and sha256','Tag it with a TLP label and the ATT&CK techniques','Share it with a sharing group or a synced community'],r:'Correlation shows when an attribute appears in another event: often the first sign two incidents are linked.',sec:'Honour the TLP of everything you receive; sync settings decide what leaves your instance.',src:[[MISP,'MISP project']]},
{n:'OpenCTI',w:'Open-source threat intelligence platform from Filigran that stores knowledge as a STIX 2.1 graph.',h:'Connectors import from MISP, ATT&CK, vendor feeds and reports; analysts link actors, campaigns, malware, techniques and indicators, then explore the graph.',c:['Import the ATT&CK dataset with its connector','Create a report and link its entities','Open the knowledge graph of an intrusion set'],r:'Each entity shows its relationships and the reports behind them, so you can trace every claim to a source.',sec:'Connectors run with API tokens: scope them and keep them out of shared configuration.',src:[[OCTI,'OpenCTI on GitHub']]},
{n:'ATT&CK Navigator',w:'MITRE\'s web app for colouring and annotating the ATT&CK matrix.',h:'A layer is a JSON file of techniques with scores, colours and comments. Layers can be combined, for example "techniques used by groups that target us" minus "techniques we detect".',c:['Create a new Enterprise layer','Search for a technique, give it a score and a colour','Export the layer as JSON to share or SVG to present'],r:'Coverage layers make gaps visible, which turns into a prioritised hunting and detection backlog.',sec:'A coverage layer is a map of what you cannot see: label it at least TLP:AMBER+STRICT.',src:[[NAV,'ATT&CK Navigator']]},
{n:'sigma-cli',w:'The command-line converter for Sigma rules, built on pySigma.',h:'Backends turn rules into SIEM queries; processing pipelines map Sigma\'s generic field names to the ones your logs use, such as Sysmon fields.',c:['sigma plugin list','sigma plugin install splunk','sigma convert -t splunk -p sysmon rules/'],r:'Output is one query per rule for the chosen backend; formats such as saved searches are listed by sigma list formats.',sec:'Review converted queries before deploying: a wrong field mapping silently matches nothing.',src:[[SCLI,'sigma-cli README']]},
{n:'Sysmon',w:'Microsoft Sysinternals\' free Windows service and driver that logs process, network, file and registry activity.',h:'Events go to the Microsoft-Windows-Sysmon/Operational log: event 1 is process creation with full command line and parent, 3 is a network connection, 22 a DNS query. A configuration file decides what is logged.',c:['sysmon64 -accepteula -i sysmonconfig.xml','sysmon64 -c sysmonconfig.xml','sysmon64 -c'],r:'-i installs with a configuration, -c with a file updates it, and -c alone prints the active configuration.',sec:'Start from a well-known community configuration and tune it; logging everything floods the SIEM.',src:[[SYSMON,'Sysmon on Microsoft Learn']]}]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'On the Pyramid of Pain, which indicator costs the adversary most to change?',o:['Hash values','Domain names','Tools','TTPs'],a:3,e:'Changing behaviour means new tradecraft, not just new files or servers.',s:POP},
{q:'Who may receive information marked TLP:AMBER+STRICT?',o:['Anyone','The recipient\'s community','The recipient\'s organisation only','Only people at the meeting'],a:2,e:'Plain AMBER also allows the organisation\'s clients.',s:TLP},
{q:'Which properties must a STIX 2.1 indicator have, besides the common ones?',o:['name and description','pattern, pattern_type and valid_from','indicator_types only','kill_chain_phases'],a:1,e:'name and indicator_types are optional in 2.1.',s:STIX},
{q:'A parent → child pair appears once in a fleet-wide stack count. What is it?',o:['Malicious by definition','A lead to investigate','Noise to ignore','A Sigma rule'],a:1,e:'EXCEL.EXE → splwow64.exe was rare and harmless.',s:PEAK},
{q:'In a Sigma selection with two fields, one of which has a list of three values, when does it match?',o:['Either field matches','Both fields match, with any one of the three values','All three values match','Never'],a:1,e:'Fields are ANDed, list values ORed, unless you add |all.',s:SIGMA},
{q:'"lanternload added a value under CurrentVersion\\Run" maps to which technique?',o:['T1053.005','T1547.001','T1059.001','T1105'],a:1,e:'Registry Run Keys / Startup Folder, under Persistence.',s:ATT('T1547/001')},
{q:'When mapping a report to ATT&CK, CISA suggests deciding what first?',o:['The threat actor','The tactic, then the technique','The CVE','The hash'],a:1,e:'Tactics are the adversary\'s goal; techniques are how.',s:CMAP}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[POP,'David Bianco','The Pyramid of Pain (2013, updated 2014)'],[TLP,'FIRST','Traffic Light Protocol 2.0'],[STIX,'OASIS','STIX Version 2.1'],[SP150,'NIST SP 800-150','Guide to Cyber Threat Information Sharing'],
[DIAMOND,'Caltagirone, Pendergast, Betz','The Diamond Model of Intrusion Analysis (2013)'],[ATTV,'MITRE ATT&CK','Version history (v19)'],[CMAP,'CISA','Best Practices for MITRE ATT&CK Mapping'],
[ATT('T1566/001'),'MITRE ATT&CK T1566.001','Spearphishing Attachment'],[ATT('T1204/002'),'MITRE ATT&CK T1204.002','Malicious File'],[ATT('T1059/001'),'MITRE ATT&CK T1059.001','PowerShell'],[ATT('T1105'),'MITRE ATT&CK T1105','Ingress Tool Transfer'],[ATT('T1547/001'),'MITRE ATT&CK T1547.001','Registry Run Keys / Startup Folder'],[ATT('T1082'),'MITRE ATT&CK T1082','System Information Discovery'],[ATT('T1071/001'),'MITRE ATT&CK T1071.001','Web Protocols'],
[PEAK,'Splunk','The PEAK threat hunting framework'],[SYSMON,'Microsoft Learn','Sysmon'],[SIGMA,'SigmaHQ','Sigma rules'],[SCLI,'SigmaHQ','sigma-cli'],[MISP,'MISP project','MISP'],[OCTI,'Filigran','OpenCTI'],[NAV,'MITRE','ATT&CK Navigator']
]}]}
]});
}
