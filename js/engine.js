/* Cyber field manual engine: routing, module loading, shared lab blocks and self-tests. */
{
const $=(s,r=document)=>r.querySelector(s);
const $$=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const h=html=>{const t=document.createElement('template');t.innerHTML=String(html).trim();return t.content.firstElementChild};
const wait=ms=>new Promise(r=>setTimeout(r,ms));
const LEVELS=['Foundations','Core security','Offense and defense in practice','Advanced'];
const CAT=[
[1,'Networking','Packets, IP, TCP and UDP, ports, ping, traceroute, tcpdump, Wireshark'],
[1,'DNS, HTTP and the web','How names resolve and how browsers and servers talk'],
[1,'Linux command line','Files, permissions, users, processes and logs'],
[1,'Windows internals','Accounts, the registry, services, PowerShell and Event Logs'],
[1,'Security principles and risk','CIA, least privilege, NIST CSF 2.0 and measuring risk'],
[1,'Scripting for security','Python and Bash to parse logs and automate checks'],
[2,'Cryptography and TLS','Hashing, encryption, certificates and TLS 1.3'],
[2,'Identity, MFA and OAuth','Passwords, MFA, OAuth, OpenID Connect and Kerberos'],
[2,'Web application security','Exploit and fix each OWASP Top 10:2025 risk'],
[2,'Vulnerabilities and CVEs','CVE records, CVSS scoring and the KEV catalog'],
[2,'Network defense','Firewalls, VPNs and segmentation'],
[2,'Social engineering','Phishing, pretexting and reading email headers'],
[3,'Reconnaissance and scanning','Nmap in depth, OSINT and attack surface'],
[3,'Exploitation: how it works and how to stop it','Weakness classes, memory safety, hardening and safe downloads'],
[3,'Privilege escalation defense','Least privilege on Linux and Windows, and auditing for escalation risks'],
[3,'Logging, SIEM and detection','Hunting in logs and writing Sigma rules'],
[3,'Incident response','NIST SP 800-61 Rev. 3 in a live scenario'],
[3,'Wireless security','Wi-Fi handshakes, WPA2 and WPA3, Bluetooth'],
[4,'Malware analysis','Static and dynamic triage, YARA rules'],
[4,'Reverse engineering','Assembly basics, Ghidra and reading compiled code'],
[4,'Cloud security','IAM, storage exposure and cloud audit tools'],
[4,'Active Directory','How AD works, common weaknesses, tiering and detection'],
[4,'Threat intel and hunting','Mapping campaigns to ATT&CK and hunting them'],
[4,'AI and security','Prompt injection, model abuse and AI for defenders']
];
const BUILT=new Set([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24]);
const pad=n=>String(n).padStart(2,'0');
const CFM={V:(document.currentScript&&new URL(document.currentScript.src).searchParams.get('v'))||'',$,$$,esc,h,wait,LEVELS,CAT,BUILT,mods:{},_wait:{},tests:[],blocks:{},
  register(m){this.mods[m.id]=m;(this._wait[m.id]||[]).splice(0).forEach(f=>f(m))}};
window.CFM=CFM;

function loadMod(n){
  if(CFM.mods[n])return Promise.resolve(CFM.mods[n]);
  return new Promise((res,rej)=>{
    (CFM._wait[n]=CFM._wait[n]||[]).push(res);
    if(!$(`script[data-mod="${n}"]`)){const s=document.createElement('script');s.src=`modules/m${pad(n)}.js${CFM.V?'?v='+CFM.V:''}`;s.dataset.mod=n;s.onerror=()=>rej(new Error('Could not load module '+n));document.body.appendChild(s)}
  });
}

/* ---------- shared blocks ---------- */
const B=CFM.blocks;
B.html=(b,el)=>{el.appendChild(h(`<div>${b.h}</div>`))};
B.sources=(b,el)=>{el.appendChild(h(`<ul class="srcs">${b.list.map(([u,t,note])=>`<li><a href="${esc(u)}">${esc(t)}</a>${note?', '+esc(note):''}</li>`).join('')}</ul>`))};

B.tools=(b,el)=>{
  el.appendChild(h(`<div class="tools">${b.items.map(t=>`<article class="panel tool"><h3 class="mono">${esc(t.n)}</h3><p style="margin:0">${esc(t.w)}</p><dl><dt>How it works</dt><dd>${esc(t.h)}</dd><dt>Commands that matter</dt><dd>${t.c.map(c=>`<pre><code>${esc(c)}</code><button class="cp" type="button">Copy</button></pre>`).join('')}</dd><dt>Reading the output</dt><dd>${esc(t.r)}</dd><dt>Security use</dt><dd>${esc(t.sec)}</dd></dl><div class="src">Source: ${t.src.map(([u,l])=>`<a href="${esc(u)}">${esc(l)}</a>`).join(', ')}</div></article>`).join('')}</div>`));
};

B.terminal=(b,el)=>{
  const user=b.prompt||'student@lab:~$';
  const box=h(`<div class="term" role="region" aria-label="Simulated terminal"><div class="out" aria-live="polite"></div><form class="prompt"><label></label><input autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Command"></form></div>`);
  const out=$('.out',box),tin=$('input',box);$('label',box).textContent=user;
  box.style.setProperty('--pr',JSON.stringify(user+' '));
  const chips=h(`<div class="chips"></div>`);
  const hist=[];let hi=0;
  const line=(cls,txt)=>{const d=document.createElement('div');d.className=cls;d.textContent=txt;out.appendChild(d);return d};
  const norm=c=>c.trim().replace(/\s+/g,' ');
  function respond(c){
    let r=b.cmds[c];
    if(!r&&b.fallback)r=b.fallback(c);
    if(!r)return{e:`${c.split(' ')[0]}: command not found in this lab. Type help.`};
    return typeof r==='function'?r(c):r;
  }
  function run(raw){
    const c=norm(raw);if(!c)return null;hist.push(c);hi=hist.length;
    const cl=line('cmd',c);cl.dataset.p=user;
    if(c==='clear'){out.textContent='';return{}}
    const res=respond(c)||{};
    if(res.e)line('err',res.e);if(res.o)line('',res.o);if(res.x)line('ex',res.x);
    out.scrollTop=out.scrollHeight;return res;
  }
  $('form',box).addEventListener('submit',e=>{e.preventDefault();run(tin.value);tin.value=''});
  tin.addEventListener('keydown',e=>{if(e.key==='ArrowUp'&&hi>0){hi--;tin.value=hist[hi];e.preventDefault()}else if(e.key==='ArrowDown'){hi=Math.min(hist.length,hi+1);tin.value=hist[hi]||'';e.preventDefault()}});
  (b.chips||[]).forEach(c=>{const x=document.createElement('button');x.type='button';x.textContent=c;x.onclick=()=>{run(c);tin.focus({preventScroll:true})};chips.appendChild(x)});
  const wrap=h(`<div></div>`);
  if(b.intro)wrap.appendChild(h(`<div>${b.intro}</div>`));
  wrap.appendChild(box);wrap.appendChild(chips);
  el.appendChild(wrap);
  if(b.start)run(b.start);
  CFM.tests.push(async()=>{const f=[];for(const c of [...(b.chips||[]),...(b.testCmds||[])]){const r=run(c);if(!r||(r.e&&!(b.expectErr||[]).includes(c)))f.push(`terminal: "${c}" gave an error`);else if(!r.o&&!r.e)f.push(`terminal: "${c}" printed nothing`)}if(respond('definitely-not-a-cmd').e===undefined)f.push('terminal: unknown command not rejected');out.textContent='';if(b.start)run(b.start);return f});
};

/* answer checks: q.ans is a list of accepted strings; mode "set" compares comma lists, "ci" ignores case */
const normAns=(v,mode)=>{v=String(v).trim();if(mode==='set')return v.split(/[\s,]+/).filter(Boolean).map(x=>x.toLowerCase()).sort().join(',');if(mode==='ci')return v.toLowerCase().replace(/\s+/g,' ');return v};
B.check=(b,el)=>{
  const wrap=h(`<div>${b.title?`<h3>${esc(b.title)}</h3>`:''}${b.intro?`<p>${b.intro}</p>`:''}</div>`);
  b.qs.forEach((q,i)=>{
    const id='q'+Math.random().toString(36).slice(2,8);
    const row=h(`<div class="q"><label for="${id}">${i+1}. ${esc(q.q)}</label><div class="row"><input type="text" id="${id}" placeholder="${esc(q.ph||'')}"><button type="button">Check</button></div><div class="fb"></div></div>`);
    const inp=$('input',row),fb=$('.fb',row);
    const check=()=>{const v=normAns(inp.value,q.mode);const ok=q.ans.some(a=>normAns(a,q.mode)===v);fb.textContent=ok?q.ok:q.hint;fb.className='fb '+(ok?'ok':'no');return ok};
    $('button',row).onclick=check;inp.addEventListener('keydown',e=>{if(e.key==='Enter')check()});
    wrap.appendChild(row);
    CFM.tests.push(async()=>{const f=[];inp.value='zzz-wrong';if(check())f.push(`check: wrong answer accepted for "${q.q}"`);inp.value=q.ans[0];if(!check())f.push(`check: right answer rejected for "${q.q}"`);inp.value='';fb.textContent='';return f});
  });
  el.appendChild(wrap);
};

B.quiz=(b,el)=>{
  const n=b.qs.length;
  const wrap=h(`<div class="quiz two"><div><div class="score">0 of ${n}</div><button type="button" style="margin-top:10px">Reset quiz</button></div><ol></ol></div>`);
  const ol=$('ol',wrap),score=$('.score',wrap);let got={};
  const draw=()=>{got={};score.textContent=`0 of ${n}`;ol.innerHTML=b.qs.map((q,i)=>`<li><b>${esc(q.q)}</b><div class="opts">${q.o.map((o,j)=>`<button type="button" data-qi="${i}" data-oj="${j}">${esc(o)}</button>`).join('')}</div><div class="fb"></div></li>`).join('')};
  ol.addEventListener('click',e=>{const bt=e.target.closest('[data-qi]');if(!bt)return;const i=+bt.dataset.qi,j=+bt.dataset.oj;if(i in got)return;const q=b.qs[i];got[i]=j===q.a;
    $$('button',bt.parentElement).forEach((x,k)=>{if(k===q.a)x.classList.add('right');else if(k===j)x.classList.add('wrong');x.disabled=k!==q.a&&k!==j});
    const fb=bt.parentElement.nextElementSibling;fb.innerHTML=`<span class="${got[i]?'ok':'no'}">${got[i]?'Right.':'Not quite.'}</span> ${esc(q.e)} <a href="${esc(q.s)}">Source</a>`;
    score.textContent=Object.values(got).filter(Boolean).length+` of ${n}`});
  $('button',wrap).onclick=draw;draw();el.appendChild(wrap);
  CFM.tests.push(async()=>{const f=[];b.qs.forEach((q,i)=>{if(!(q.a>=0&&q.a<q.o.length))f.push(`quiz: bad answer index in "${q.q}"`);if(!/^https:\/\//.test(q.s))f.push(`quiz: source not https in "${q.q}"`);$(`[data-qi="${i}"][data-oj="${q.a}"]`,ol)?.click()});if(score.textContent!==`${n} of ${n}`)f.push('quiz: score did not reach full marks');draw();return f});
};

/* packet capture viewer: rows + decoded details + optional hex */
B.capture=(b,el)=>{
  const wrap=h(`<div class="two"><div class="panel tablebox" style="padding:8px"><table class="pk"><thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Proto</th><th>Info</th></tr></thead><tbody></tbody></table></div><div class="cap-r"><h3>Packet details</h3><pre class="detail">Select a packet on the left.</pre><pre class="hex" hidden></pre></div></div>`);
  const tb=$('tbody',wrap),det=$('.detail',wrap),hx=$('.hex',wrap);
  tb.innerHTML=b.packets.map((p,i)=>`<tr data-i="${i}" tabindex="0"><td>${esc(p.n)}</td><td>${esc(p.t)}</td><td>${esc(p.s)}</td><td>${esc(p.d)}</td><td>${esc(p.p)}</td><td>${esc(p.info)}</td></tr>`).join('');
  const show=i=>{const p=b.packets[i];$$('tr.sel',tb).forEach(r=>r.classList.remove('sel'));$(`tr[data-i="${i}"]`,tb).classList.add('sel');det.textContent=p.detail;if(p.bytes){hx.hidden=false;hx.textContent='Raw bytes (offset, hex, ASCII)\n'+CFM.hexdump(p.bytes)}else hx.hidden=true};
  tb.addEventListener('click',e=>{const r=e.target.closest('tr');if(r)show(+r.dataset.i)});
  tb.addEventListener('keydown',e=>{const r=e.target.closest('tr');if(r&&(e.key==='Enter'||e.key===' ')){e.preventDefault();show(+r.dataset.i)}});
  if(b.after)b.after.forEach(x=>B[x.t](x,$('.cap-r',wrap)));
  el.appendChild(wrap);
  CFM.tests.push(async()=>{const f=[];b.packets.forEach((p,i)=>{show(i);if(!det.textContent.trim())f.push(`capture: packet ${p.n} has no details`);if(p.bytes&&!CFM.ipv4ChecksumOk(p.bytes))f.push(`capture: packet ${p.n} has a bad IPv4 checksum`)});det.textContent='Select a packet on the left.';hx.hidden=true;$$('tr.sel',tb).forEach(r=>r.classList.remove('sel'));return f});
};

/* sorting exercise: pick the right category for each item */
B.sort=(b,el)=>{
  const wrap=h(`<div class="panel">${b.title?`<h3>${esc(b.title)}</h3>`:''}${b.intro?`<p>${b.intro}</p>`:''}<div class="tablebox"><table class="stack"><thead><tr><th>${esc(b.itemLabel||'Item')}</th><th>${esc(b.pickLabel||'Your answer')}</th></tr></thead><tbody>${b.items.map((it,i)=>`<tr><td>${b.code?`<div style="min-width:0">${it[3]?`<span class="mini">${esc(it[3])}</span>`:''}<code style="display:block;white-space:pre-wrap;overflow-wrap:anywhere">${esc(it[0])}</code><div class="fb mini" data-e="${i}"></div></div>`:`${esc(it[0])}<div class="fb mini" data-e="${i}"></div>`}</td><td><select data-i="${i}" aria-label="Answer for item ${i+1}"><option value="">Choose…</option>${b.options.map((o,j)=>`<option value="${j}">${esc(o)}</option>`).join('')}</select></td></tr>`).join('')}</tbody></table></div><div class="btns"><button type="button" class="go ck">Check answers</button><button type="button" class="rs">Clear</button></div><div class="fb sc"></div></div>`);
  const sels=$$('select',wrap);
  const check=()=>{let n=0;sels.forEach((s,i)=>{const it=b.items[i],ok=+s.value===it[1]&&s.value!=='';if(ok)n++;const e=$(`[data-e="${i}"]`,wrap);e.className='fb mini '+(ok?'ok':'no');e.textContent=s.value===''?'Pick an answer.':(ok?'Right. ':'Not quite: '+b.options[it[1]]+'. ')+(s.value===''?'':it[2])});const sc=$('.sc',wrap);sc.className='fb sc '+(n===sels.length?'ok':'');sc.textContent=`${n} of ${sels.length} correct.`;return n};
  $('.ck',wrap).onclick=check;$('.rs',wrap).onclick=()=>{sels.forEach(s=>s.value='');$$('[data-e]',wrap).forEach(e=>e.textContent='');$('.sc',wrap).textContent=''};
  el.appendChild(wrap);
  CFM.tests.push(async()=>{const f=[];b.items.forEach(it=>{if(!(it[1]>=0&&it[1]<b.options.length))f.push('sort: bad answer index for "'+it[0]+'"')});sels.forEach((s,i)=>s.value=String(b.items[i][1]));if(check()!==sels.length)f.push('sort: right answers not all accepted');sels.forEach((s,i)=>s.value=String((b.items[i][1]+1)%b.options.length));if(check()!==0)f.push('sort: wrong answers accepted');$('.rs',wrap).click();return f});
};
/* step-through sequence: b.steps=[{m,who,tag,d}], b.src (html) */
B.steps=(b,el)=>{
  const box=h(`<div class="panel">${b.title?`<h3>${esc(b.title)}</h3>`:''}<div class="chain">${b.steps.map((x,i)=>`<div class="hop" data-i="${i}"><div class="num">${i+1}</div><div><b class="mono">${esc(x.m)}</b>${x.who?` <span class="tag">${esc(x.who)}</span>`:''}${x.tag?` <span class="tag" style="background:var(--ink);color:var(--bg)">${esc(x.tag)}</span>`:''}<div class="mini ans" hidden>${x.d}</div></div></div>`).join('')}</div><div class="btns"><button type="button" class="go nx">${esc(b.next||'Next step')}</button><button type="button" class="rs">Start over</button></div>${b.src?`<p class="src">${b.src}</p>`:''}</div>`);
  let k=0;const ui=()=>{$$('.hop',box).forEach((x,i)=>{x.classList.toggle('on',i<k);x.classList.toggle('cur',i===k-1);$('.ans',x).hidden=i>=k});$('.nx',box).disabled=k>=b.steps.length};
  $('.nx',box).onclick=()=>{k++;ui()};$('.rs',box).onclick=()=>{k=0;ui()};ui();el.appendChild(box);
  CFM.tests.push(()=>{const f=[];$('.rs',box).click();for(let i=0;i<b.steps.length;i++)$('.nx',box).click();if($$('.hop.on',box).length!==b.steps.length)f.push('steps: not every step shown in "'+(b.title||b.steps[0].m)+'"');if(!$('.nx',box).disabled)f.push('steps: Next should stop at the end');$('.rs',box).click();return f});
};
B.custom=(b,el)=>{const box=h(`<div class="${b.panel?'panel':''}"></div>`);el.appendChild(box);b.render(box);if(b.test)CFM.tests.push(()=>b.test(box))};
B.live=(b,el)=>CFM.live(el,b);

/* ---------- packet byte helpers (real header layouts, RFC 791 / RFC 9293) ---------- */
const mac=s=>s.split(':').map(x=>parseInt(x,16));
const ip4=s=>s.split('.').map(Number);
const u16=n=>[(n>>>8)&255,n&255],u32=n=>[(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255];
const csum=a=>{let s=0;for(let i=0;i<a.length;i+=2)s+=(a[i]<<8)+(a[i+1]||0);while(s>>>16)s=(s&0xffff)+(s>>>16);return(~s)&0xffff};
const FL={FIN:1,SYN:2,RST:4,PSH:8,ACK:16,URG:32};
CFM.tcpPacket=({smac,dmac,src,dst,sp,dp,seq=0,ack=0,flags=[],win=64240,ttl=64,id=1,payload=''})=>{
  const data=[...new TextEncoder().encode(payload)];
  let fl=0;flags.forEach(x=>fl|=FL[x]);
  let tcp=[...u16(sp),...u16(dp),...u32(seq>>>0),...u32(ack>>>0),0x50,fl,...u16(win),0,0,0,0,...data];
  const pseudo=[...ip4(src),...ip4(dst),0,6,...u16(tcp.length)];
  const tc=csum([...pseudo,...tcp]);tcp[16]=tc>>8;tcp[17]=tc&255;
  const ip=[0x45,0,...u16(20+tcp.length),...u16(id),0x40,0,ttl,6,0,0,...ip4(src),...ip4(dst)];
  const ic=csum(ip);ip[10]=ic>>8;ip[11]=ic&255;
  return[...mac(dmac),...mac(smac),0x08,0x00,...ip,...tcp];
};
/* SHA-256 (FIPS 180-4), synchronous, for strings or byte arrays */
CFM.sha256=(()=>{const K=[];let n=2,c=0;const fr=x=>(x-Math.floor(x))*2**32|0;while(c<64){let p=true;for(let d=2;d*d<=n;d++)if(n%d===0){p=false;break}if(p)K[c++]=fr(n**(1/3));n++}
return str=>{const m=typeof str==='string'?[...new TextEncoder().encode(str)]:[...str],l=m.length*8;m.push(128);while(m.length%64!==56)m.push(0);for(let i=7;i>=0;i--)m.push(Math.floor(l/2**(8*i))&255);
let H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];const W=new Array(64),r=(x,k)=>(x>>>k)|(x<<(32-k));
for(let o=0;o<m.length;o+=64){for(let i=0;i<16;i++)W[i]=(m[o+4*i]<<24)|(m[o+4*i+1]<<16)|(m[o+4*i+2]<<8)|m[o+4*i+3];for(let i=16;i<64;i++){const a=W[i-15],b=W[i-2];W[i]=(W[i-16]+(r(a,7)^r(a,18)^(a>>>3))+W[i-7]+(r(b,17)^r(b,19)^(b>>>10)))|0}
let[a,b,c,d,e,f,g,h]=H;for(let i=0;i<64;i++){const t1=(h+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+K[i]+W[i])|0,t2=((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c)))|0;h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0}
H=H.map((x,i)=>(x+[a,b,c,d,e,f,g,h][i])|0)}return H.map(x=>(x>>>0).toString(16).padStart(8,'0')).join('')}})();
/* HMAC-SHA-256 (RFC 2104), synchronous; key and message as strings or byte arrays; returns hex */
const toB=x=>typeof x==='string'?[...new TextEncoder().encode(x)]:[...x];
const hexB=hx=>hx.match(/../g).map(b=>parseInt(b,16));
CFM.hmac256=(key,msg)=>{let k=toB(key);if(k.length>64)k=hexB(CFM.sha256(k));while(k.length<64)k.push(0);
  const inner=hexB(CFM.sha256([...k.map(b=>b^0x36),...toB(msg)]));return CFM.sha256([...k.map(b=>b^0x5c),...inner])};
/* base64url (RFC 4648 section 5) */
CFM.b64u={enc:x=>btoa(String.fromCharCode(...toB(x))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''),
  bytes:s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0))},
  dec:s=>new TextDecoder().decode(CFM.b64u.bytes(s)),hexToB64u:hx=>CFM.b64u.enc(hexB(hx))};
CFM.ipv4ChecksumOk=b=>csum(b.slice(14,34))===0;
CFM.hexdump=b=>{let o='';for(let i=0;i<b.length;i+=16){const r=b.slice(i,i+16);o+=i.toString(16).padStart(4,'0')+'  '+r.map(x=>x.toString(16).padStart(2,'0')).join(' ').padEnd(48)+' '+r.map(x=>x>31&&x<127?String.fromCharCode(x):'.').join('')+'\n'}return o.trimEnd()};

/* ---------- views ---------- */
const main=()=>$('#main');
function shell(){
  const nav=$('#modnav');
  nav.innerHTML=`<a href="#home">Course map</a>`+CAT.map((c,i)=>BUILT.has(i+1)?`<a href="#m${i+1}">${i+1}. ${esc(c[1])}</a>`:'').join('');
}
function markNav(id){const nav=$('#modnav');$$('a',nav).forEach(a=>{const on=a.getAttribute('href')==='#'+id;a.toggleAttribute('aria-current',on);if(on&&nav.clientWidth)nav.scrollLeft=a.offsetLeft-nav.offsetLeft-(nav.clientWidth-a.offsetWidth)/2})}

function courseMap(){
  let k=0;
  return `<div class="map">${LEVELS.map((L,li)=>`<div class="panel"><h3>Level ${li+1}: ${esc(L)}</h3><ol start="${k+1}">${CAT.filter(c=>c[0]===li+1).map(c=>{k++;return BUILT.has(k)?`<li><a href="#m${k}">${esc(c[1])}</a><small>${esc(c[2])}</small></li>`:`<li class="soon">${esc(c[1])}<small>Coming soon</small></li>`}).join('')}</ol></div>`).join('')}</div>`;
}

function home(){
  CFM.tests=[];document.title='Cybersecurity field manual';markNav('home');
  const m=main();m.innerHTML='';
  m.appendChild(h(`<header class="band"><div class="wrap"><div class="kicker">${BUILT.size} of 24 modules open</div><h1>Cybersecurity field manual</h1><p class="lead">A hands-on course from how packets move to how attackers chain exploits and how defenders catch them. Every lesson has labs you do in the browser and cites the standards and official documentation it draws on.</p></div></header>`));
  const live=h(`<section class="band sec" id="live"><div class="wrap"><h2>Live from the field</h2></div></section>`);
  m.appendChild(live);B.live({},$('.wrap',live));
  m.appendChild(h(`<section class="band sec"><div class="wrap"><h2>Course map</h2><p>Work through the levels in order; each module assumes the ones before it.</p>${courseMap()}</div></section>`));
  m.appendChild(footer());
}
const footer=()=>h(`<footer class="band sec"><div class="wrap">Built for self-study. All labs are simulated and use documentation (RFC 5737) or private addresses. No progress or personal data is stored. Only test systems you own or have written permission to test.</div></footer>`);

function renderModule(mod){
  CFM.tests=[];const n=mod.id,c=CAT[n-1];
  document.title=`${c[1]}: cybersecurity field manual`;markNav('m'+n);
  const m=main();m.innerHTML='';
  const head=h(`<header class="band"><div class="wrap hero"><div><div class="kicker">Level ${c[0]}: ${esc(LEVELS[c[0]-1])}, module ${n} of 24</div><h1>${esc(mod.title)}</h1>${mod.intro}</div><div class="hero-pic"></div></div></header>`);
  m.appendChild(head);
  if(mod.hero)B[mod.hero.t](mod.hero,$('.hero-pic',head));
  const sn=h(`<nav class="secnav" aria-label="Sections in this module"><div class="scroll">${mod.sections.map(s=>`<button type="button" data-go="${esc(s.id)}">${esc(s.nav||s.title)}</button>`).join('')}</div></nav>`);
  sn.addEventListener('click',e=>{const b=e.target.closest('[data-go]');if(b)document.getElementById('s-'+b.dataset.go)?.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'auto':'smooth'})});
  m.appendChild(sn);
  mod.sections.forEach(s=>{
    const sec=h(`<section class="band sec" id="s-${esc(s.id)}"><div class="wrap"><h2>${esc(s.title)}</h2>${s.lead?`<div class="lead-wrap">${s.lead}</div>`:''}<div class="blocks ${s.cols?'two':''}"></div></div></section>`);
    const bl=$('.blocks',sec);
    s.blocks.forEach(b=>{const cell=s.cols?h('<div></div>'):bl;if(s.cols)bl.appendChild(cell);B[b.t](b,cell)});
    m.appendChild(sec);
  });
  const prev=n>1&&BUILT.has(n-1)?`<a href="#m${n-1}">Previous: ${esc(CAT[n-2][1])}</a>`:`<a href="#home">Course map</a>`;
  const next=BUILT.has(n+1)?`<a href="#m${n+1}">Next: ${esc(CAT[n][1])}</a>`:`<a href="#home">Course map</a>`;
  m.appendChild(h(`<section class="band sec"><div class="wrap pager">${prev}${next}</div></section>`));
  m.appendChild(footer());
}

function soon(n){
  CFM.tests=[];const c=CAT[n-1];markNav('');
  main().innerHTML=`<header class="band"><div class="wrap"><div class="kicker">Level ${c[0]}, module ${n} of 24</div><h1>${esc(c[1])}</h1><p class="lead">${esc(c[2])}.</p><p>This module is still being built. <a href="#home">Back to the course map</a>.</p></div></header>`;
}

async function route(){
  const id=location.hash.slice(1)||'home';
  const mm=/^m(\d{1,2})$/.exec(id);
  if(!mm){home();window.scrollTo(0,0);return}
  const n=+mm[1];
  if(!(n>=1&&n<=24)){home();return}
  if(!BUILT.has(n)){soon(n);window.scrollTo(0,0);return}
  main().innerHTML='<div class="band"><div class="wrap"><p>Loading module…</p></div></div>';
  try{renderModule(await loadMod(n))}catch(e){main().innerHTML=`<div class="band"><div class="wrap"><p class="no">${esc(e.message)}. Check your connection and reload.</p></div></div>`}
  window.scrollTo(0,0);
}
CFM.route=route;
CFM.selftest=async()=>{const f=[];for(const t of CFM.tests){try{const r=await t();if(r&&r.length)f.push(...r)}catch(e){f.push('test threw: '+e.message)}}return f};

document.addEventListener('click',e=>{const b=e.target.closest('.cp');if(!b)return;const txt=b.parentElement.querySelector('code').textContent;navigator.clipboard.writeText(txt).then(()=>{b.textContent='Copied';setTimeout(()=>b.textContent='Copy',1400)}).catch(()=>{b.textContent='Select text';setTimeout(()=>b.textContent='Copy',1400)})});
addEventListener('hashchange',route);
addEventListener('DOMContentLoaded',()=>{shell();route();checkFresh()});
/* The course updates itself: every time the page opens it asks the server, bypassing caches, which asset version is current.
   If this tab loaded an older copy, it reopens the same page at a new address so every file is fetched fresh. */
async function checkFresh(){
  if(!CFM.V||!/^https?:/.test(location.protocol))return;
  try{const t=await (await fetch(location.pathname,{cache:'no-store'})).text();const v=(/engine\.js\?v=(\w+)/.exec(t)||[])[1];
    if(v&&v!==CFM.V&&new URLSearchParams(location.search).get('v')!==v)location.replace(location.pathname+'?v='+v+location.hash)}catch(e){}
}
}
