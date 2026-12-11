/* Module 10: Vulnerabilities and CVEs
   CVSS v3.1 scores are computed with the formula in the FIRST specification, section 7.
   The lab snapshot was pulled from the NVD API, CISA's KEV catalog and FIRST's EPSS API on 2026-12-10.
   The live lookup queries the same three sources each time it is used. */
{
const {esc,h,$,$$}=CFM;
const NVDAPI='https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=';
const KEVURL='https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';
const EPSSAPI='https://api.first.org/data/v1/epss?cve=';
const SPEC31='https://www.first.org/cvss/v3-1/specification-document';
const SPEC40='https://www.first.org/cvss/v4.0/specification-document';
const BOD='https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk';
const BODG='https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk';
const BOD22='https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities-revoked';
const SSVC='https://www.cisa.gov/resources-tools/resources/stakeholder-specific-vulnerability-categorization-ssvc';
const VRURL=id=>{const[,y,n]=id.split('-');return`https://raw.githubusercontent.com/cisagov/vulnrichment/develop/${y}/${Math.floor(+n/1000)}xxx/${id}.json`};
/* BOD 26-04 Appendix A, Table 1 (CISA, June 10 2026): exposed, in KEV, automatable, technical impact */
const BODT={YYYT:'3 days + forensic triage',YYYP:'3 days',YYNT:'3 days + forensic triage',YYNP:'14 days',YNYT:'3 days',YNYP:'14 days',YNNT:'14 days',YNNP:'60 days',NYYT:'3 days + forensic triage',NYYP:'14 days',NYNT:'14 days',NYNP:'14 days',NNYT:'60 days',NNYP:'60 days',NNNT:'fix on next system upgrade',NNNP:'fix on next system upgrade'};
const bod26=(pub,kev,auto,total)=>BODT[(pub?'Y':'N')+(kev?'Y':'N')+(auto?'Y':'N')+(total?'T':'P')];
CFM.bod26=bod26;
const NVDD=id=>`https://nvd.nist.gov/vuln/detail/${id}`;
const CVEORG=id=>`https://www.cve.org/CVERecord?id=${id}`;

/* ---------- CVSS v3.1 base score (FIRST spec section 7.1 to 7.4, Appendix A roundup) ---------- */
const MET=[['AV','Attack Vector',[['N','Network',.85],['A','Adjacent',.62],['L','Local',.55],['P','Physical',.2]]],['AC','Attack Complexity',[['L','Low',.77],['H','High',.44]]],['PR','Privileges Required',[['N','None',.85],['L','Low',.62],['H','High',.27]]],['UI','User Interaction',[['N','None',.85],['R','Required',.62]]],['S','Scope',[['U','Unchanged'],['C','Changed']]],['C','Confidentiality',[['H','High',.56],['L','Low',.22],['N','None',0]]],['I','Integrity',[['H','High',.56],['L','Low',.22],['N','None',0]]],['A','Availability',[['H','High',.56],['L','Low',.22],['N','None',0]]]];
const roundup=x=>{const i=Math.round(x*100000);return i%10000===0?i/100000:(Math.floor(i/10000)+1)/10};
const parseVec=v=>{const m=Object.fromEntries(String(v).trim().replace(/^CVSS:3\.[01]\//,'').split('/').map(p=>p.split(':')));for(const [k,,o] of MET)if(!o.some(x=>x[0]===m[k]))return null;return m};
function cvss31(v){const m=typeof v==='string'?parseVec(v):v;if(!m)return null;const w=(k,x)=>MET.find(a=>a[0]===k)[2].find(a=>a[0]===x)[2];const ch=m.S==='C';
  const pr=m.PR==='N'?.85:m.PR==='L'?(ch?.68:.62):(ch?.5:.27);const iss=1-(1-w('C',m.C))*(1-w('I',m.I))*(1-w('A',m.A));
  const imp=ch?7.52*(iss-.029)-3.25*Math.pow(iss-.02,15):6.42*iss,ex=8.22*w('AV',m.AV)*w('AC',m.AC)*pr*w('UI',m.UI);
  const base=imp<=0?0:ch?roundup(Math.min(1.08*(imp+ex),10)):roundup(Math.min(imp+ex,10));return{base,iss,imp,ex}}
const sev=s=>s===0?'None':s<4?'Low':s<7?'Medium':s<9?'High':'Critical';
CFM.cvss31=cvss31;

function calc(box){
  box.className='panel';
  box.innerHTML=`<h3>CVSS v3.1 calculator</h3><p class="mini" style="margin:0 0 8px">Pick each metric or paste a vector. The score uses the exact formula from the <a href="${SPEC31}">FIRST specification</a>.</p><div class="mets"></div><div class="q"><label class="mini">Vector <input type="text" class="vec mono" spellcheck="false"></label></div><div style="display:flex;align-items:baseline;gap:12px;flex-wrap:wrap"><div class="big mono sc">0.0</div><div class="sv tag"></div></div><pre class="hex wk" style="white-space:pre-wrap"></pre><div class="chips ex"><button type="button" data-v="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H">Log4Shell</button><button type="button" data-v="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N">Heartbleed</button><button type="button" data-v="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N">Typical XSS</button><button type="button" data-v="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H">Local privilege escalation</button></div>`;
  const st={AV:'N',AC:'L',PR:'N',UI:'N',S:'U',C:'H',I:'H',A:'H'};
  $('.mets',box).innerHTML=MET.map(([k,n,o])=>`<div style="margin:4px 0"><span class="mini mlab">${esc(n)}</span>${o.map(([c,l])=>`<button type="button" class="toggle" data-k="${k}" data-c="${c}" title="${esc(l)}" style="min-width:0;padding:4px 10px;margin:2px">${esc(l)}</button>`).join('')}</div>`).join('');
  const draw=(fromVec)=>{const vec='CVSS:3.1/'+MET.map(([k])=>k+':'+st[k]).join('/');if(!fromVec)$('.vec',box).value=vec;
    $$('[data-k]',box).forEach(b=>b.classList.toggle('on',st[b.dataset.k]===b.dataset.c));const r=cvss31(st);
    $('.sc',box).textContent=r.base.toFixed(1);$('.sv',box).textContent=sev(r.base);
    $('.wk',box).textContent=`Impact sub-score:      ${r.imp<=0?0:r.imp.toFixed(3)}  (how bad, from C, I, A and scope)\nExploitability:        ${r.ex.toFixed(3)}  (how easy: 8.22 × AV × AC × PR × UI)\nBase score:            ${r.base.toFixed(1)} ${sev(r.base)}${st.S==='C'?'  (scope changed: impact reaches beyond the vulnerable component)':''}`;return r.base};
  box.addEventListener('click',e=>{const b=e.target.closest('[data-k]');if(b){st[b.dataset.k]=b.dataset.c;draw()}const x=e.target.closest('[data-v]');if(x)setVec(x.dataset.v)});
  const setVec=v=>{const m=parseVec(v);if(!m){$('.sv',box).textContent='Not a valid CVSS 3.x vector';return null}Object.assign(st,m);$('.vec',box).value=v;return draw(true)};
  $('.vec',box).addEventListener('change',()=>setVec($('.vec',box).value));
  box._api={setVec};CFM.cvssBox=box;draw();
}
const calcTest=box=>{const f=[],T=[['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',10],['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',9.8],['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',7.5],['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L',9.4],['CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',8.1],['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',6.1],['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',7.8],['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N',1.6],['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',9.9],['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',0]];
  T.forEach(([v,e])=>{const s=box._api.setVec(v);if(s!==e)f.push(`cvss: ${v} gave ${s}, expected ${e}`)});
  if(box._api.setVec('nonsense')!==null)f.push('cvss: invalid vector accepted');box._api.setVec(T[1][0]);return f};

/* ---------- live lookup (runs only when you press the button) ---------- */
let kevP=null;
const getKev=fetcher=>kevP||(kevP=fetcher(KEVURL).then(r=>{if(!r.ok)throw new Error('KEV '+r.status);return r.json()}).catch(e=>{kevP=null;throw e}));
async function lookupData(id,fetcher=(u)=>fetch(u,{cache:'no-store'})){
  const [n,k,e,v]=await Promise.allSettled([fetcher(NVDAPI+id).then(r=>{if(!r.ok)throw new Error('NVD '+r.status);return r.json()}),getKev(fetcher),fetcher(EPSSAPI+id).then(r=>{if(!r.ok)throw new Error('EPSS '+r.status);return r.json()}),fetcher(VRURL(id)).then(r=>r.status===404?{none:1}:r.ok?r.json():Promise.reject(new Error('Vulnrichment '+r.status)))]);
  return{nvd:n.status==='fulfilled'?n.value:null,kev:k.status==='fulfilled'?k.value:null,epss:e.status==='fulfilled'?e.value:null,vr:v.status==='fulfilled'?v.value:null,errs:[n,k,e,v].filter(x=>x.status==='rejected').map(x=>x.reason.message)};
}
const ssvcOf=j=>{if(!j||!j.containers)return null;for(const a of j.containers.adp||[])for(const m of a.metrics||[]){const o=m.other;if(o&&o.type==='ssvc'&&o.content){const g=k=>((o.content.options||[]).find(x=>k in x)||{})[k];return{ex:g('Exploitation'),au:g('Automatable'),ti:g('Technical Impact'),ts:String(o.content.timestamp||'').slice(0,10)}}}return null};
function renderLookup(id,d){
  const c=d.nvd&&d.nvd.vulnerabilities&&d.nvd.vulnerabilities[0]&&d.nvd.vulnerabilities[0].cve;
  if(!c)return`<p class="no">${d.nvd?`NVD has no record for ${esc(id)}.`:'Could not reach NVD (it limits requests without an API key; wait 30 seconds and try again).'}</p>`;
  const m=c.metrics||{},v31=[...(m.cvssMetricV31||[]),...(m.cvssMetricV30||[])],v40=m.cvssMetricV40||[];
  const kv=d.kev&&d.kev.vulnerabilities.find(v=>v.cveID===id),ep=d.epss&&d.epss.data&&d.epss.data[0];
  const desc=(c.descriptions||[]).find(x=>x.lang==='en');
  return `<p><b><a href="${NVDD(esc(id))}">${esc(id)}</a></b> <span class="mini">published ${esc((c.published||'').slice(0,10))}, NVD status ${esc(c.vulnStatus||'')}</span></p><p>${esc(desc?desc.value:'')}</p>
<div class="tablebox"><table><thead><tr><th>Signal</th><th>Value</th></tr></thead><tbody>
${v31.map(x=>`<tr><td>CVSS ${esc(x.cvssData.version)} from ${esc(x.source==='nvd@nist.gov'?'NVD':x.source.length>30?'CISA ADP':x.source)}</td><td><b>${x.cvssData.baseScore}</b> ${esc(x.cvssData.baseSeverity||'')} <button type="button" class="ld mono" data-v="${esc(x.cvssData.vectorString)}" style="font-size:12px;padding:2px 6px">${esc(x.cvssData.vectorString)}</button></td></tr>`).join('')}
${v40.map(x=>`<tr><td>CVSS 4.0 from ${esc(x.source==='nvd@nist.gov'?'NVD':x.source)}</td><td><b>${x.cvssData.baseScore}</b> <span class="mono mini">${esc(x.cvssData.vectorString)}</span></td></tr>`).join('')}
<tr><td>Weakness (CWE)</td><td>${esc([...new Set((c.weaknesses||[]).flatMap(w=>w.description.map(x=>x.value)))].join(', ')||'none listed')}</td></tr>
<tr><td>CISA KEV</td><td>${d.kev?(kv?`<b class="no">Known exploited.</b> Added ${esc(kv.dateAdded)}, due date ${esc(kv.dueDate)}, ransomware use: ${esc(kv.knownRansomwareCampaignUse)}`:'Not in the catalog'):'Could not load'}</td></tr>
<tr><td>CISA SSVC (Vulnrichment)</td><td>${(()=>{const sv=ssvcOf(d.vr);if(!sv)return d.vr?'No SSVC decision points published for this CVE':'Could not load';const au=sv.au==='yes',tot=sv.ti==='total',inK=!!kv;return`Exploitation <b>${esc(sv.ex)}</b>, automatable <b>${esc(sv.au)}</b>, technical impact <b>${esc(sv.ti)}</b> <span class="mini">(${esc(sv.ts)})</span><br><span class="mini">BOD 26-04 federal timeline: <b>${esc(bod26(1,inK,au,tot))}</b> on a publicly exposed asset, <b>${esc(bod26(0,inK,au,tot))}</b> on an internal one.</span>`})()}</td></tr>
<tr><td>EPSS</td><td>${ep?`${(+ep.epss*100).toFixed(2)}% chance of exploitation activity in the next 30 days (higher than ${(+ep.percentile*100).toFixed(1)}% of all CVEs), scored ${esc(ep.date)}`:d.epss?'No score yet':'Could not load'}</td></tr></tbody></table></div>`;
}
function lookup(box){
  box.innerHTML=`<h3>Look up any CVE, live</h3><p class="mini">Queries NVD, CISA's KEV catalog and Vulnrichment, and FIRST's EPSS directly from your browser, so the answer is current every time.</p><div class="row" style="display:flex;gap:6px;flex-wrap:wrap"><input type="text" class="cid mono" value="CVE-2021-44228" aria-label="CVE ID" spellcheck="false" style="flex:1;min-width:180px"><button type="button" class="go lk">Look up</button></div><div class="lo" aria-live="polite" style="margin-top:10px"></div>`;
  const go=async(fetcher)=>{const id=$('.cid',box).value.trim().toUpperCase();const out=$('.lo',box);
    if(!/^CVE-\d{4}-\d{4,}$/.test(id)){out.innerHTML='<p class="no">A CVE ID looks like CVE-2024-3094: the year, then four or more digits.</p>';return}
    out.innerHTML='<p class="mini">Asking NVD, CISA and FIRST…</p>';const d=await lookupData(id,fetcher);out.innerHTML=renderLookup(id,d)+(d.errs.length?`<p class="mini">Some sources did not answer: ${esc(d.errs.join('; '))}. Pages opened inside some apps block outside requests; the <a href="https://ethanonoyan-ai.github.io/cyber-field-manual/#m10">public site</a> works.</p>`:'')};
  $('.lk',box).onclick=()=>go();$('.cid',box).addEventListener('keydown',e=>{if(e.key==='Enter')go()});
  box.addEventListener('click',e=>{const b=e.target.closest('.ld');if(b&&CFM.cvssBox){CFM.cvssBox._api.setVec(b.dataset.v);CFM.cvssBox.scrollIntoView({block:'center'})}});
  box._go=go;
}
const lookupTest=async box=>{const f=[];
  const fake=u=>Promise.resolve({ok:true,json:()=>Promise.resolve(u.startsWith(NVDAPI)?{vulnerabilities:[{cve:{id:'CVE-2021-44228',published:'2021-12-10T10:15:09',vulnStatus:'Analyzed',descriptions:[{lang:'en',value:'Log4j <b>JNDI</b>'}],metrics:{cvssMetricV31:[{source:'nvd@nist.gov',cvssData:{version:'3.1',baseScore:10,baseSeverity:'CRITICAL',vectorString:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'}}]},weaknesses:[{description:[{value:'CWE-502'}]}]}}]}:u.includes('vulnrichment')?{containers:{adp:[{metrics:[{other:{type:'ssvc',content:{timestamp:'2025-02-04T14:25:34Z',options:[{Exploitation:'active'},{Automatable:'yes'},{'Technical Impact':'total'}]}}}]}]}}:u===KEVURL?{vulnerabilities:[{cveID:'CVE-2021-44228',dateAdded:'2021-12-10',dueDate:'2021-12-24',knownRansomwareCampaignUse:'Known'}]}:{data:[{cve:'CVE-2021-44228',epss:'0.94321',percentile:'0.999',date:'2026-12-10'}]})});
  $('.cid',box).value='CVE-2021-44228';kevP=null;await box._go(fake);const t=$('.lo',box).innerHTML;
  if(!/2021-12-24/.test(t))f.push('lookup: KEV due date not shown');if(!/94\.32%/.test(t))f.push('lookup: EPSS not shown');if(/<b>JNDI/.test(t))f.push('lookup: description not escaped');if(!/3 days \+ forensic triage/.test(t))f.push('lookup: BOD 26-04 timeline not shown');
  $('.cid',box).value='not-a-cve';await box._go(fake);if(!/looks like/.test($('.lo',box).textContent))f.push('lookup: bad ID not rejected');
  $('.lo',box).innerHTML='';$('.cid',box).value='CVE-2021-44228';kevP=null;return f};

/* ---------- BOD 26-04 deadline picker ---------- */
function bodPicker(box){
  const Q=[['pub','Is the asset publicly exposed?',['Yes','No']],['kev','Is the CVE in the KEV catalog?',['Yes','No']],['auto','Can an attacker automate the exploit?',['Yes','No']],['tot','Technical impact',['Total control','Partial control']]];
  const st={pub:0,kev:0,auto:0,tot:0};
  box.innerHTML=`<h3>CISA BOD 26-04: from four facts to a deadline</h3><p class="mini" style="margin:0 0 8px">On June 10, 2026 CISA replaced BOD 22-01 with <a href="${BOD}">BOD 26-04</a>. US federal agencies now get a remediation deadline from Table 1 of the directive. Pick the facts:</p>${Q.map(([k,q,o])=>`<div style="margin:4px 0"><span class="mini mlab" style="min-width:19em">${q}</span>${o.map((l,i)=>`<button type="button" class="toggle" data-k="${k}" data-i="${i}" style="min-width:0;padding:4px 10px;margin:2px">${l}</button>`).join('')}</div>`).join('')}<p style="margin:10px 0 0">Deadline: <b class="bt" style="font-size:1.25em"></b></p><p class="mini bx"></p>
<details><summary class="mini">All 16 rows of Table 1</summary><div class="tablebox"><table><thead><tr><th>Exposed</th><th>In KEV</th><th>Automatable</th><th>Impact</th><th>Timeline</th></tr></thead><tbody>${Object.entries(BODT).map(([k,t])=>`<tr><td>${k[0]==='Y'?'Yes':'No'}</td><td>${k[1]==='Y'?'Yes':'No'}</td><td>${k[2]==='Y'?'Yes':'No'}</td><td>${k[3]==='T'?'Total':'Partial'}</td><td>${t}</td></tr>`).join('')}</tbody></table></div><p class="mini">Days are calendar days. The clock starts when CISA adds the CVE to KEV or when the agency finds it on an asset, whichever is first, and the deadline shifts as facts change: taking a system off the internet moves it to a slower row. Source: <a href="${BOD}">BOD 26-04, Appendix A</a>.</p></details>`;
  const draw=()=>{box.querySelectorAll('.toggle').forEach(b=>{const on=st[b.dataset.k]===+b.dataset.i;b.classList.toggle('on',on);b.setAttribute('aria-pressed',String(on))});
    const t=bod26(!st.pub,!st.kev,!st.auto,!st.tot);$('.bt',box).textContent=t;
    $('.bx',box).textContent=/forensic/.test(t)?'Forensic triage means you also check whether the system was already compromised, following the steps in CISA\'s implementation guidance. Patching a box an attacker already owns does not evict them.':/upgrade/.test(t)?'Not exposed, not exploited, not automatable: fix it at the next scheduled major upgrade or rebuild.':st.pub===0&&st.kev===1?'Not yet exploited, but reachable from the internet. If it lands in KEV, the deadline shortens at once.':'';};
  box.addEventListener('click',e=>{const b=e.target.closest('.toggle');if(!b)return;st[b.dataset.k]=+b.dataset.i;draw()});draw();
  box._set=(p,k,a,t)=>{st.pub=p?0:1;st.kev=k?0:1;st.auto=a?0:1;st.tot=t?0:1;draw();return $('.bt',box).textContent};
}
const bodTest=box=>{const f=[];const ck=(a,want)=>{const got=box._set(...a);if(got!==want)f.push(`BOD 26-04 ${a.join(',')}: got "${got}", want "${want}"`)};
  ck([1,1,1,1],'3 days + forensic triage');ck([1,1,1,0],'3 days');ck([1,0,1,1],'3 days');ck([1,0,0,1],'14 days');ck([1,0,0,0],'60 days');ck([0,1,0,0],'14 days');ck([0,1,1,1],'3 days + forensic triage');ck([0,0,1,1],'60 days');ck([0,0,0,0],'fix on next system upgrade');
  if(box.querySelectorAll('tbody tr').length!==16)f.push('BOD 26-04 table should have 16 rows');
  const b=box.querySelector('.toggle[data-k="pub"][data-i="1"]');box._set(1,1,1,1);b.click();if($('.bt',box).textContent!=='3 days + forensic triage')f.push('BOD 26-04: internal + KEV + automatable + total should stay 3 days + triage');
  box.querySelector('.toggle[data-k="kev"][data-i="1"]').click();if($('.bt',box).textContent!=='60 days')f.push('BOD 26-04: clicking toggles does not update');
  box._set(1,1,1,1);return f};

/* ---------- lab: patch-week triage (snapshot 2026-12-10) ---------- */
const SNAP={
'CVE-2021-44228':{ssvc:['active','yes','total','2025-02-04'],name:'Log4Shell: Apache Log4j2 JNDI remote code execution',pub:'2021-12-10',cvss:[['NVD','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H']],cwe:'CWE-20, CWE-400, CWE-502, CWE-917',kev:['2021-12-10','2021-12-24','Known'],epss:['0.99999','1.00000'],affects:'Apache Log4j2 2.0-beta9 through 2.15.0 (except 2.12.2, 2.12.3, 2.3.1)'},
'CVE-2023-4966':{ssvc:['active','yes','total','2023-11-22'],name:'Citrix Bleed: NetScaler ADC and Gateway session token leak',pub:'2023-10-10',cvss:[['Citrix (CNA)','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L'],['NVD','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N']],cwe:'CWE-119',kev:['2023-10-18','2023-11-08','Known'],epss:['0.99999','0.99997'],affects:'NetScaler ADC and Gateway 13.1 before 13.1-49.15 (and other branches)'},
'CVE-2023-34362':{ssvc:['active','yes','total','2024-06-27'],name:'MOVEit Transfer SQL injection',pub:'2023-06-02',cvss:[['NVD','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H']],cwe:'CWE-89',kev:['2023-06-02','2023-06-23','Known'],epss:['0.99934','0.99971'],affects:'MOVEit Transfer before 2023.0.1 (15.0.1) and other branches'},
'CVE-2024-3094':{ssvc:['none','yes','total','2024-04-02'],name:'XZ Utils backdoor in liblzma',pub:'2024-03-29',cvss:[['NVD','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H']],cwe:'CWE-506',kev:null,epss:['0.90900','0.99808'],affects:'xz / liblzma 5.6.0 and 5.6.1 upstream tarballs'},
'CVE-2024-6387':{ssvc:['poc','no','total','2024-07-02'],name:'regreSSHion: OpenSSH sshd signal handler race',pub:'2024-07-01',cvss:[['NVD','CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H']],cwe:'CWE-364, CWE-362',kev:null,epss:['0.99506','0.99945'],affects:'OpenSSH 8.5p1 up to, not including, 9.8p1 on glibc Linux'},
'CVE-2024-21762':{ssvc:['active','yes','total','2024-02-12'],name:'Fortinet FortiOS SSL VPN out-of-bounds write',pub:'2024-02-09',cvss:[['NVD','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H']],cwe:'CWE-787',kev:['2024-02-09','2024-02-16','Known'],epss:['0.85670','0.99729'],affects:'FortiOS 7.2.0 through 7.2.6 (and other branches)'},
'CVE-2014-0160':{ssvc:['active','yes','partial','2025-02-07'],name:'Heartbleed: OpenSSL heartbeat over-read',pub:'2014-04-07',cvss:[['NVD','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N']],cwe:'CWE-125',kev:['2022-05-04','2022-05-25','Unknown'],epss:['0.99999','0.99997'],affects:'OpenSSL 1.0.1 before 1.0.1g'}};
const HOSTS=[['web01','storefront API','internet','Apache Log4j2 2.14.1','CVE-2021-44228'],['vpn01','remote access VPN','internet','FortiOS 7.2.5','CVE-2024-21762'],['gw01','app gateway','internet','NetScaler Gateway 13.1-48.47','CVE-2023-4966'],['ftp01','partner file transfer','internet','MOVEit Transfer 2023.0.0','CVE-2023-34362'],['bastion01','SSH jump host','internet','OpenSSH 9.7p1 (glibc)','CVE-2024-6387'],['build01','CI build runner','internal','xz-utils 5.6.1','CVE-2024-3094'],['lb01','legacy load balancer','internal','OpenSSL 1.0.1f','CVE-2014-0160']];
const pad=(s,n)=>String(s).padEnd(n);
function cveOut(id){const s=SNAP[id];if(!s)return{e:`${id}: not in this lab's snapshot. Use the live lookup above for any CVE.`};
  return{o:`${id}  ${s.name}\nPublished      ${s.pub}\nAffects        ${s.affects}\n${s.cvss.map(([src,v])=>`CVSS (${src})`.padEnd(15)+`${cvss31(v).base.toFixed(1)} ${sev(cvss31(v).base)}  ${v}`).join('\n')}\nWeakness       ${s.cwe}\nKEV            ${s.kev?`YES, added ${s.kev[0]}, due ${s.kev[1]}, ransomware: ${s.kev[2]}`:'no'}\nSSVC (CISA)    exploitation ${s.ssvc[0]}, automatable ${s.ssvc[1]}, technical impact ${s.ssvc[2]}  (Vulnrichment ${s.ssvc[3]})\nEPSS           ${(+s.epss[0]*100).toFixed(2)}% (percentile ${(+s.epss[1]*100).toFixed(2)})`}}
const CMDS={
help:{o:`Lab: it is patch week at shop.test. Seven findings, one team, limited hours.
Data: NVD, CISA KEV and Vulnrichment, FIRST EPSS; snapshot taken 2026-12-10.

  cat hosts.csv            the asset inventory
  scan                     scanner findings, worst CVSS first
  cve CVE-ID               one record: CVSS from each scorer, CWE, KEV, EPSS
  kev list                 which findings are in CISA's KEV catalog
  cvss VECTOR              score any CVSS 3.1 vector
  explain VECTOR           read a vector metric by metric
  deadlines                each host's federal timeline under CISA BOD 26-04`},
'cat hosts.csv':{o:'host,role,exposure,software\n'+HOSTS.map(h=>h.slice(0,4).join(',')).join('\n')},
scan:()=>({o:'HOST       EXPOSURE  CVE              CVSS  SOFTWARE\n'+HOSTS.map(h=>{const s=SNAP[h[4]];const nvd=s.cvss.find(x=>x[0]==='NVD');return[h,cvss31(nvd[1]).base]}).sort((a,b)=>b[1]-a[1]).map(([h,b])=>`${pad(h[0],10)} ${pad(h[2],9)} ${pad(h[4],16)} ${pad(b.toFixed(1),5)} ${h[3]}`).join('\n'),x:'Sorted by NVD base score, the way most scanners sort. Now ask which of these are actually being exploited.'}),
'kev list':()=>({o:Object.entries(SNAP).filter(([,s])=>s.kev).map(([id,s])=>`${pad(id,16)} added ${s.kev[0]}  due ${s.kev[1]}  ransomware: ${s.kev[2]}`).join('\n'),x:'Five of seven findings are confirmed exploited in the wild. Federal agencies must fix KEV entries fast under BOD 26-04 (try: deadlines); everyone else should treat KEV as a fix-first list.'}),
deadlines:()=>{const ord=t=>/forensic/.test(t)?0:/^3 /.test(t)?1:/^14/.test(t)?2:/^60/.test(t)?3:4;
  return{o:'HOST       EXPOSED  KEV  AUTO  IMPACT   BOD 26-04 TIMELINE\n'+HOSTS.map(h=>{const s=SNAP[h[4]];const t=bod26(h[2]==='internet',!!s.kev,s.ssvc[1]==='yes',s.ssvc[2]==='total');return[h,s,t]}).sort((a,b)=>ord(a[2])-ord(b[2])).map(([h,s,t])=>`${pad(h[0],10)} ${pad(h[2]==='internet'?'yes':'no',8)} ${pad(s.kev?'yes':'no',4)} ${pad(s.ssvc[1],5)} ${pad(s.ssvc[2],8)} ${t}`).join('\n'),x:'Table 1 of BOD 26-04 turns four facts into a deadline: is the asset publicly exposed, is the CVE in KEV, can an attacker automate the exploit, and does it give total or partial control. CISA publishes the last three for every CVE through Vulnrichment; exposure comes from your own inventory.'}},
};
function fallback(c){let m;
  if((m=/^cve (CVE-\d{4}-\d{4,})$/i.exec(c)))return cveOut(m[1].toUpperCase());
  if((m=/^(cvss|explain) (?:['"]?)(\S+?)(?:['"]?)$/.exec(c))){const v=parseVec(m[2]);if(!v)return{e:'Not a CVSS 3.x vector. Example: cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'};const r=cvss31(v);
    if(m[1]==='cvss')return{o:`${r.base.toFixed(1)} ${sev(r.base)}\n  impact ${r.imp<=0?0:r.imp.toFixed(2)}, exploitability ${r.ex.toFixed(2)}`};
    return{o:MET.map(([k,n,o])=>`${pad(k+':'+v[k],6)} ${pad(n,20)} ${o.find(x=>x[0]===v[k])[1]}`).join('\n')+`\n= ${r.base.toFixed(1)} ${sev(r.base)}`}}
  if(/^cat /.test(c))return{e:'cat: only hosts.csv is in this lab'};
  return null}

CFM.register({id:10,title:'Vulnerabilities and CVEs',
intro:`<p class="lead">Thousands of new vulnerabilities are published every month. No team can fix them all at once, so the real skill is deciding what to fix first.</p><p>Start with the calculator: it turns a CVSS vector into a score with the official formula. Then learn how a CVE is born, why a 7.5 can be more urgent than a 9.8, and triage a real set of findings using the same three signals professionals use: CVSS, EPSS and CISA's Known Exploited Vulnerabilities catalog.</p>`,
hero:{t:'custom',render:calc,test:calcTest},
sections:[
{id:'life',title:'How a vulnerability becomes a CVE',nav:'Lifecycle',cols:true,blocks:[
{t:'steps',title:'From discovery to patched',steps:[
{m:'Discovery',d:'A researcher, a vendor\'s own team, or an attacker finds a flaw. If an attacker finds it first and uses it before a fix exists, it is a zero-day.'},
{m:'Coordinated disclosure',d:'The finder reports it privately to the vendor, often through a security.txt contact or bug bounty, and agrees a date to go public, commonly around 90 days.'},
{m:'CVE ID reserved',who:'CNA',d:'A CVE Numbering Authority (usually the vendor itself, or MITRE as a last resort) reserves an ID such as CVE-2026-12345. The year usually reflects when the ID was assigned, not when the bug was found.'},
{m:'Fix and publication',d:'The vendor ships a patch or mitigation and publishes an advisory. The CNA publishes the CVE record: description, affected versions, references, and often a CVSS score and CWE.'},
{m:'Enrichment',who:'NVD and CISA',d:'NIST\'s National Vulnerability Database and CISA\'s "Vulnrichment" program add their own CVSS scores, weakness types and product identifiers (CPEs) that scanners match against.'},
{m:'Exploitation',d:'Attackers reverse-engineer the patch, often within days. Once there is reliable evidence of exploitation in the wild, CISA adds the CVE to its KEV catalog with a due date.'},
{m:'Remediation',d:'Defenders patch, mitigate or isolate. A vulnerability is only "done" when every affected system is fixed and verified, which for large fleets can take months.'}],
src:`Roles from the <a href="https://www.cve.org/ProgramOrganization/CNAs">CVE Program</a> and <a href="https://nvd.nist.gov/general">NVD</a>.`},
{t:'html',h:`<h3>Reading a CVE record</h3><p>Every CVE has one official record at <a href="${CVEORG('CVE-2021-44228')}">cve.org</a> and an enriched copy at <a href="${NVDD('CVE-2021-44228')}">nvd.nist.gov</a>. The parts that matter:</p><ul><li><b>ID</b>: CVE, the year, then four or more digits.</li><li><b>Description</b>: product, versions, weakness, impact, and whether login is required.</li><li><b>Affected products</b>: version ranges, and in NVD the CPE names that scanners use. Wrong CPEs cause missed or false findings.</li><li><b>CVSS</b>: there may be several scores from different scorers. They can disagree.</li><li><b>CWE</b>: the underlying mistake, such as CWE-89 SQL injection.</li><li><b>References</b>: vendor advisory, patch, and write-ups. Read the vendor advisory first.</li></ul><div class="callout">Not every vulnerability gets a CVE (many cloud services fix bugs silently), and a CVE is not proof something is exploitable in your setup. It is a shared name, so everyone talks about the same bug.</div>`}
]},
{id:'cvss',title:'CVSS: measuring severity',nav:'CVSS',cols:true,blocks:[
{t:'html',h:`<p>The Common Vulnerability Scoring System, maintained by FIRST, rates how severe a flaw is in a typical setup, from 0.0 to 10.0. Version 3.1 is still the most common in feeds; <a href="${SPEC40}">version 4.0</a> (2023) is being adopted.</p><div class="tablebox"><table class="stack"><thead><tr><th>Metric</th><th>Question it answers</th><th>Worst value</th></tr></thead><tbody>
<tr><td>Attack Vector (AV)</td><td>From where can it be attacked?</td><td>Network: anywhere on the internet</td></tr>
<tr><td>Attack Complexity (AC)</td><td>Are special conditions needed, like winning a race?</td><td>Low</td></tr>
<tr><td>Privileges Required (PR)</td><td>Does the attacker need an account?</td><td>None</td></tr>
<tr><td>User Interaction (UI)</td><td>Must a victim click something?</td><td>None</td></tr>
<tr><td>Scope (S)</td><td>Does impact escape the vulnerable component, such as a VM escape?</td><td>Changed</td></tr>
<tr><td>C, I, A</td><td>How much confidentiality, integrity and availability is lost?</td><td>High</td></tr></tbody></table></div><p>Ratings: 0.1 to 3.9 Low, 4.0 to 6.9 Medium, 7.0 to 8.9 High, 9.0 to 10.0 Critical.</p>`},
{t:'html',h:`<h3>What CVSS is not</h3><p>The FIRST specification itself says the base score measures <b>severity, not risk</b>. It does not know whether anyone is exploiting the flaw, whether your server is exposed, or what data it holds.</p><h3>What changed in CVSS 4.0</h3><ul><li>Scope is replaced by separate impact on the <b>vulnerable system</b> (VC, VI, VA) and on <b>subsequent systems</b> (SC, SI, SA).</li><li>New <b>Attack Requirements (AT)</b> splits out conditions like a race or specific configuration.</li><li>User Interaction gains <b>Passive</b> and <b>Active</b> levels.</li><li>Scores are named for what went into them: CVSS-B (base only), CVSS-BT (with threat), CVSS-BE, CVSS-BTE.</li><li>The threat metric, <b>Exploit Maturity</b>, can lower a score when no exploit is known.</li></ul><p class="src">From the <a href="${SPEC40}">CVSS v4.0 specification</a>.</p>`}
]},
{id:'signals',title:'Beyond CVSS: KEV and EPSS',nav:'KEV and EPSS',cols:true,blocks:[
{t:'html',h:`<div class="grid3" style="grid-template-columns:1fr"><div class="panel"><h3>CISA KEV: is it being exploited?</h3><p>The <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Known Exploited Vulnerabilities catalog</a> lists CVEs with reliable evidence of exploitation in the wild and a clear fix. It was created in 2021 under <a href="${BOD22}">BOD 22-01</a>. Since June 10, 2026, <a href="${BOD}">BOD 26-04</a> sets how fast US federal agencies must fix them (see below). Everyone else uses it as a fix-first list. The course home page shows its newest entries live.</p></div>
<div class="panel"><h3>EPSS: how likely is exploitation soon?</h3><p>FIRST's <a href="https://www.first.org/epss/">Exploit Prediction Scoring System</a> estimates the probability that a CVE will see exploitation activity in the next 30 days, from 0 to 1, updated daily from real attack data. Most CVEs score very low; a high EPSS on an internet-facing system is a strong signal.</p></div>
<div class="panel"><h3>SSVC: a decision, not a number</h3><p>CISA's <a href="${SSVC}">Stakeholder-Specific Vulnerability Categorization</a> walks a decision tree (exploitation status, automatable, technical impact, mission impact) to one of Track, Track*, Attend or Act. CISA publishes the first three for each CVE through its <a href="https://github.com/cisagov/vulnrichment">Vulnrichment</a> program.</p></div></div>`},
{t:'custom',panel:true,render:lookup,test:lookupTest}
]},
{id:'prioritize',title:'Deciding what to fix first',nav:'Prioritize',blocks:[
{t:'html',h:`<p>A practical order that most mature teams converge on: <b>known exploited and exposed first</b>, then likely-to-be-exploited and exposed, then severe but hard to reach, then the rest on the normal patch cycle. Exposure (is it reachable from the internet?) and asset value (what would an attacker gain?) come from your own inventory, which is why asset management sits at the start of every framework.</p>`},
{t:'custom',panel:true,render:bodPicker,test:bodTest},
{t:'sort',title:'Patch now, this week, or next cycle?',intro:'Use exposure, KEV and EPSS, not only the CVSS number.',itemLabel:'Finding',options:['Patch now (emergency)','Patch this week','Next regular cycle'],items:[
['CVSS 9.8, internet-facing VPN, in KEV with known ransomware use',0,'Exploited, exposed and a classic ransomware entry point. Many teams patch these within hours or take the device offline.'],
['CVSS 5.3, internet-facing web server, in KEV',0,'Being exploited beats a modest score. Attackers chain "medium" bugs every day.'],
['CVSS 8.1, internet-facing SSH host, not in KEV, high EPSS',1,'Exploitation is likely and the host is exposed, but there is no confirmed exploitation and the attack is hard (AC:H). Patch quickly, and restrict who can reach port 22 meanwhile.'],
['CVSS 9.8, internal test server with no sensitive data, EPSS under 1%',2,'Severe on paper, but unreachable from outside, rarely targeted and low value. Fix it in the normal cycle, unless it sits on a path to something important.'],
['CVSS 7.8 local privilege escalation on staff laptops, in KEV',0,'In KEV, and laptops are where phishing lands. Attackers use local escalation right after initial access.'],
['CVSS 4.3, internal wiki, not in KEV, EPSS under 1%',2,'Low severity, low likelihood, internal. Normal cycle.']]}
]},
{id:'lab',title:'Lab: patch week at shop.test',nav:'Lab',cols:true,blocks:[
{t:'terminal',prompt:'secops@lab:~$',start:'help',cmds:CMDS,fallback,intro:`<p>The scanner finished overnight. Use real data from NVD, KEV, SSVC and EPSS to decide what really matters. Note how the scanner\'s order differs from the order you should patch in.</p>`,chips:['help','cat hosts.csv','scan','kev list','deadlines','cve CVE-2023-4966','cve CVE-2024-6387','cve CVE-2024-3094','cve CVE-2014-0160','explain CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'],testCmds:['cve CVE-2021-44228','cve CVE-2023-34362','cve CVE-2024-21762','cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L','cve CVE-1999-0001'],expectErr:['cve CVE-1999-0001']},
{t:'check',title:'Your triage',intro:'All answers come from the lab data.',qs:[
{q:'Which CVE has two different CVSS scores from two scorers?',ph:'CVE-...',mode:'ci',ans:['CVE-2023-4966'],ok:'Correct. Citrix rated it 9.4, NVD 7.5. NVD judged the integrity and availability impact as none. When scorers disagree, read both vectors and the vendor advisory.',hint:'Look at the cve records for each internet-facing host.'},
{q:'Which internet-facing finding is NOT in the KEV catalog?',ph:'CVE-...',mode:'ci',ans:['CVE-2024-6387'],ok:'Correct. regreSSHion is not in KEV, but its EPSS is very high and the host is exposed. Patch soon and limit who can reach SSH.',hint:'Compare kev list with the internet-facing hosts in hosts.csv.'},
{q:'Which host runs a backdoored package?',ph:'host',mode:'ci',ans:['build01'],ok:'Correct. xz-utils 5.6.1 carried a deliberate backdoor (CWE-506 Embedded Malicious Code). A build runner is a supply chain target: rebuild it from a clean image and check what it built.',hint:'Which CVE has the weakness "Embedded Malicious Code"?'},
{q:'Under BOD 22-01 (in force until June 2026), by what date did federal agencies have to fix Log4Shell? (YYYY-MM-DD)',ph:'YYYY-MM-DD',ans:['2021-12-24'],ok:'Correct: 14 days after it was added.',hint:'cve CVE-2021-44228, KEV line.'},
{q:'Heartbleed scores only 7.5. In what year was it added to KEV?',ph:'year',ans:['2022'],ok:'Correct: May 2022, eight years after disclosure, because old unpatched systems were still being exploited. Old does not mean safe.',hint:'cve CVE-2014-0160'},
{q:'What is the base score of CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H?',ph:'0.0',ans:['8.1'],ok:'Correct. High attack complexity (winning a timing race) is what keeps regreSSHion below 9.',hint:'Use the cvss command or the calculator at the top.'},
{q:'The scanner lists the CI build runner second-highest. Is build01 internet-facing? (yes or no)',mode:'ci',ans:['no'],ok:'Correct. It is internal, yet it still matters: a backdoored build host can poison everything it builds. Exposure is one factor, not the only one.',hint:'cat hosts.csv'},
{q:'Under BOD 26-04, how many days would a federal agency have to fix bastion01? (number)',ans:['14'],ok:'Correct. Exposed, not in KEV, not automatable (winning the race takes many hours of attempts), total control: row 7 of Table 1, 14 days.',hint:'Run deadlines.'},
{q:'And how many days for build01? (number)',ans:['60'],ok:'Correct: internal, not in KEV, automatable, total control gives 60 days. But a directive sets the slowest allowed response, not the right one. A deliberate backdoor on a build runner is an incident: you would isolate and rebuild it today.',hint:'Run deadlines.'}
]}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Greenbone / OpenVAS',w:'An open-source network vulnerability scanner, the community edition of Greenbone\'s commercial product.',h:'It discovers hosts and services, then runs thousands of vulnerability tests (NVTs) that check versions, configurations and sometimes safe exploit attempts, mapping results to CVEs.',c:['Web UI: Scans > Tasks > New Task, target 10.0.0.0/24, "Full and fast"','Authenticated scans: add SSH or SMB credentials to the target for far fewer false negatives'],r:'Results list host, port, CVE, severity (CVSS) and quality of detection (QoD). Low QoD means the scanner guessed from a version banner.',sec:'Regular scans of your own network to build the finding list you triage in the lab.',src:[['https://greenbone.github.io/docs/latest/','Greenbone Community documentation']]},
{n:'Trivy',w:'A scanner for container images, file systems, code repositories and Kubernetes, from Aqua Security.',h:'It inventories packages (OS and language libraries) and matches them against vulnerability databases. It also finds secrets, misconfigurations and generates SBOMs.',c:['trivy image nginx:1.25','trivy fs --scanners vuln,secret .','trivy image --severity CRITICAL,HIGH --ignore-unfixed myapp:latest','trivy image --format cyclonedx -o sbom.json myapp:latest'],r:'One row per vulnerable package: library, CVE, severity, installed version and fixed version. --ignore-unfixed hides findings with no patch yet.',sec:'Block builds that ship known critical flaws, and keep an SBOM for every release so the next Log4Shell takes minutes to assess.',src:[['https://trivy.dev/docs/latest/guide/','Trivy documentation']]},
{n:'Nuclei',w:'A fast scanner that runs community-written YAML templates, including thousands for specific CVEs.',h:'Each template describes requests to send and what in the response proves the issue. Templates for new KEV entries often appear within days.',c:['nuclei -u https://staging.shop.test -tags cve','nuclei -l hosts.txt -tags kev -severity critical,high','nuclei -u https://staging.shop.test -id CVE-2021-44228'],r:'Each match prints the template ID, severity, matched URL and extracted evidence. Verify before reporting: some templates only check versions.',sec:'Quickly answer "are we exposed to this new CVE?" across all internet-facing hosts you own.',src:[['https://docs.projectdiscovery.io/opensource/nuclei/overview','Nuclei documentation']]},
{n:'searchsploit',w:'An offline search tool for Exploit-DB, the public archive of exploits and proofs of concept.',h:'It searches a local copy of the archive by product, version or CVE and copies an exploit file locally for study.',c:['searchsploit openssh 9','searchsploit --cve 2021-44228','searchsploit -m <EDB-ID>'],r:'Lists exploit titles, platform and path. A public exploit raises urgency: anyone can now attack the flaw.',sec:'Gauge how weaponized a vulnerability is during triage, and study how exploits work in a lab.',src:[['https://www.exploit-db.com/searchsploit','searchsploit manual']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'What does a CVSS base score measure?',o:['Risk to your organization','Technical severity in a generic environment','Probability of exploitation','Cost of a breach'],a:1,e:'The specification is explicit: severity, not risk. Combine it with exposure, KEV and EPSS.',s:SPEC31},
{q:'What does a CVE in the KEV catalog tell you?',o:['It has CVSS 9.0 or more','There is reliable evidence it is being exploited in the wild','It affects only government systems','It has no patch'],a:1,e:'KEV is about confirmed exploitation, and entries include a required action.',s:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'},
{q:'Under CISA BOD 26-04, which facts set a federal agency\'s deadline for a vulnerability?',o:['CVSS base score only','Public exposure, KEV status, whether exploitation is automatable, and technical impact','EPSS score and vendor severity','The age of the CVE'],a:1,e:'Table 1 maps those four facts to 3 days (plus forensic triage when exploited and total control), 14 days, 60 days, or the next system upgrade.',s:BOD},
{q:'An EPSS score of 0.05 means:',o:['5% chance of exploitation activity in the next 30 days','CVSS 0.5','It is in the top 5%','5 known exploits'],a:0,e:'EPSS is a probability for the next 30 days. The percentile tells you how it compares with all other CVEs.',s:'https://www.first.org/epss/'},
{q:'Who usually assigns a CVE ID for a flaw in a major vendor\'s product?',o:['NIST','The vendor, acting as a CVE Numbering Authority','The person who found it','CISA'],a:1,e:'Most big vendors are CNAs for their own products. MITRE is the CNA of last resort.',s:'https://www.cve.org/ProgramOrganization/CNAs'},
{q:'Changing Attack Complexity from Low to High in CVSS 3.1 (all else equal) makes the score:',o:['Higher','Lower','Unchanged','Exactly half'],a:1,e:'AC:H multiplies exploitability by 0.44 instead of 0.77. That is why regreSSHion is 8.1, not 9.8.',s:SPEC31},
{q:'Why can two sources give one CVE different CVSS scores?',o:['One is always wrong','Scorers judge impact and conditions differently, with different information','CVSS is random','Only NVD may score'],a:1,e:'CNAs, NVD and CISA ADP can each publish a score. Read the vectors to see where they disagree.',s:NVDD('CVE-2023-4966')},
{q:'In CVSS 4.0, what replaced the Scope metric?',o:['Exploit Maturity','Separate impact metrics for the vulnerable system and subsequent systems','Attack Requirements','Nothing'],a:1,e:'VC/VI/VA and SC/SI/SA make the "impact beyond the component" explicit.',s:SPEC40}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
['https://www.cve.org/','CVE Program'],['https://www.cve.org/ProgramOrganization/CNAs','CVE Program','CVE Numbering Authorities'],['https://nvd.nist.gov/general','NIST National Vulnerability Database'],['https://nvd.nist.gov/developers/vulnerabilities','NVD','CVE API 2.0 used by the live lookup'],['https://github.com/cisagov/vulnrichment','CISA Vulnrichment'],
[SPEC31,'FIRST CVSS v3.1 specification'],[SPEC40,'FIRST CVSS v4.0 specification'],['https://www.first.org/epss/','FIRST EPSS'],['https://api.first.org/epss/','FIRST EPSS API'],
['https://www.cisa.gov/known-exploited-vulnerabilities-catalog','CISA Known Exploited Vulnerabilities catalog'],['https://github.com/cisagov/kev-data','CISA KEV data on GitHub','mirror used by this course'],[BOD,'CISA BOD 26-04','Prioritizing Security Updates Based on Risk (June 10, 2026)'],[BODG,'CISA BOD 26-04 implementation guidance','forensic triage steps and FAQ'],[BOD22,'CISA BOD 22-01','revoked June 2026'],[SSVC,'CISA SSVC'],
...Object.keys(SNAP).map(id=>[NVDD(id),id,SNAP[id].name]),
['https://greenbone.github.io/docs/latest/','Greenbone Community documentation'],['https://trivy.dev/docs/latest/guide/','Trivy'],['https://docs.projectdiscovery.io/opensource/nuclei/overview','Nuclei'],['https://www.exploit-db.com/searchsploit','searchsploit']
]}]}
]});
}
