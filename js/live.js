/* Live feeds: fetched once each time the page is opened. Nothing runs while it is closed. */
{
const {esc,$}=CFM;
const FEEDS={
  kev:'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
  att:'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json'
};
const nvdUrl=()=>{const end=new Date(),start=new Date(end-7*864e5),iso=d=>d.toISOString().replace('Z','');return `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${iso(start)}&pubEndDate=${iso(end)}&cvssV3Severity=CRITICAL&resultsPerPage=6`};
const getJ=async u=>{const c=new AbortController(),t=setTimeout(()=>c.abort(),15000);try{const r=await fetch(u,{cache:'no-store',signal:c.signal});if(!r.ok)throw new Error('HTTP '+r.status);return await r.json()}catch(e){throw new Error(e.name==='AbortError'?'timed out':e.message)}finally{clearTimeout(t)}};
let P=null;const opened=new Date();
const fetchAll=()=>P||(P={kev:getJ(FEEDS.kev),nvd:getJ(nvdUrl()),att:getJ(FEEDS.att)});
const fmtD=s=>{const m=/^(\d{4})-(\d{2})-(\d{2})/.exec(s||'');return m?new Date(+m[1],m[2]-1,+m[3]).toLocaleDateString(undefined,{month:'short',day:'numeric',year:'numeric'}):''};
const cve=id=>/^CVE-\d{4}-\d{4,}$/.test(id)?`<a href="https://nvd.nist.gov/vuln/detail/${id}">${id}</a>`:`<b>${esc(id)}</b>`;
CFM.live=(el)=>{
  const box=CFM.h(`<div><p>Pulled fresh from the sources each time you open this page; nothing runs while it is closed. <span class="mono mini">Checked ${esc(opened.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'}))}.</span></p>
<p class="feedst bad live-hint" hidden>Some feeds could not load here. If you opened this page inside Claude, which blocks outside data, use the <a href="https://ethanonoyan-ai.github.io/cyber-field-manual/">live site</a> instead.</p>
<div class="live">
<article class="panel"><h3>Actively exploited right now</h3><div class="feedst k-st">Loading CISA's catalog…</div><div class="k"></div><div class="src">Source: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA Known Exploited Vulnerabilities</a>, via CISA's official <a href="https://github.com/cisagov/kev-data">kev-data</a> feed. Ties to modules 10, 13 and 14.</div></article>
<article class="panel"><h3>New critical CVEs, last 7 days</h3><div class="feedst n-st">Loading NIST's database…</div><div class="n"></div><div class="src">Source: <a href="https://nvd.nist.gov/developers/vulnerabilities">NIST National Vulnerability Database API</a>. Ties to module 10.</div></article>
<article class="panel"><h3>Attacker techniques</h3><div class="feedst a-st">Loading MITRE ATT&amp;CK…</div><div class="a"></div><div class="src">Source: <a href="https://github.com/mitre-attack/attack-stix-data">MITRE ATT&amp;CK data</a> and <a href="https://attack.mitre.org/resources/updates/">release notes</a>. Ties to modules 14 to 16 and 22 to 24.</div></article>
</div></div>`);
  el.appendChild(box);
  const st=(c,t,bad)=>{const e=$(c,box);e.textContent=t;e.classList.toggle('bad',!!bad);if(bad)$('.live-hint',box).hidden=false};
  const f=fetchAll();
  f.kev.then(j=>{
    const v=[...(j.vulnerabilities||[])].sort((a,b)=>String(b.dateAdded).localeCompare(String(a.dateAdded))).slice(0,6);
    st('.k-st',`Catalog ${j.catalogVersion||''}: ${Number(j.count||0).toLocaleString()} vulnerabilities attackers are known to use. Newest additions:`);
    $('.k',box).innerHTML=v.map(x=>`<div class="item">${cve(x.cveID)}${x.knownRansomwareCampaignUse==='Known'?'<span class="tag">used by ransomware</span>':''}<div class="meta">${esc(x.vendorProject)} ${esc(x.product)}, added ${esc(fmtD(x.dateAdded))}</div><p>${esc(x.vulnerabilityName)}</p></div>`).join('');
  }).catch(e=>st('.k-st',`Could not reach the CISA feed right now (${e.message}). Open the source link below.`,1));
  f.nvd.then(j=>{
    const v=j.vulnerabilities||[];
    st('.n-st',`${Number(j.totalResults||0).toLocaleString()} new CVEs rated critical (CVSS 9.0 or higher) were published in the last 7 days.`);
    $('.n',box).innerHTML=v.map(({cve:c})=>{const d=(c.descriptions||[]).find(x=>x.lang==='en')?.value||'';const m=c.metrics||{};const scs=[...(m.cvssMetricV31||[]),...(m.cvssMetricV30||[])].map(x=>+x?.cvssData?.baseScore).filter(n=>n>=0);const sc=scs.length?Math.max(...scs):null;return `<div class="item">${cve(c.id)}${sc!==null?`<span class="tag">CVSS ${esc(sc)}</span>`:''}<div class="meta">Published ${esc(fmtD(c.published))}</div><p>${esc(d.length>170?d.slice(0,167)+'…':d)}</p></div>`}).join('')||'<p>No critical CVEs were published this week.</p>';
  }).catch(e=>st('.n-st',`Could not reach the NVD right now (${e.message}). It limits how often it can be asked; try reloading in a minute.`,1));
  f.att.then(j=>{
    const cs=j.collections||[];const ent=cs.find(c=>/Enterprise/.test(c.name))||cs[0];const lv=ent?.versions?.[0]||{};
    st('.a-st','Current release of the framework:');
    $('.a',box).innerHTML=`<div class="item"><div class="big">v${esc(lv.version||'?')}</div><div class="meta">Enterprise ATT&amp;CK, last updated ${esc(fmtD(lv.modified))}</div></div>`+cs.map(c=>`<div class="item"><b>${esc(c.name)}</b><div class="meta">v${esc(c.versions?.[0]?.version||'?')}, updated ${esc(fmtD(c.versions?.[0]?.modified))}</div></div>`).join('')+`<p style="font-size:15px;margin-top:8px">When this number changes, new techniques have been added. See what changed in the <a href="https://attack.mitre.org/resources/updates/">release notes</a>.</p>`;
  }).catch(e=>st('.a-st',`Could not reach MITRE ATT&CK right now (${e.message}).`,1));
};
}
