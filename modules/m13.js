/* Module 13: Reconnaissance and scanning
   Probe/response rules follow the Nmap book's tables (synscan, UDP, FIN/NULL/Xmas, ACK scan pages).
   The lab network is simulated; service names and the top-1000 port list come from Nmap's nmap-services file.
   The passive recon tool queries Google Public DNS (JSON API), rdap.org and crt.sh only when you press the button. */
{
const {esc,h,$,$$}=CFM;
const NB=p=>`https://nmap.org/book/${p}.html`;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const RFC=n=>`https://www.rfc-editor.org/rfc/rfc${n}`;
const SP115='https://csrc.nist.gov/pubs/sp/800/115/final';
const ICANN='https://www.icann.org/en/announcements/details/icann-update-launching-rdap-sunsetting-whois-27-01-2025-en';
const DOHDOC='https://developers.google.com/speed/public-dns/docs/doh/json';
const WSTG='https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/01-Information_Gathering/';

/* ---------- hero: what Nmap sees ---------- */
const SCANS={
sS:{n:'SYN scan',flag:'-sS',port:'80/tcp',svc:'http',d:'The default for root. Nmap sends a SYN and reads the reply, but never completes the handshake.'},
sT:{n:'Connect scan',flag:'-sT',port:'80/tcp',svc:'http',d:'The default without root privileges. Nmap asks the operating system to connect, so open ports get a full handshake, which applications are more likely to log.'},
sU:{n:'UDP scan',flag:'-sU',port:'53/udp',svc:'domain',d:'UDP has no handshake. Nmap sends a probe (a real DNS query for port 53) and has to interpret silence.'},
sA:{n:'ACK scan',flag:'-sA',port:'80/tcp',svc:'http',d:'Sends a lone ACK. It cannot tell open from closed; it maps which ports a firewall lets through.'},
sF:{n:'FIN scan',flag:'-sF',port:'80/tcp',svc:'http',d:'Sends a lone FIN. By the TCP standard a closed port answers RST and an open one stays silent. NULL (-sN) and Xmas (-sX) scans work the same way.'}};
const CONDS={open:'Service listening',closed:'Nothing listening',drop:'Firewall drops silently',reject:'Firewall rejects (ICMP)'};
const ICMPX='ICMP unreachable, admin prohibited (type 3 code 13)';
const SEQ={
sS:{open:[['>','SYN'],['<','SYN/ACK'],['>','RST']],closed:[['>','SYN'],['<','RST/ACK']],drop:[['>','SYN'],['x','no reply'],['>','SYN (retry)'],['x','no reply']],reject:[['>','SYN'],['!',ICMPX]]},
sT:{open:[['>','SYN'],['<','SYN/ACK'],['>','ACK'],['>','RST (connection closed)']],closed:[['>','SYN'],['<','RST/ACK']],drop:[['>','SYN'],['x','no reply'],['>','SYN (retry)'],['x','no reply']],reject:[['>','SYN'],['!',ICMPX]]},
sU:{open:[['>','UDP: DNS query'],['<','UDP: DNS answer']],closed:[['>','UDP: DNS query'],['!','ICMP port unreachable (type 3 code 3)']],drop:[['>','UDP: DNS query'],['x','no reply'],['>','UDP (retry)'],['x','no reply']],reject:[['>','UDP: DNS query'],['!',ICMPX]]},
sA:{open:[['>','ACK'],['<','RST']],closed:[['>','ACK'],['<','RST']],drop:[['>','ACK'],['x','no reply'],['>','ACK (retry)'],['x','no reply']],reject:[['>','ACK'],['!',ICMPX]]},
sF:{open:[['>','FIN'],['x','no reply (RFC 793 says ignore)'],['>','FIN (retry)'],['x','no reply']],closed:[['>','FIN'],['<','RST/ACK']],drop:[['>','FIN'],['x','no reply'],['>','FIN (retry)'],['x','no reply']],reject:[['>','FIN'],['!',ICMPX]]}};
const RESULT={sS:{open:'open',closed:'closed',drop:'filtered',reject:'filtered'},sT:{open:'open',closed:'closed',drop:'filtered',reject:'filtered'},sU:{open:'open',closed:'closed',drop:'open|filtered',reject:'filtered'},sA:{open:'unfiltered',closed:'unfiltered',drop:'filtered',reject:'filtered'},sF:{open:'open|filtered',closed:'closed',drop:'open|filtered',reject:'filtered'}};
const WHY={open:'A positive answer from the port itself.',closed:'The host answered, but nothing is listening. Closed ports still prove the host is up and reachable.',filtered:'Nmap cannot tell whether anything is listening, because something in the way blocked the probe or the answer.','open|filtered':'Silence is ambiguous: the port may be open and ignoring the probe, or a firewall may have dropped it. Version detection (-sV) can often decide.',unfiltered:'The ACK reached the host, so no firewall blocks this port. Whether it is open needs another scan type.'};
function seqSvg(steps){const H=58+steps.length*48;let y=58,s='';
  steps.forEach(([d,l])=>{const col=d==='<'?'var(--tcp)':d==='!'?'var(--red)':d==='x'?'var(--muted)':'var(--ink)';
    if(d==='x'){s+=`<text x="180" y="${y+4}" text-anchor="middle" font-size="12" style="fill:var(--muted)">… ${esc(l)} …</text>`}
    else{const [x1,x2]=d==='>'?[52,308]:[308,52],hd=d==='>'?`${x2},${y} ${x2-10},${y-6} ${x2-10},${y+6}`:`${x2},${y} ${x2+10},${y-6} ${x2+10},${y+6}`;
      s+=`<line x1="${x1}" y1="${y}" x2="${d==='>'?x2-8:x2+8}" y2="${y}" stroke="${col}" stroke-width="2"${d==='!'?' stroke-dasharray="6 4"':''}/><polygon points="${hd}" style="fill:${col}"/><text x="180" y="${y-8}" text-anchor="middle" font-size="12">${esc(l)}</text>`}
    y+=48});
  return`<svg viewBox="0 0 360 ${H}" role="img" aria-label="Packet exchange: ${esc(steps.map(x=>x[1]).join(', then '))}" style="width:100%;height:auto;display:block"><text x="50" y="22" text-anchor="middle" font-weight="700">Nmap</text><text x="310" y="22" text-anchor="middle" font-weight="700">Target</text><line x1="50" y1="32" x2="50" y2="${H-6}" stroke="var(--line)" stroke-width="2"/><line x1="310" y1="32" x2="310" y2="${H-6}" stroke="var(--line)" stroke-width="2"/>${s}</svg>`}
function viz(box){
  box.className='panel';
  box.innerHTML=`<h3>What Nmap sees</h3><p class="mini" style="margin:0 0 8px">Pick a scan type and what is really on the port. Watch the packets, then see what Nmap concludes.</p>
<div class="mini" style="margin:0 0 2px">Scan type</div><div class="sc" style="display:flex;gap:6px;flex-wrap:wrap">${Object.entries(SCANS).map(([k,v])=>`<button type="button" class="toggle st" data-k="${k}" style="min-width:0;padding:4px 10px">${v.flag}</button>`).join('')}</div>
<div class="mini" style="margin:8px 0 2px">On the target port</div><div style="display:flex;gap:6px;flex-wrap:wrap">${Object.entries(CONDS).map(([k,v])=>`<button type="button" class="toggle cd" data-k="${k}" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${v}</button>`).join('')}</div>
<pre class="mono detail cmd" style="margin:10px 0 6px;white-space:pre-wrap"></pre><div class="sv"></div><p class="fb vr" style="margin:6px 0 0"></p><p class="mini vx" style="margin:2px 0 0"></p>`;
  let st='sS',cd='open';
  const draw=()=>{$$('.st',box).forEach(b=>b.classList.toggle('on',b.dataset.k===st));$$('.cd',box).forEach(b=>b.classList.toggle('on',b.dataset.k===cd));
    const S=SCANS[st],r=RESULT[st][cd];
    $('.cmd',box).textContent=`$ ${st==='sT'?'':'sudo '}nmap ${S.flag} -p ${S.port.split('/')[0]} 10.20.30.10\n${'PORT'.padEnd(9)}${'STATE'.padEnd(14)}SERVICE\n${S.port.padEnd(9)}${r.padEnd(14)}${S.svc}`;
    $('.sv',box).innerHTML=seqSvg(SEQ[st][cd]);
    $('.vr',box).innerHTML=`Nmap reports <b>${esc(r)}</b>. ${esc(WHY[r])}`;$('.vx',box).textContent=`${S.n}: ${S.d}`;return r};
  box.addEventListener('click',e=>{const b=e.target.closest('.st,.cd');if(!b)return;if(b.classList.contains('st'))st=b.dataset.k;else cd=b.dataset.k;draw()});
  draw();box._set=(a,b)=>{st=a;cd=b;return draw()};
}
const vizTest=box=>{const f=[];
  const want={sS:['open','closed','filtered','filtered'],sT:['open','closed','filtered','filtered'],sU:['open','closed','open|filtered','filtered'],sA:['unfiltered','unfiltered','filtered','filtered'],sF:['open|filtered','closed','open|filtered','filtered']};
  for(const k in want)Object.keys(CONDS).forEach((c,i)=>{const r=box._set(k,c);if(r!==want[k][i])f.push(`viz ${k}/${c}: got ${r}, want ${want[k][i]}`);if(!$('.sv svg',box))f.push('viz: no diagram')});
  box.querySelector('.st[data-k="sU"]').click();box.querySelector('.cd[data-k="drop"]').click();if(!/open\|filtered/.test($('.vr',box).textContent))f.push('viz: clicks do not update');
  box._set('sS','open');return f};

/* ---------- passive recon, live ---------- */
const DOH='https://dns.google/resolve?name=';
const RTYPES=[['A',1],['AAAA',28],['MX',15],['NS',2],['TXT',16],['CAA',257]];
const okDomain=d=>/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d);
async function reconData(dom,fetcher=u=>fetch(u,{cache:'no-store'})){
  const lim=(p,ms)=>Promise.race([p,new Promise((_,r)=>setTimeout(()=>r(new Error('timed out')),ms))]);
  const j=(u,ms=20000)=>lim(fetcher(u),ms).then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json()});
  const q=(n,t)=>j(`${DOH}${encodeURIComponent(n)}&type=${t}`);
  const [dns,dm,rd,ct]=await Promise.allSettled([Promise.all(RTYPES.map(([t])=>q(dom,t))),q('_dmarc.'+dom,'TXT'),j('https://rdap.org/domain/'+encodeURIComponent(dom)),j('https://crt.sh/?q='+encodeURIComponent('%.'+dom)+'&output=json&exclude=expired',30000)]);
  const out={dom,dns:{},errs:[]};
  if(dns.status==='fulfilled')RTYPES.forEach(([t,n],i)=>{out.dns[t]=((dns.value[i]||{}).Answer||[]).filter(a=>a.type===n).map(a=>String(a.data))});else out.errs.push('DNS: '+dns.reason.message);
  if(dm.status==='fulfilled')out.dmarc=((dm.value||{}).Answer||[]).filter(a=>a.type===16).map(a=>String(a.data)).filter(x=>/v=DMARC1/i.test(x));
  if(rd.status==='fulfilled'){const r=rd.value||{},ev=k=>((r.events||[]).find(e=>e.eventAction===k)||{}).eventDate||'';
    const reg=(r.entities||[]).find(e=>(e.roles||[]).includes('registrar')),fn=reg&&reg.vcardArray&&(reg.vcardArray[1]||[]).find(x=>x[0]==='fn');
    out.rdap={created:ev('registration').slice(0,10),expires:ev('expiration').slice(0,10),changed:ev('last changed').slice(0,10),registrar:fn?String(fn[3]):'',ns:(r.nameservers||[]).map(n=>String(n.ldhName||'').toLowerCase()),status:(r.status||[]).map(String)}}
  else out.errs.push('RDAP: '+rd.reason.message);
  if(ct.status==='fulfilled'){const certs=Array.isArray(ct.value)?ct.value:[];const names=new Set();certs.forEach(c=>String(c.name_value||'').split('\n').forEach(n=>{n=n.trim().toLowerCase();if(n===dom||n.endsWith('.'+dom))names.add(n)}));out.ct={certs:certs.length,names:[...names].sort()}}
  else out.errs.push('Certificate logs: '+ct.reason.message);
  return out}
function renderRecon(o){const row=(k,v)=>`<tr><td>${esc(k)}</td><td style="overflow-wrap:anywhere">${v}</td></tr>`,list=a=>a&&a.length?a.map(esc).join('<br>'):'<span class="mini">none</span>';
  const spf=(o.dns.TXT||[]).filter(x=>/v=spf1/i.test(x));
  return`<div class="tablebox"><table class="stack"><tbody>${RTYPES.map(([t])=>row(t,list(o.dns[t]))).join('')}
${row('SPF',spf.length?esc(spf.join(' ')):'<span class="no">no SPF record</span>')}${row('DMARC',o.dmarc?(o.dmarc.length?esc(o.dmarc.join(' ')):'<span class="no">no DMARC record</span>'):'<span class="mini">could not load</span>')}
${o.rdap?row('Registered',`${esc(o.rdap.created||'?')}${o.rdap.registrar?' via '+esc(o.rdap.registrar):''}${o.rdap.expires?', expires '+esc(o.rdap.expires):''}`)+row('Name servers',list(o.rdap.ns)):''}
${o.ct?row('Certificate logs',`${o.ct.names.length} unique names in ${o.ct.certs} current certificates`):''}</tbody></table></div>
${o.ct&&o.ct.names.length?`<details><summary class="mini">Names found in certificate transparency logs</summary><pre class="mono detail" style="white-space:pre-wrap;max-height:300px;overflow:auto">${esc(o.ct.names.slice(0,300).join('\n'))}${o.ct.names.length>300?'\n…':''}</pre></details>`:''}
${o.errs.length?`<p class="mini">Some sources did not answer: ${esc(o.errs.join('; '))}. crt.sh is often slow for big domains; try again in a minute.</p>`:''}`}
function reconBox(box){
  box.innerHTML=`<h3>Passive recon, live</h3><p class="mini" style="margin:0 0 8px">Type a domain and press the button. Your browser asks Google Public DNS, rdap.org and the crt.sh certificate log search; nothing is sent to the domain's own web servers. Look up your own domains first: this is what attackers see.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap"><input type="text" class="rdm mono" value="example.com" aria-label="Domain to look up" spellcheck="false" autocapitalize="off" style="flex:1;min-width:160px"><button type="button" class="go rgo">Run passive recon</button></div><div class="ro" aria-live="polite" style="margin-top:8px"></div>`;
  const go=async fetcher=>{const dom=$('.rdm',box).value.trim().toLowerCase().replace(/^https?:\/\//,'').replace(/[/:].*$/,'').replace(/\.$/,''),out=$('.ro',box);
    if(!okDomain(dom)){out.innerHTML='<p class="no">Type a domain name such as example.com.</p>';return}
    out.innerHTML='<p class="mini">Asking DNS, RDAP and the certificate logs…</p>';const o=await reconData(dom,fetcher);out.innerHTML=renderRecon(o)};
  $('.rgo',box).onclick=()=>go();$('.rdm',box).addEventListener('keydown',e=>{if(e.key==='Enter')go()});box._go=go;
}
const reconTest=async box=>{const f=[];
  const fake=u=>{let b;if(u.startsWith(DOH)){const t=+new URL(u).searchParams.get('type').replace(/\D/g,'')||{A:1,AAAA:28,MX:15,NS:2,TXT:16,CAA:257}[new URL(u).searchParams.get('type')];const n=new URL(u).searchParams.get('name');
      b={Answer:n.startsWith('_dmarc')?[{type:16,data:'"v=DMARC1; p=reject"'}]:t===1?[{type:1,data:'192.0.2.10'}]:t===16?[{type:16,data:'"v=spf1 -all"'}]:t===15?[{type:15,data:'10 mx.example.test.'}]:[]}}
    else if(u.startsWith('https://rdap.org/'))b={events:[{eventAction:'registration',eventDate:'1995-08-14T04:00:00Z'},{eventAction:'expiration',eventDate:'2027-08-13T04:00:00Z'}],entities:[{roles:['registrar'],vcardArray:['vcard',[['version',{},'text','4.0'],['fn',{},'text','Example <Registrar>']]]}],nameservers:[{ldhName:'A.IANA-SERVERS.NET'}]};
    else b=[{name_value:'www.example.test\nexample.test'},{name_value:'staging.example.test\n*.example.test'},{name_value:'evil.other.test'}];
    return Promise.resolve({ok:true,json:()=>Promise.resolve(b)})};
  $('.rdm',box).value='example.test';await box._go(fake);const t=$('.ro',box).innerHTML;
  if(!/192\.0\.2\.10/.test(t))f.push('recon: A record not shown');if(!/v=spf1 -all/.test(t))f.push('recon: SPF not shown');if(!/p=reject/.test(t))f.push('recon: DMARC not shown');
  if(!/1995-08-14/.test(t)||!/Example &lt;Registrar&gt;/.test(t))f.push('recon: RDAP not shown or not escaped');if(!/4 unique names in 3/.test(t)||/evil\.other/.test(t))f.push('recon: CT names wrong');
  $('.rdm',box).value='not a domain';await box._go(fake);if(!/Type a domain/.test($('.ro',box).textContent))f.push('recon: bad input not rejected');
  $('.rdm',box).value='example.com';$('.ro',box).innerHTML='';return f};

/* ---------- lab: scan the 10.20.30.0/24 network ---------- */
const SVCN={22:'ssh',23:'telnet',53:'domain',80:'http',135:'msrpc',139:'netbios-ssn',443:'https',445:'microsoft-ds',554:'rtsp',3306:'mysql',3389:'ms-wbt-server',5985:'wsman',8080:'http-proxy',9100:'jetdirect',60123:'unknown'};
const UTOP=[631,161,137,123,138,1434,445,135,67,53,139,500,68,520,1900,4500,514,49152,162,69];
const USVCN={631:'ipp',161:'snmp',137:'netbios-ns',123:'ntp',138:'netbios-dgm',1434:'ms-sql-m',445:'microsoft-ds',135:'msrpc',67:'dhcps',53:'domain',139:'netbios-ssn',500:'isakmp',68:'dhcpc',520:'route',1900:'upnp',4500:'nat-t-ike',514:'syslog',49152:'unknown',162:'snmptrap',69:'tftp'};
const NET=[
{ip:'10.20.30.1',n:'gw.lab.test',lat:'0.00031',os:'Linux 5.10 - 5.15 (embedded)',tcp:{53:['domain','dnsmasq 2.90'],80:['http','lighttpd 1.4.76']},udp:{53:['domain','dnsmasq 2.90'],67:['dhcps','','open|filtered']},sc:{80:'|_http-title: Router login'}},
{ip:'10.20.30.10',n:'web01.lab.test',lat:'0.00042',os:'Linux 6.1 - 6.8',tcp:{22:['ssh','OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 (Ubuntu Linux; protocol 2.0)'],80:['http','nginx 1.24.0 (Ubuntu)'],443:['ssl/http','nginx 1.24.0 (Ubuntu)'],8080:['http','Apache Tomcat 9.0.65'],60123:['http','Elasticsearch REST API 7.10.2 (name: web01; cluster: logs; Lucene 8.7.0)']},sc:{22:'| ssh-hostkey:\n|_  256 SHA256:Qm9v0c3RyYXBMYWJLZXk (ED25519)',80:'|_http-title: Welcome to nginx!',443:'| ssl-cert: Subject: commonName=web01.lab.test\n|_Not valid after:  2027-01-08T00:00:00',8080:'|_http-title: Apache Tomcat/9.0.65',60123:'|_http-title: Site doesn\'t have a title (application/json; charset=UTF-8).'}},
{ip:'10.20.30.15',n:'files.lab.test',lat:'0.00039',os:'Linux 5.4 - 5.15',tcp:{22:['ssh','OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 (Ubuntu Linux; protocol 2.0)'],139:['netbios-ssn','Samba smbd 4'],445:['netbios-ssn','Samba smbd 4']},host:'Host script results:\n| smb2-security-mode:\n|   3:1:1:\n|_    Message signing enabled but not required'},
{ip:'10.20.30.20',n:'db01.lab.test',lat:'0.00047',os:'Linux 6.1 - 6.8',tcp:{3306:['mysql','MySQL 8.0.36']},filt:[22],sc:{3306:'| mysql-info:\n|   Protocol: 10\n|_  Version: 8.0.36'}},
{ip:'10.20.30.25',n:'printer.lab.test',lat:'0.0011',os:'HP embedded (JetDirect)',tcp:{80:['http','HP HTTP Server; HP LaserJet printer'],9100:['jetdirect','']},udp:{161:['snmp','SNMPv1 server; public']},sc:{80:'|_http-title: HP LaserJet - Device Status'}},
{ip:'10.20.30.30',n:'app02.lab.test',lat:'0.00051',os:'Microsoft Windows Server 2022',dflt:'filtered',tcp:{135:['msrpc','Microsoft Windows RPC'],139:['netbios-ssn','Microsoft Windows netbios-ssn'],445:['microsoft-ds',''],3389:['ms-wbt-server','Microsoft Terminal Services'],5985:['http','Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)']},sc:{3389:'| rdp-ntlm-info:\n|   Target_Name: LAB\n|   NetBIOS_Domain_Name: LAB\n|   NetBIOS_Computer_Name: APP02\n|   DNS_Domain_Name: lab.test\n|_  Product_Version: 10.0.20348',5985:'|_http-title: Not Found'},host:'Host script results:\n| smb2-security-mode:\n|   3:1:1:\n|_    Message signing enabled and required'},
{ip:'10.20.30.40',n:'cam-lobby.lab.test',lat:'0.0019',os:'Linux 3.2 - 4.14 (embedded)',tcp:{23:['telnet','BusyBox telnetd'],80:['http','GoAhead WebServer'],554:['rtsp','']},sc:{80:'|_http-title: IP Camera'}}];
const byKey=k=>NET.find(x=>x.ip===k||x.n===k||x.n.split('.')[0]===k);
const NOWS='2026-12-11 10:00 UTC';
const HEAD=`Starting Nmap 7.993 ( https://nmap.org ) at ${NOWS}`;
const portSpec=s=>{const set=new Set();for(const part of s.split(',')){const m=/^(\d+)(?:-(\d+))?$/.exec(part.trim());if(!m)return null;const a=+m[1],b=m[2]?+m[2]:a;if(a<1||b>65535||b<a)return null;for(let p=a;p<=b;p++)set.add(p)}return set};
function nmapRun(c){
  const tk=c.replace(/^sudo\s+/,'').split(/\s+/);if(tk[0]!=='nmap')return null;
  const o={sn:false,sU:false,sV:false,sC:false,O:false,open:false,all:false,ports:null,top:null,script:null,targets:[]};
  for(let i=1;i<tk.length;i++){const t=tk[i];
    if(t==='-sn')o.sn=true;else if(t==='-sS'||t==='-sT'||t==='-Pn'||/^-T[0-5]$/.test(t)||t==='-v'||t==='-vv'||t==='-n')continue;
    else if(t==='-sU')o.sU=true;else if(t==='-sV')o.sV=true;else if(t==='-sC'||t==='--script=default')o.sC=true;else if(t==='-O')o.O=true;else if(t==='-A'){o.sV=o.sC=o.O=true}
    else if(t==='-sCV'||t==='-sVC'){o.sV=o.sC=true}else if(t==='--open')o.open=true;else if(t==='-p-')o.all=true;
    else if(t==='-p'||/^-p\d/.test(t)){const v=t==='-p'?tk[++i]:t.slice(2);if(v==='-'){o.all=true;continue}const s=portSpec(String(v||'').replace(/^[TU]:/,''));if(!s)return{e:`nmap: bad port list "${v}"`};o.ports=s}
    else if(t==='--top-ports'){o.top=+tk[++i];if(!(o.top>0))return{e:'nmap: --top-ports needs a number'}}
    else if(t==='--script'){o.script=tk[++i]}
    else if(/^-o[NAXG]$/.test(t)){i++}
    else if(/^-/.test(t))return{e:`nmap: this lab does not simulate ${t}. Supported: -sn -sS -sT -sU -sV -sC -A -O -p -p- --top-ports --open --script -Pn -T0..5 -oN/-oA`};
    else o.targets.push(t)}
  if(!o.targets.length)return{e:'nmap: no targets given. Example: nmap -sn 10.20.30.0/24'};
  let hosts=[],n=0;
  for(const t of o.targets){if(t==='10.20.30.0/24'){hosts.push(...NET);n+=256;continue}
    if(/^scanme\d?\.nmap\.org$/.test(t))return{e:`${t}: the Nmap project allows light scanning of it in real life, but this lab has no internet access.`};
    const hst=byKey(t);if(hst){hosts.push(hst);n++;continue}
    if(/^10\.20\.30\.\d{1,3}$/.test(t)&&+t.split('.')[3]<256){n++;continue}
    return{e:`Out of scope: ${t} is not in this lab's authorized range 10.20.30.0/24. Scanning systems you are not authorized to test can be illegal.`}}
  const L=[HEAD];let secs=o.sn?2.31:0.9;
  for(const x of hosts){L.push(`Nmap scan report for ${x.n} (${x.ip})`,`Host is up (${x.lat}s latency).`);
    if(!o.sn){
      const proto=o.sU?'udp':'tcp',map=o.sU?(x.udp||{}):x.tcp;
      let set=o.ports?[...o.ports]:o.all?null:o.sU?(o.top?UTOP.slice(0,Math.min(o.top,20)):null):Object.keys(x.tcp).map(Number).filter(p=>p!==60123).concat(x.filt||[]);
      if(o.sU&&!o.ports&&!o.top)return{e:'This lab simulates UDP scans with -p or --top-ports up to 20, e.g. sudo nmap -sU --top-ports 20 10.20.30.25'};
      if(!o.sU&&o.top&&o.top<1000&&!o.ports)return{e:'This lab simulates the default 1,000-port TCP scan, -p-, or an explicit -p list.'};
      const total=o.ports?o.ports.size:o.all?65535:o.sU?set.length:1000;
      const known=(set||Object.keys(map).map(Number).concat(x.filt||[])).filter(p=>o.all||!set||set.includes(p));
      const rows=[];const dflt=o.sU?'closed':(x.dflt||'closed');
      (o.all?Object.keys(map).map(Number).concat(x.filt||[]):set).sort((a,b)=>a-b).forEach(p=>{let state,svc,ver='';
        if(map[p]){state=map[p][2]||'open';svc=o.sV?map[p][0]:(o.sU?USVCN[p]:SVCN[p])||'unknown';ver=map[p][1]}
        else if((x.filt||[]).includes(p)&&!o.sU){state='filtered';svc=SVCN[p]||'unknown'}
        else{state=dflt;svc=(o.sU?USVCN[p]:SVCN[p])||'unknown'}
        rows.push({p,state,svc,ver})});
      const shown=rows.filter(r=>r.state!==dflt||(total-rows.filter(q=>q.state!==dflt).length)<=25);
      const listed=o.open?shown.filter(r=>r.state==='open'):shown;
      const hidden=total-shown.length;
      if(hidden>0)L.push(`Not shown: ${hidden} ${dflt} ${proto} ports (${dflt==='closed'?(o.sU?'port-unreach':'reset'):'no-response'})`);
      if(listed.length){const w=Math.max(9,...listed.map(r=>(r.p+'/'+proto).length+1)),sw=Math.max(8,...listed.map(r=>r.svc.length+1));
        L.push('PORT'.padEnd(w)+'STATE'.padEnd(14)+'SERVICE'.padEnd(sw)+(o.sV?'VERSION':'').trimEnd());
        listed.forEach(r=>{L.push(((r.p+'/'+proto).padEnd(w)+r.state.padEnd(14)+(o.sV?r.svc.padEnd(sw)+r.ver:r.svc)).trimEnd());
          const sc=x.sc&&x.sc[r.p];if(sc&&r.state==='open'&&(o.sC||(o.script&&/http-title|ssl-cert|rdp-ntlm-info|mysql-info|ssh-hostkey/.test(o.script)&&sc.includes(o.script.split(',')[0]))))L.push(sc);
          if(r.p===23&&o.script==='banner'&&r.state==='open')L.push('|_banner: cam-lobby login:');
          if(r.p===161&&o.script==='snmp-sysdescr'&&r.state==='open')L.push('| snmp-sysdescr: HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153\n|_  System uptime: 41d02h17m (354342000 timeticks)')})}
      else if(o.open)L.push('(no open ports in the scanned range)');
      if(o.sC&&x.host&&!o.sU)L.push('',x.host);
      if(o.O&&!o.sU)L.push(`OS details: ${x.os}`,'Network Distance: 1 hop');
      secs+=(o.all?14.6:1.1)+(o.sV?6.2:0)+(o.sU?18.4:0)+(o.O?1.8:0)}
    L.push(`MAC Address: 02:00:5E:14:1E:${(+x.ip.split('.')[3]).toString(16).toUpperCase().padStart(2,'0')} (Unknown)`,'')}
  if(!hosts.length)L.push('Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn','');
  if(o.sV&&!o.sn)L.push('Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .');
  L.push(`Nmap done: ${n} IP address${n>1?'es':''} (${hosts.length} host${hosts.length===1?'':'s'} up) scanned in ${secs.toFixed(2)} seconds`);
  return{o:L.join('\n')}}
const CMDS={help:{o:`Lab: you have written authorization to test 10.20.30.0/24 (lab.test) today,
10:00 to 16:00 UTC, no denial-of-service. Find out what is on the network.

  nmap -sn 10.20.30.0/24          which hosts are up
  sudo nmap HOST                  default SYN scan, top 1,000 TCP ports
  sudo nmap -sV HOST              add service versions
  sudo nmap -sC -sV HOST          add default NSE scripts
  sudo nmap -p- HOST              all 65,535 TCP ports
  sudo nmap -sU --top-ports 20 HOST   top 20 UDP ports
  sudo nmap -O HOST               guess the operating system
  options also accepted: -A --open -p LIST --script NAME -Pn -T4 -oA NAME
HOST can be an IP, a name like web01, or 10.20.30.0/24.`},'cat scope.txt':{o:`Scope: 10.20.30.0/24 (lab.test)
Window: 2026-12-11 10:00-16:00 UTC
Allowed: discovery, port and version scanning, safe NSE scripts
Not allowed: denial-of-service, brute force, exploitation
Contact if something breaks: noc@lab.test, +1-555-0100`}};
const fallback=c=>nmapRun(c);

/* ---------- module ---------- */
CFM.register({id:13,title:'Reconnaissance and scanning',
intro:`<p class="lead">Before anyone attacks or defends a network, they map it: which domains, hosts, ports and services exist, and which of them nobody remembers. Defenders who map their own attack surface first take away the attacker's head start.</p><p>Start by watching how Nmap turns packets into port states. Then run passive recon on a real domain, learn Nmap in depth, and map a lab network inside an authorized scope.</p>`,
hero:{t:'custom',render:viz,test:vizTest},
sections:[
{id:'rules',title:'Rules before you scan',nav:'Rules',cols:true,blocks:[
{t:'html',h:`<p><b>Only scan systems you own or have written permission to test.</b> Laws such as the US <a href="https://www.justice.gov/jm/jm-9-48000-computer-fraud">Computer Fraud and Abuse Act</a> and the UK <a href="https://www.legislation.gov.uk/ukpga/1990/18/contents">Computer Misuse Act 1990</a> punish unauthorized access, and an aggressive scan can crash fragile devices, set off an incident response, or break your provider's terms. The Nmap book's <a href="${NB('legal-issues')}">legal issues chapter</a> is worth reading in full.</p>
<p>Safe places to practise: your own lab, intentionally vulnerable machines and CTFs, bug bounty programs within their published scope, and <b>scanme.nmap.org</b>, which the Nmap project explicitly allows for light testing (<a href="${NB('man-examples')}">Nmap examples</a>).</p>`},
{t:'html',h:`<h3>Rules of engagement</h3><p>A professional test starts with a signed document that answers, at minimum (<a href="${SP115}">NIST SP 800-115</a>, chapter 6):</p><ul><li><b>Scope</b>: exact IP ranges, domains and cloud accounts, and what is excluded.</li><li><b>Window</b>: dates and hours you may test.</li><li><b>Methods</b>: allowed and forbidden techniques (for example, no denial-of-service).</li><li><b>Contacts</b>: who to call if something breaks or you find evidence of a real intruder.</li><li><b>Data handling</b>: how findings and any captured data are stored and destroyed.</li></ul>
<h3>Passive and active</h3><p><b>Passive</b> recon reads public sources and never touches the target's systems. <b>Active</b> recon sends packets to them. MITRE ATT&amp;CK lists both under Reconnaissance: <a href="${ATT('T1596')}">T1596</a> (searching open technical databases such as DNS, certificates and scan databases) and <a href="${ATT('T1595')}">T1595</a> (active scanning).</p>`}]},
{id:'osint',title:'Passive recon (OSINT)',nav:'OSINT',cols:true,blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Source</th><th>What it reveals</th></tr></thead><tbody>
<tr><td><b>Certificate Transparency logs</b></td><td>Every publicly trusted TLS certificate is logged (<a href="${RFC(6962)}">RFC 6962</a>), so the names in them, including forgotten staging and admin hosts, are public. Search them at <a href="https://crt.sh/">crt.sh</a>.</td></tr>
<tr><td><b>DNS</b></td><td>Mail providers (MX), DNS hosts (NS), SaaS services verified in TXT records, email security posture (SPF, DMARC), and which CAs may issue certificates (CAA).</td></tr>
<tr><td><b>Registration data (RDAP)</b></td><td>Creation and expiry dates, registrar and name servers. Since 28 January 2025, RDAP has replaced WHOIS as the definitive source for generic top-level domains (<a href="${ICANN}">ICANN</a>).</td></tr>
<tr><td><b>Internet scan databases</b></td><td>Shodan and Censys scan the whole internet continuously, so anyone can look up what your IPs expose without sending you a single packet.</td></tr>
<tr><td><b>Code and documents</b></td><td>Public repositories with leaked keys, job ads naming your software stack, metadata in published files.</td></tr>
<tr><td><b>People</b></td><td>Staff names and roles from professional networks give phishing targets and the company's email format (<a href="${ATT('T1589')}">ATT&amp;CK T1589</a>).</td></tr>
</tbody></table></div><p class="mini">For web applications, OWASP's <a href="${WSTG}">Web Security Testing Guide</a> lists information gathering as the first testing step.</p>`},
{t:'custom',panel:true,render:reconBox,test:reconTest}]},
{id:'nmap',title:'Nmap in depth',nav:'Nmap',cols:true,blocks:[
{t:'steps',title:'The phases of one Nmap run',steps:[
{m:'Target enumeration',d:'Expands names, ranges and CIDR blocks such as 10.20.30.0/24 into a list of addresses.'},
{m:'Host discovery',tag:'-sn stops here',d:'Finds which addresses are up. On the local network Nmap uses ARP, which is fast and reliable; elsewhere it sends ICMP echo, TCP SYN to 443, TCP ACK to 80 and ICMP timestamp probes. <code>-Pn</code> skips this and treats every address as up.'},
{m:'Reverse DNS',d:'Looks up names for live hosts, which often reveal their role (db01, cam-lobby). <code>-n</code> skips it.'},
{m:'Port scanning',tag:'-sS -sT -sU -p',d:'Probes ports with the chosen technique. The default is the 1,000 most common TCP ports, ranked from Nmap\'s nmap-services frequency data; <code>-p-</code> scans all 65,535.'},
{m:'Version detection',tag:'-sV',d:'Talks to each open port with probes from the nmap-service-probes database and matches the answers to name the software and version.'},
{m:'OS detection',tag:'-O',d:'Sends a set of unusual TCP, UDP and ICMP probes and compares the replies with thousands of known fingerprints.'},
{m:'Script scanning',tag:'-sC --script',d:'Runs Nmap Scripting Engine (NSE) scripts written in Lua: page titles, certificates, SMB signing, and much more. -sC runs the "default" category, which is chosen to be safe and useful.'},
{m:'Output',tag:'-oA',d:'Prints results, and with -oA saves normal, XML and grepable files for reports and other tools.'}],
src:`Adapted from <a href="${NB('nmap-phases')}">The Phases of an Nmap Scan</a>.`},
{t:'html',h:`<h3>Port states</h3><div class="tablebox"><table class="stack"><tbody>
<tr><td class="mono">open</td><td>An application accepts connections or packets.</td></tr><tr><td class="mono">closed</td><td>Reachable, nothing listening.</td></tr><tr><td class="mono">filtered</td><td>A firewall or filter blocks the probes; Nmap cannot tell more.</td></tr><tr><td class="mono">unfiltered</td><td>Reachable, open or closed unknown (ACK scan only).</td></tr><tr><td class="mono">open|filtered</td><td>No answer, where an open port might also stay silent (UDP, FIN, NULL, Xmas).</td></tr></tbody></table></div>
<h3>Speed and noise</h3><p>Timing templates run from <code>-T0</code> (paranoid, one probe every 5 minutes) to <code>-T5</code> (insane). <code>-T3</code> is the default; <code>-T4</code> is usual on fast, reliable networks (<a href="${NB('performance-timing-templates')}">timing templates</a>).</p><p>UDP scans are slow because many systems rate-limit ICMP "port unreachable" messages; Linux allows about one per second by default. Scan the top 20 or so UDP ports rather than all of them.</p>
<h3>What defenders see</h3><p>A SYN scan of 1,000 ports is 1,000 connection attempts from one address in seconds. Firewalls, intrusion detection systems and EDR flag that pattern easily, which is exactly why defenders should alert on it inside their networks.</p>`}]},
{id:'surface',title:'Your attack surface',nav:'Surface',blocks:[
{t:'html',h:`<p>Attack surface management means doing recon on yourself, continuously: every domain, certificate, IP and exposed service you have, compared with the inventory you think you have. CISA's <a href="https://www.cisa.gov/cyber-hygiene-services">Cyber Hygiene vulnerability scanning</a> does this for free for US public and critical infrastructure organizations.</p>`},
{t:'sort',title:'Fix now, fix soon, or fine?',intro:'Findings from an external scan and a certificate log search of shop.test.',itemLabel:'Finding',options:['Fix now','Fix soon','Fine as is'],items:[
['RDP (3389) open to the internet on a Windows server',0,'Internet-exposed RDP is one of the most common ransomware entry points. Close it and require a VPN or gateway with phishing-resistant MFA.'],
['SMB file sharing (445) answering on a public IP address',0,'SMB should never face the internet; it has a long history of wormable bugs.'],
['Apache Tomcat manager on 8080, reachable from the internet, version from 2022',0,'An admin interface plus an old version. Restrict it to admins and patch.'],
['staging.shop.test found in certificate logs, running an old CMS',1,'Forgotten hosts go unpatched. Take it down or bring it into the patch process, and add it to the inventory.'],
['An office printer answers SNMPv1 with community string "public" on the office network',1,'It leaks device details and sometimes allows configuration changes. Disable SNMPv1 or set a secret community, and keep printers off user networks.'],
['SMTP (25) open on the mail server',2,'Receiving mail is its job. Keep it patched and monitored.'],
['SSH on a bastion host, key-only login, allowed only from the admin network',2,'Exposed by design and well restricted.']]}]},
{id:'lab',title:'Lab: map the lab network',nav:'Lab',blocks:[
{t:'terminal',prompt:'pentest@kali:~$',start:'help',cmds:CMDS,fallback,intro:`<p>You are a tester with written permission for 10.20.30.0/24. Start with host discovery, then dig into each host. Output follows real Nmap 7.993 formatting; the network itself is simulated, so nothing leaves your browser.</p>`,
chips:['help','cat scope.txt','nmap -sn 10.20.30.0/24','sudo nmap 10.20.30.10','sudo nmap -sV web01','sudo nmap -p- web01','sudo nmap -sC -sV 10.20.30.30','sudo nmap -sU --top-ports 20 -sV printer','sudo nmap -O app02','sudo nmap --open 10.20.30.0/24'],
testCmds:['sudo nmap -sV -p 22,23,80 10.20.30.40','nmap -A db01','sudo nmap -p 22 10.20.30.20','sudo nmap -sU -p 161 --script snmp-sysdescr 10.20.30.25','nmap 10.20.30.99','nmap 8.8.8.8','nmap -sX web01'],expectErr:['nmap 8.8.8.8','nmap -sX web01']},
{t:'custom',render:()=>{},test:()=>{const f=[];const r=c=>(nmapRun(c)||{}).o||'';
  if(!/7 hosts up/.test(r('nmap -sn 10.20.30.0/24')))f.push('lab: host discovery should find 7 hosts');
  if(/60123/.test(r('sudo nmap web01'))||!/60123\/tcp open/.test(r('sudo nmap -p- web01')))f.push('lab: 60123 should only show with -p-');
  if(!/Not shown: 996 closed tcp ports/.test(r('sudo nmap web01')))f.push('lab: web01 default not-shown count wrong');
  if(!/Apache Tomcat 9\.0\.65/.test(r('sudo nmap -sV web01')))f.push('lab: Tomcat version missing');
  if(!/22\/tcp\s+filtered/.test(r('sudo nmap db01')))f.push('lab: db01 22 should be filtered');
  if(!/Not shown: 995 filtered tcp ports \(no-response\)/.test(r('sudo nmap app02')))f.push('lab: Windows host should show filtered default');
  if(!/161\/udp\s+open\s+snmp\s+SNMPv1 server; public/.test(r('sudo nmap -sU --top-ports 20 -sV printer')))f.push('lab: SNMP public missing');
  if(!/NetBIOS_Domain_Name: LAB/.test(r('sudo nmap -sC -sV 10.20.30.30')))f.push('lab: rdp-ntlm-info missing');
  if(!/Windows Server 2022/.test(r('sudo nmap -O app02')))f.push('lab: OS detection missing');
  if(!/23\/tcp\s+open\s+telnet/.test(r('sudo nmap cam-lobby')))f.push('lab: telnet missing');
  if(!/Out of scope/.test((nmapRun('nmap 8.8.8.8')||{}).e||''))f.push('lab: out-of-scope not refused');
  return f}},
{t:'check',title:'Your scan findings',intro:'Use the terminal; every answer comes from a scan.',qs:[
{q:'How many hosts are up on 10.20.30.0/24?',ph:'number',ans:['7'],ok:'Correct. On the local network Nmap uses ARP for discovery, which even host firewalls cannot hide.',hint:'nmap -sn 10.20.30.0/24'},
{q:'Which host offers telnet?',ph:'IP address',ans:['10.20.30.40'],ok:'Correct: the lobby camera. Telnet sends passwords in clear text, and IoT devices with telnet are a favourite target of botnets such as Mirai.',hint:'sudo nmap --open 10.20.30.0/24 and look for 23/tcp.'},
{q:'Which Apache Tomcat version runs on web01 port 8080?',ph:'version',ans:['9.0.65'],ok:'Correct. Version detection turns a port number into something you can check against CVE databases (module 10).',hint:'sudo nmap -sV web01'},
{q:'Which port did the full scan find on web01 that the default scan missed?',ph:'port',ans:['60123'],ok:'Correct. An Elasticsearch API on a high port, outside the top 1,000. Services on unusual ports are often forgotten and unauthenticated.',hint:'Compare sudo nmap web01 with sudo nmap -p- web01.'},
{q:'What state does Nmap report for SSH (22) on db01?',ph:'state',mode:'ci',ans:['filtered'],ok:'Correct. A host firewall drops the probes, so Nmap cannot tell if SSH is running. Every other port answered "closed", which is what makes 22 stand out.',hint:'sudo nmap db01'},
{q:'Which SNMP community string does the printer accept?',ph:'string',mode:'ci',ans:['public'],ok:'Correct. "public" is the factory default, and with SNMPv1 it travels in clear text.',hint:'sudo nmap -sU --top-ports 20 -sV printer'},
{q:'What Windows domain name does app02 reveal through RDP?',ph:'name',mode:'ci',ans:['LAB','lab.test'],ok:'Correct. The rdp-ntlm-info script reads it before any login. Useful to an attacker planning password spraying, and harmless-looking enough that it is rarely hidden.',hint:'sudo nmap -sC -sV 10.20.30.30'},
{q:'Which operating system does Nmap detect on app02?',ph:'OS',mode:'ci',ans:['microsoft windows server 2022','windows server 2022','windows 2022'],ok:'Correct. The RDP product version 10.0.20348 agrees: that build number belongs to Windows Server 2022.',hint:'sudo nmap -O app02'}]}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Nmap and NSE',w:'The standard network scanner, first released in 1997, with a Lua scripting engine of hundreds of scripts.',h:'It combines host discovery, many port scan techniques, version and OS fingerprinting, and scripts in one run, as in the phases above.',c:['nmap -sn 10.20.30.0/24','sudo nmap -sC -sV -oA web01 10.20.30.10','sudo nmap -p- --min-rate 1000 10.20.30.10','nmap --script "vuln and safe" -p 443 10.20.30.10','nmap --script-help http-title'],r:'Read the PORT, STATE, SERVICE, VERSION columns, then script output lines starting with |. Save with -oA so you can compare scans over time with ndiff.',sec:'Map your own network regularly and compare results to find new, unexpected services.',src:[['https://nmap.org/book/man.html','Nmap reference guide'],['https://nmap.org/nsedoc/','NSE script documentation']]},
{n:'masscan',w:'An asynchronous scanner built to sweep very large address ranges fast.',h:'It sends SYN packets from its own TCP stack without waiting for replies, which lets it cover huge ranges, but gives far less detail than Nmap.',c:['sudo masscan -p80,443 10.0.0.0/8 --rate 10000','sudo masscan -p1-65535 10.20.30.0/24 --rate 1000 -oL out.txt'],r:'One line per open port found. Feed the hosts into Nmap for versions and scripts.',sec:'Find stray services across large internal ranges. Keep the rate low on networks you do not fully control: it can overwhelm firewalls.',src:[['https://github.com/robertdavidgraham/masscan','masscan']]},
{n:'OWASP Amass',w:'An OWASP project for mapping an organization\'s external attack surface, especially subdomains.',h:'It gathers names from many passive sources (certificate logs, DNS datasets, search engines) and can actively resolve and brute-force names.',c:['amass enum -passive -d shop.test','amass enum -d shop.test -o subdomains.txt'],r:'A list of discovered names. Resolve them, then check which ones answer on web ports.',sec:'Find forgotten subdomains before attackers do, including ones vulnerable to takeover.',src:[['https://owasp.org/www-project-amass/','OWASP Amass']]},
{n:'Shodan and Censys',w:'Search engines over continuous internet-wide scans.',h:'They scan the IPv4 space and record banners, certificates and protocols, so you can search by organization, certificate name, product or port.',c:['shodan host 198.51.100.7','Shodan search: ssl.cert.subject.cn:shop.test','Shodan search: port:3389 org:"Shop Test Ltd"'],r:'Each result shows IP, open ports, banners, certificate details and when it was seen. Data can be days old.',sec:'Check what the internet already knows about your IP ranges, and set up alerts for new exposures.',src:[['https://help.shodan.io/','Shodan help center'],['https://docs.censys.com/','Censys documentation']]},
{n:'crt.sh and Certificate Transparency',w:'A free search engine over public Certificate Transparency logs, run by Sectigo.',h:'Search by domain with a % wildcard to list every certificate issued for its names, including expired ones.',c:['https://crt.sh/?q=%25.shop.test','curl -s "https://crt.sh/?q=%25.shop.test&output=json" | jq -r ".[].name_value" | sort -u'],r:'Each row is one certificate: issuer, validity dates and names. A sudden certificate for a name you do not recognise can mean a phishing site or a shadow IT project.',sec:'Monitor for certificates issued for your domains that you did not request.',src:[['https://crt.sh/','crt.sh'],[RFC(6962),'RFC 6962']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'In a SYN scan, the target answers SYN/ACK. What does Nmap report, and what does it send next?',o:['closed; nothing','open; a RST to tear down the half-open connection','filtered; another SYN','open; an ACK to finish the handshake'],a:1,e:'That is why SYN scanning is called half-open.',s:NB('synscan')},
{q:'A port is reported as filtered. What does that mean?',o:['Nothing is listening','Something blocked the probe or the answer, so Nmap cannot tell','The service requires a password','The port is open but slow'],a:1,e:'No response, or an ICMP unreachable error, leads to filtered.',s:NB('synscan')},
{q:'A UDP probe gets no answer, even after retries. What state results?',o:['closed','open','open|filtered','unfiltered'],a:2,e:'An open UDP service may ignore an unexpected packet, and a firewall may drop it. Silence cannot tell them apart.',s:NB('scan-methods-udp-scan')},
{q:'How many ports does a default Nmap TCP scan check?',o:['All 65,535','The 1,000 most common','Only 1 to 1024','The 100 most common'],a:1,e:'Use -p- to scan every port, as the lab showed with port 60123.',s:NB('man-port-specification')},
{q:'What is an ACK scan (-sA) for?',o:['Finding open ports quickly','Mapping firewall rules: which ports are filtered and which are not','Detecting the OS','Bypassing authentication'],a:1,e:'It reports unfiltered or filtered, never open.',s:NB('scan-methods-ack-scan')},
{q:'Why are Certificate Transparency logs valuable for recon?',o:['They contain private keys','They list host names from every public certificate, including forgotten ones','They show passwords','They are only for browsers'],a:1,e:'All publicly trusted certificates are logged, so their names are public.',s:RFC(6962)},
{q:'Since January 2025, what is the definitive source of registration data for generic top-level domains like .com?',o:['WHOIS','RDAP','DNS SOA records','Certificate logs'],a:1,e:'ICANN sunset WHOIS for gTLDs on 28 January 2025.',s:ICANN},
{q:'Before scanning a client\'s network, what do you need first?',o:['A fast connection','Written authorization with a defined scope and window','A VPN','The client\'s passwords'],a:1,e:'Scope, window, allowed methods and emergency contacts, in writing.',s:SP115}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[NB('nmap-phases'),'Nmap book','The phases of an Nmap scan'],[NB('synscan'),'Nmap book','TCP SYN scan'],[NB('scan-methods-connect-scan'),'Nmap book','TCP connect scan'],[NB('scan-methods-udp-scan'),'Nmap book','UDP scan'],[NB('scan-methods-null-fin-xmas-scan'),'Nmap book','FIN, NULL and Xmas scans'],[NB('scan-methods-ack-scan'),'Nmap book','ACK scan'],[NB('performance-timing-templates'),'Nmap book','Timing templates'],[NB('man-port-specification'),'Nmap book','Port specification'],[NB('legal-issues'),'Nmap book','Legal issues'],[NB('man-examples'),'Nmap book','Examples, including scanme.nmap.org permission'],['https://nmap.org/changelog','Nmap changelog','version 7.993, October 2026'],
[SP115,'NIST SP 800-115','Technical Guide to Information Security Testing and Assessment'],[ATT('T1595'),'MITRE ATT&CK T1595','Active Scanning'],[ATT('T1596'),'MITRE ATT&CK T1596','Search Open Technical Databases'],[ATT('T1589'),'MITRE ATT&CK T1589','Gather Victim Identity Information'],
[ICANN,'ICANN','RDAP replaces WHOIS for gTLDs (January 2025)'],[RFC(9083),'RFC 9083','RDAP JSON responses'],[RFC(6962),'RFC 6962','Certificate Transparency'],[DOHDOC,'Google Public DNS','JSON API used by the live tool'],['https://crt.sh/','crt.sh'],[WSTG,'OWASP WSTG','Information gathering'],['https://www.cisa.gov/cyber-hygiene-services','CISA Cyber Hygiene services'],
['https://www.justice.gov/jm/jm-9-48000-computer-fraud','US Department of Justice','Computer Fraud and Abuse Act guidance'],['https://www.legislation.gov.uk/ukpga/1990/18/contents','UK Computer Misuse Act 1990']
]}]}
]});
}
