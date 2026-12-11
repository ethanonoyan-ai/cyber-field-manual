/* Module 11: Network defense (firewalls, VPNs and segmentation)
   The firewall sandbox and the lab run a small nftables evaluator written for this course.
   It understands a subset of real nft syntax (see nftParse) with the same first-match semantics:
   rules run top to bottom, the first rule with a verdict that matches decides, the chain policy handles the rest. */
{
const {esc,h,$,$$}=CFM;
const NFTQ='https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes';
const NFTMAN='https://www.netfilter.org/projects/nftables/manpage.html';
const SP41='https://csrc.nist.gov/pubs/sp/800/41/r1/final';
const SP207='https://csrc.nist.gov/pubs/sp/800/207/final';
const SP77='https://csrc.nist.gov/pubs/sp/800/77/r1/final';
const ZTMM='https://www.cisa.gov/zero-trust-maturity-model';
const EDGE='https://www.cisa.gov/resources-tools/resources/guidance-and-strategies-protect-network-edge-devices';
const BOD2602='https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices';
const WGP='https://www.wireguard.com/protocol/';
const WGQ='https://www.wireguard.com/quickstart/';
const WGPDF='https://www.wireguard.com/papers/wireguard.pdf';
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const RFC=n=>`https://www.rfc-editor.org/rfc/rfc${n}`;
const NMAPACK='https://nmap.org/book/scan-methods-ack-scan.html';
const NMAPSTATES='https://nmap.org/book/man-port-scanning-basics.html';
const MSFW='https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule';

/* ---------- a small nftables evaluator ---------- */
const SVC={ssh:22,http:80,https:443,domain:53,smtp:25,'ms-wbt-server':3389,mysql:3306,postgresql:5432,ntp:123,submission:587,imaps:993,ldap:389,ldaps:636,kerberos:88,'microsoft-ds':445,telnet:23,ftp:21};
const ip2n=s=>{const p=String(s).split('.');if(p.length!==4||p.some(x=>!/^\d{1,3}$/.test(x)||+x>255))return null;return p.reduce((a,x)=>a*256+(+x),0)};
const validCidr=c=>{const[a,b,...r]=String(c).split('/');return !r.length&&ip2n(a)!==null&&(b===undefined||(/^\d+$/.test(b)&&+b<=32))};
const inCidr=(ip,c)=>{if(!validCidr(c))return false;const[a,b]=String(c).split('/');const n=ip2n(a),x=ip2n(ip),m=b===undefined?32:+b;if(x===null)return false;const d=2**(32-m);return Math.floor(x/d)===Math.floor(n/d)};
const portValid=x=>/^\d+-\d+$/.test(x)||(/^\d+$/.test(x)&&+x<=65535)||x in SVC;
const portMatch=(list,port)=>list.some(x=>{if(/^\d+-\d+$/.test(x)){const[a,b]=x.split('-').map(Number);return port>=a&&port<=b}return(/^\d+$/.test(x)?+x:SVC[x])===port});
function tok(line){const t=[];let i=0;
  while(i<line.length){const c=line[i];if(/\s/.test(c)){i++;continue}
    if(c==='{'){const j=line.indexOf('}',i);if(j<0)throw new Error('a set opened with { is never closed');t.push({set:line.slice(i+1,j).split(',').map(s=>s.trim()).filter(Boolean)});i=j+1;continue}
    if(c==='"'){const j=line.indexOf('"',i+1);if(j<0)throw new Error('a quoted string is never closed');t.push({str:line.slice(i+1,j)});i=j+1;continue}
    let j=i;while(j<line.length&&!/[\s{"]/.test(line[j]))j++;t.push(line.slice(i,j));i=j}
  return t}
const vals=v=>v&&v.set?v.set:v&&v.str!==undefined?[v.str]:typeof v==='string'?v.split(',').filter(Boolean):[];
function parseRule(line,n,handle){
  const t=tok(line),rule={n,handle,text:line,m:[],verdict:null,log:null,comment:''};let i=0;
  const need=w=>{if(i>=t.length)throw new Error(`"${w}" needs a value after it`);return t[i++]};
  const neg=()=>{if(t[i]==='!='){i++;return true}return false};
  while(i<t.length){const w=t[i++];
    if(typeof w!=='string')throw new Error('a set or quoted string is in an unexpected place');
    if(w==='counter')continue;
    if(w==='comment'){const s=need(w);rule.comment=s.str!==undefined?s.str:String(s);continue}
    if(w==='log'){rule.log='';if(t[i]==='prefix'){i++;const s=need('prefix');rule.log=s.str!==undefined?s.str:String(s)}continue}
    if(w==='accept'||w==='drop'){rule.verdict=w;if(i<t.length&&t[i]!=='comment')throw new Error(`only a comment may follow ${w}`);continue}
    if(w==='reject'){rule.verdict='reject';while(i<t.length&&t[i]!=='comment')i++;continue}
    if(/^(iif|iifname|oif|oifname)$/.test(w)){const ng=neg(),v=vals(need(w)),k=w[0]==='i'?'iif':'oif';rule.m.push(p=>ng!==v.includes(p[k]));continue}
    if(w==='ip'){const f=need(w);
      if(f==='saddr'||f==='daddr'){const ng=neg(),v=vals(need('ip '+f));v.forEach(c=>{if(!validCidr(c))throw new Error(`"${c}" is not an IPv4 address or prefix`)});rule.m.push(p=>ng!==v.some(c=>inCidr(p[f],c)));continue}
      if(f==='protocol'){const ng=neg(),v=vals(need('ip protocol'));rule.m.push(p=>ng!==v.includes(p.proto));continue}
      throw new Error(`"ip ${f}" is not supported in this lab (use saddr, daddr or protocol)`)}
    if(w==='tcp'||w==='udp'||w==='th'){const f=need(w);if(f!=='dport'&&f!=='sport')throw new Error(`"${w} ${f}": use dport or sport`);
      const ng=neg(),v=vals(need(w+' '+f));v.forEach(x=>{if(!portValid(x))throw new Error(`"${x}" is not a port number (0 to 65535) or a known service name`)});
      rule.m.push(p=>(w==='th'?(p.proto==='tcp'||p.proto==='udp'):p.proto===w)&&(ng!==portMatch(v,p[f])));continue}
    if(w==='meta'){const f=need(w);if(f!=='l4proto')throw new Error(`"meta ${f}" is not supported in this lab`);const ng=neg(),v=vals(need('meta l4proto'));rule.m.push(p=>ng!==v.includes(p.proto));continue}
    if(w==='icmp'){const f=need(w);if(f!=='type')throw new Error('write it as: icmp type echo-request');const v=vals(need('icmp type'));rule.m.push(p=>p.proto==='icmp'&&v.includes(p.icmp));continue}
    if(w==='ct'){const f=need(w);if(f!=='state')throw new Error(`"ct ${f}" is not supported in this lab (use ct state)`);const ng=neg(),v=vals(need('ct state'));
      v.forEach(x=>{if(!/^(new|established|related|invalid|untracked)$/.test(x))throw new Error(`unknown ct state "${x}" (new, established, related, invalid, untracked)`)});rule.m.push(p=>ng!==v.includes(p.ct||'new'));continue}
    throw new Error(`nft would not understand "${w}". This lab supports ip saddr/daddr, tcp/udp dport/sport, ct state, iifname/oifname, icmp type, meta l4proto, counter, log, comment, accept, drop and reject`)}
  if(!rule.m.length&&!rule.verdict&&rule.log===null)throw new Error('empty rule');
  return rule}
function nftParse(text){const r={chains:{},byHook:{},errors:[]};let cur=null;
  String(text).split('\n').forEach((raw,li)=>{const n=li+1;let line=raw,handle=null;
    const hm=/#\s*handle\s+(\d+)\s*$/.exec(line);if(hm){handle=+hm[1];line=line.slice(0,hm.index)}
    line=line.replace(/(^|\s)#.*$/,'').trim();
    if(!line||line==='}'||/^table\s/.test(line))return;
    let m;
    if((m=/^chain\s+([\w-]+)\s*\{$/.exec(line))){cur={name:m[1],hook:null,policy:'accept',rules:[]};r.chains[m[1]]=cur;return}
    if(/^type\s/.test(line)){if(!cur){r.errors.push(`line ${n}: "type" must be inside a chain`);return}
      const hk=/hook\s+(\w+)/.exec(line),pl=/policy\s+(\w+)/.exec(line);if(hk)cur.hook=hk[1];
      if(pl){if(pl[1]!=='accept'&&pl[1]!=='drop')r.errors.push(`line ${n}: policy must be accept or drop`);else cur.policy=pl[1]}return}
    if(!cur){r.errors.push(`line ${n}: rule outside a chain. Put rules inside chain input { ... }`);return}
    try{cur.rules.push(parseRule(line,n,handle))}catch(e){r.errors.push(`line ${n}: ${e.message}`)}});
  Object.values(r.chains).forEach(c=>{if(c.hook)r.byHook[c.hook]=c});
  return r}
function nftEval(rs,p){const c=rs.byHook[p.hook||'input'],logs=[];
  if(!c)return{verdict:'accept',rule:null,why:`no chain on the ${p.hook||'input'} hook, so nothing is filtered`,logs};
  for(const r of c.rules)if(r.m.every(f=>f(p))){if(r.log!==null)logs.push(r.log);if(r.verdict)return{verdict:r.verdict,rule:r,logs}}
  return{verdict:c.policy,rule:null,why:'chain policy',logs}}
CFM.nft={parse:nftParse,evaluate:nftEval,inCidr};
const pdesc=p=>p.proto==='icmp'?`icmp ${p.icmp} ${p.saddr} → ${p.daddr}`:`${p.proto} ${p.saddr}:${p.sport} → ${p.daddr}:${p.dport}`;

/* ---------- hero: firewall sandbox for web01 ---------- */
const WEB='192.0.2.10';
const HP=[
['HTTPS from a customer',{iif:'eth0',saddr:'203.0.113.7',sport:51514,daddr:WEB,proto:'tcp',dport:443,ct:'new'},'allow','This is the job of a web server.'],
['HTTP from a customer',{iif:'eth0',saddr:'198.51.100.23',sport:49200,daddr:WEB,proto:'tcp',dport:80,ct:'new'},'allow','Port 80 only answers with a redirect to HTTPS, but it must be reachable to do that.'],
['SSH from the admin network',{iif:'eth0',saddr:'10.20.0.15',sport:50022,daddr:WEB,proto:'tcp',dport:22,ct:'new'},'allow','Admins manage web01 from 10.20.0.0/24 only.'],
['SSH from the internet',{iif:'eth0',saddr:'203.0.113.50',sport:40112,daddr:WEB,proto:'tcp',dport:22,ct:'new'},'block','SSH open to the world draws constant password guessing and exposes you to every future SSH flaw, such as regreSSHion in module 10.'],
['MySQL from the internet',{iif:'eth0',saddr:'198.51.100.99',sport:52001,daddr:WEB,proto:'tcp',dport:3306,ct:'new'},'block','The database is for the app on this machine only. Exposed databases are a classic source of data leaks.'],
['DNS answer to web01\'s own lookup',{iif:'eth0',saddr:'192.0.2.53',sport:53,daddr:WEB,proto:'udp',dport:41000,ct:'established'},'allow','A reply to a query web01 sent. A stateful rule (ct state established) lets replies in without opening any port.'],
['Ping from a monitoring service',{iif:'eth0',saddr:'198.51.100.4',daddr:WEB,proto:'icmp',icmp:'echo-request',ct:'new'},'allow','Ping helps troubleshooting. Blocking every kind of ICMP also breaks path MTU discovery.'],
['App to its database over loopback',{iif:'lo',saddr:'127.0.0.1',sport:43000,daddr:'127.0.0.1',proto:'tcp',dport:5432,ct:'new'},'allow','Programs on the same machine talk over the loopback interface lo. Blocking it breaks the app.'],
['Malformed packet that conntrack marks invalid',{iif:'eth0',saddr:'203.0.113.9',sport:61000,daddr:WEB,proto:'tcp',dport:443,ct:'invalid'},'block','Packets that fit no valid connection are scans, evasion tricks or junk. Drop them before any accept rule sees them.'],
['DNS query to web01 from the internet',{iif:'eth0',saddr:'203.0.113.66',sport:53000,daddr:WEB,proto:'udp',dport:53,ct:'new'},'block','web01 is not a DNS server. Open DNS resolvers get abused to amplify DDoS attacks.']];
const STARTER=`table inet filter {
  chain input {
    type filter hook input priority filter; policy accept;
    tcp dport 443 accept
    tcp dport 22 accept
    udp dport 53 drop
  }
}`;
const SOLUTION=`table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state invalid drop
    ct state established,related accept
    iifname "lo" accept
    tcp dport { 80, 443 } accept
    ip saddr 10.20.0.0/24 tcp dport 22 accept
    icmp type echo-request accept
  }
}`;
const grade=text=>{const rs=nftParse(text);const rows=HP.map(([l,p,want,why])=>{const r=nftEval(rs,{...p,hook:'input'});const got=r.verdict==='accept'?'allow':'block';return{l,p,want,why,r,ok:got===want}});return{rs,rows,n:rows.filter(x=>x.ok).length}};
function sandbox(box){
  box.className='panel';
  box.innerHTML=`<h3>Firewall sandbox: protect web01</h3><p class="mini" style="margin:0 0 8px">web01 (${WEB}) is a public web server. Edit its real <a href="${NFTQ}">nftables</a> input chain until all ten test packets get the right verdict. Rules run top to bottom; the first matching rule with a verdict wins, and the policy decides everything else.</p>
<textarea class="mono rsx" rows="11" spellcheck="false" aria-label="nftables ruleset for web01"></textarea>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin:8px 0"><button type="button" class="go run">Send the 10 packets</button><button type="button" class="rst">Start over</button><button type="button" class="sol">Show a solution</button></div>
<div class="res" aria-live="polite"></div>`;
  const ta=$('.rsx',box),res=$('.res',box);ta.value=STARTER;
  const run=()=>{const g=grade(ta.value);
    res.innerHTML=(g.rs.errors.length?`<p class="no">${g.rs.errors.map(esc).join('<br>')}</p>`:'')+
    `<p class="fb ${g.n===HP.length?'ok':''}" style="margin:0 0 6px">${g.n} of ${HP.length} packets handled correctly.${g.n===HP.length?' The server is reachable for what it is for, and closed to everything else.':''}</p>`+
    g.rows.map((x,i)=>`<div style="border-top:1px solid var(--line);padding:6px 0"><b>${x.ok?'<span class="ok">✓</span>':'<span class="no">✗</span>'} ${i+1}. ${esc(x.l)}</b> <span class="mini mono" style="overflow-wrap:anywhere">${esc(pdesc(x.p))}${x.p.ct!=='new'?' ('+x.p.ct+')':''}</span><div class="mini">Should be <b>${x.want==='allow'?'allowed':'blocked'}</b>. Got <b>${esc(x.r.verdict)}</b> from ${x.r.rule?`line ${x.r.rule.n}: <code>${esc(x.r.rule.text)}</code>`:esc(x.r.why)}.${x.ok?'':' '+esc(x.why)}</div></div>`).join('');
    return g};
  $('.run',box).onclick=run;$('.rst',box).onclick=()=>{ta.value=STARTER;res.innerHTML=''};$('.sol',box).onclick=()=>{ta.value=SOLUTION;run()};
  box._run=run;box._ta=ta;
}
const sandboxTest=box=>{const f=[];
  const s=grade(SOLUTION);if(s.rs.errors.length)f.push('sandbox: solution has parse errors: '+s.rs.errors.join('; '));if(s.n!==HP.length)f.push(`sandbox: solution scores ${s.n}/${HP.length}: `+s.rows.filter(x=>!x.ok).map(x=>x.l).join(', '));
  const st=grade(STARTER);if(st.rs.errors.length)f.push('sandbox: starter has parse errors');if(st.n>7)f.push('sandbox: starter should fail several packets');
  const bad=nftParse('table inet t {\n chain input {\n  type filter hook input priority filter; policy drop;\n  tcp dport 99999 accept\n  frobnicate accept\n  ip saddr 10.0.0.300 accept\n }\n}');if(bad.errors.length!==3)f.push('nft parser: expected 3 errors, got '+bad.errors.length);
  const sh=nftParse('table inet t {\n chain input {\n  type filter hook input priority filter; policy drop;\n  tcp dport != 22 accept\n  ip saddr { 10.0.0.0/8, 192.168.0.0/16 } tcp dport 20-25 log prefix "ssh: " accept\n }\n}');
  if(sh.errors.length)f.push('nft parser: valid syntax rejected: '+sh.errors.join('; '));
  if(nftEval(sh,{iif:'eth0',saddr:'10.9.9.9',sport:1,daddr:WEB,proto:'tcp',dport:22}).verdict!=='accept')f.push('nft: range or set match failed');
  if(nftEval(sh,{iif:'eth0',saddr:'8.8.8.8',sport:1,daddr:WEB,proto:'tcp',dport:22}).verdict!=='drop')f.push('nft: != or policy failed');
  if(nftEval(sh,{iif:'eth0',saddr:'8.8.8.8',sport:1,daddr:WEB,proto:'udp',dport:80}).verdict!=='drop')f.push('nft: tcp match should not match udp');
  if(!inCidr('10.1.5.7','10.1.0.0/16')||inCidr('10.2.0.1','10.1.0.0/16')||!inCidr('203.0.113.80','0.0.0.0/0'))f.push('nft: inCidr wrong');
  box._ta.value=SOLUTION;$('.run',box).click();if(!/10 of 10/.test(box.textContent))f.push('sandbox: UI did not show 10 of 10 for the solution');
  $('.rst',box).click();if(box._ta.value!==STARTER)f.push('sandbox: start over did not restore the starter');return f};

/* ---------- WireGuard: AllowedIPs is a routing table ---------- */
const wgPeers=full=>[['office gateway',full?['0.0.0.0/0']:['10.1.0.0/16','10.66.0.0/24']],['test lab gateway',['10.1.5.0/24']]];
function wgRoute(ip,full){let best=null;for(const[peer,list]of wgPeers(full))for(const c of list)if(inCidr(ip,c)){const len=+c.split('/')[1];if(!best||len>best.len)best={peer,cidr:c,len}}return best}
const wgCfg=full=>`[Interface]
# your laptop
Address = 10.66.0.2/32
PrivateKey = (never leaves this laptop)

[Peer]
# office gateway
PublicKey = (office gateway public key)
Endpoint = vpn.shop.test:51820
AllowedIPs = ${wgPeers(full)[0][1].join(', ')}

[Peer]
# test lab gateway
PublicKey = (lab gateway public key)
Endpoint = lab.shop.test:51820
AllowedIPs = 10.1.5.0/24`;
function wgBox(box){
  box.innerHTML=`<h3>Where does this packet go?</h3><p class="mini" style="margin:0 0 8px">In WireGuard, each peer's AllowedIPs is a routing table: an outgoing packet goes to the peer with the most specific matching prefix, encrypted to that peer's public key. Incoming packets from a peer are dropped unless their source address is in that peer's AllowedIPs.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px"><button type="button" class="toggle tun on" data-f="0" style="min-width:0;padding:4px 10px">Split tunnel</button><button type="button" class="toggle tun" data-f="1" style="min-width:0;padding:4px 10px">Full tunnel</button></div>
<pre class="mono detail cfg" style="margin:0 0 8px;white-space:pre-wrap"></pre>
<div style="display:flex;gap:6px;flex-wrap:wrap"><input type="text" class="dip mono" value="10.1.2.10" aria-label="Destination IP address" spellcheck="false" style="flex:1;min-width:150px"><button type="button" class="go wgo">Route it</button></div>
<div class="chips" style="margin-top:6px">${['10.1.2.10','10.1.5.7','10.66.0.1','203.0.113.80'].map(x=>`<button type="button" class="wq" data-ip="${x}">${x}</button>`).join('')}</div>
<p class="fb wout" aria-live="polite"></p>`;
  let full=false;
  const draw=()=>{$('.cfg',box).textContent=wgCfg(full);$$('.tun',box).forEach(b=>b.classList.toggle('on',(b.dataset.f==='1')===full))};
  const go=()=>{const ip=$('.dip',box).value.trim(),o=$('.wout',box);
    if(ip2n(ip)===null){o.className='fb wout no';o.textContent='Type an IPv4 address such as 10.1.2.10.';return}
    const r=wgRoute(ip,full);o.className='fb wout';
    o.innerHTML=r?`<b>Into the tunnel to the ${esc(r.peer)}</b>, because ${esc(ip)} is inside ${esc(r.cidr)}${r.len>0&&r.peer==='test lab gateway'?' (a /24 is more specific than the office\'s /16, so the lab wins)':''}${r.len===0?'. Full tunnel: every destination goes through the office, which can then filter and log your traffic.':'.'}`:`<b>Not into the tunnel.</b> ${esc(ip)} matches no AllowedIPs, so it leaves through your normal internet connection, unprotected by the VPN. That is a split tunnel.`};
  box.addEventListener('click',e=>{const t=e.target.closest('.tun');if(t){full=t.dataset.f==='1';draw();go()}const q=e.target.closest('.wq');if(q){$('.dip',box).value=q.dataset.ip;go()}});
  $('.wgo',box).onclick=go;$('.dip',box).addEventListener('keydown',e=>{if(e.key==='Enter')go()});draw();go();
  box._go=(ip,f)=>{full=!!f;draw();$('.dip',box).value=ip;go();return $('.wout',box).textContent};
}
const wgTest=box=>{const f=[];
  const c=(ip,fl,re,m)=>{const t=box._go(ip,fl);if(!re.test(t))f.push(`wireguard: ${m} (got "${t.slice(0,80)}")`)};
  c('10.1.2.10',0,/office gateway/,'10.1.2.10 should go to the office');c('10.1.5.7',0,/test lab gateway/,'10.1.5.7 should go to the lab (longest prefix)');
  c('203.0.113.80',0,/Not into the tunnel/,'internet traffic should bypass a split tunnel');c('203.0.113.80',1,/office gateway/,'full tunnel should send everything to the office');
  c('10.1.5.7',1,/test lab gateway/,'the lab /24 still beats 0.0.0.0/0');c('10.1.999.1',0,/Type an IPv4/,'bad IP not rejected');
  box._go('10.1.2.10',0);return f};

/* ---------- lab: review the edge firewall fw01 ---------- */
const FW=`table inet fw01 { # handle 1
	chain forward { # handle 2
		type filter hook forward priority filter; policy drop;
		ct state established,related accept # handle 4
		ct state invalid drop # handle 5
		iifname "wan" ip daddr 10.1.1.20 tcp dport { 80, 443 } accept # handle 8
		iifname "wan" ip daddr 10.1.1.25 tcp dport 25 accept # handle 9
		iifname "wan" tcp dport 3389 accept comment "vendor support, temporary (2024)" # handle 12
		iifname "wan" ip saddr 198.51.100.77 drop comment "block scanner, ticket 4411" # handle 14
		iifname "mgmt" ip saddr 10.1.9.5 tcp dport { 22, 3389 } accept # handle 16
		iifname "lan" ip daddr 10.1.2.10 tcp dport 445 accept # handle 18
		iifname "lan" accept comment "users can reach anything" # handle 20
		iifname "dmz" ip saddr 10.1.1.20 ip daddr 10.1.4.5 tcp dport 5432 accept # handle 22
		iifname "dmz" ip saddr 10.1.1.25 oifname "wan" tcp dport 25 accept # handle 23
	}
}`;
const FWRS=nftParse(FW);
const IFS=[['dmz','10.1.1.0/24'],['srv','10.1.2.0/24'],['lan','10.1.3.0/24'],['data','10.1.4.0/24'],['mgmt','10.1.9.0/24']];
const ifOf=ip=>(IFS.find(([,c])=>inCidr(ip,c))||['wan'])[0];
const pkt=(s,sp,d,proto,dp)=>({hook:'forward',iif:ifOf(s),oif:ifOf(d),saddr:s,sport:sp,daddr:d,proto,dport:dp,ct:'new'});
const RDP=[['203.0.113.140',2],['198.51.100.212',3],['203.0.113.19',1],['198.51.100.36',2],['203.0.113.201',1],['198.51.100.150',2],['203.0.113.88',1],['198.51.100.9',2],['203.0.113.141',1]];
const FLOWS=(()=>{const L=[];let t=8*3600+3,port=50100;const add=(s,d,proto,dp,gap)=>{t+=gap||37;L.push([t,s,port++,d,proto,dp])};
  add('10.1.3.31','10.1.2.10','tcp',445);add('203.0.113.7','10.1.1.20','tcp',443);add('198.51.100.77','10.1.1.20','tcp',443,95);add('198.51.100.77','10.1.1.20','tcp',8080,1);add('198.51.100.77','10.1.1.20','tcp',22,1);add('198.51.100.77','10.1.1.25','tcp',25,1);
  add('10.1.1.20','10.1.4.5','tcp',5432);add('10.1.1.25','192.0.2.200','tcp',25);add('10.1.3.44','203.0.113.80','tcp',443);
  RDP.forEach(([ip,n],k)=>{for(let i=0;i<n;i++)add(ip,'10.1.2.40','tcp',3389,k?14:300)});
  add('10.1.9.5','10.1.2.40','tcp',3389,600);add('10.1.1.20','203.0.113.99','tcp',4444,900);add('10.1.3.17','203.0.113.250','tcp',4444,1300);add('10.1.3.17','10.1.4.5','tcp',5432,25);add('10.1.3.17','10.1.4.5','tcp',22,2);add('10.1.3.17','10.1.2.10','tcp',445,3);add('10.1.3.52','203.0.113.80','tcp',443,40);
  const hhmmss=s=>[s/3600|0,(s/60|0)%60,s%60].map(x=>String(x).padStart(2,'0')).join(':');
  return L.map(([tt,s,sp,d,proto,dp])=>{const p=pkt(s,sp,d,proto,dp),r=nftEval(FWRS,p);return`2026-12-09T${hhmmss(tt)}Z NEW ${proto} ${s}:${sp} -> ${d}:${dp} in=${p.iif} out=${p.oif} ${r.verdict.toUpperCase()} ${r.rule?'handle '+r.rule.handle:'policy'}`})})();
const stripHandles=s=>s.replace(/\s*# handle \d+/g,'');
const CMDS={
help:{o:`Lab: fw01 is shop.test's edge firewall. It routes between the internet (wan) and five internal networks.
Review its rules and yesterday's connection log, then answer the questions.

  ip -br addr             interfaces and networks
  nft list ruleset        the firewall rules
  nft -a list ruleset     the rules with handles (IDs)
  cat flows.log           yesterday's new connections
  grep TEXT flows.log     only lines containing TEXT
  trace SRC DST tcp PORT  which rule decides`},
'ip -br addr':{o:`lo      UNKNOWN  127.0.0.1/8
wan     UP       192.0.2.1/24
dmz     UP       10.1.1.1/24     web01 10.1.1.20, mail01 10.1.1.25
srv     UP       10.1.2.1/24     files 10.1.2.10, legacy app 10.1.2.40
lan     UP       10.1.3.1/24     staff laptops
data    UP       10.1.4.1/24     database 10.1.4.5
mgmt    UP       10.1.9.1/24     jump host 10.1.9.5`,x:'Real `ip -br addr` prints only the first three columns. The notes on the right are from the network diagram.'},
'nft list ruleset':{o:stripHandles(FW)},
'nft -a list ruleset':{o:FW,x:'A handle is a rule\'s permanent ID. You use it to delete or insert next to a rule: nft delete rule inet fw01 forward handle 12'},
'cat flows.log':{o:FLOWS.join('\n')}
};
function fallback(c){let m;
  if((m=/^grep (?:-i )?["']?(.+?)["']? flows\.log$/.exec(c))){const q=m[1].toLowerCase();const r=FLOWS.filter(l=>l.toLowerCase().includes(q));return r.length?{o:r.join('\n'),x:`${r.length} line${r.length>1?'s':''} matched.`}:{x:'No lines matched.'}}
  if((m=/^trace (\S+) (\S+) (tcp|udp) (\d+)$/.exec(c))){const[,s,d,proto,dp]=m;if(ip2n(s)===null||ip2n(d)===null)return{e:'trace: SRC and DST must be IPv4 addresses, e.g. trace 203.0.113.5 10.1.2.40 tcp 3389'};
    const p=pkt(s,40000,d,proto,+dp),r=nftEval(FWRS,p);
    return{o:`new ${proto} ${s} -> ${d}:${dp}  (in=${p.iif} out=${p.oif})\n${r.rule?`matched handle ${r.rule.handle}: ${r.rule.text}`:'no rule matched: chain policy'}\nverdict: ${r.verdict.toUpperCase()}`}}
  if(/^trace/.test(c))return{e:'usage: trace SRC DST tcp PORT   (example: trace 198.51.100.77 10.1.1.20 tcp 443)'};
  if(/^nft /.test(c))return{e:'This lab supports: nft list ruleset, nft -a list ruleset'};
  if(/^cat /.test(c))return{e:'cat: only flows.log is in this lab'};
  return null}
const labTest=()=>{const f=[];
  const hd=(s,d,dp)=>{const r=nftEval(FWRS,pkt(s,40000,d,'tcp',dp));return r.rule?r.rule.handle:'policy'};
  if(FWRS.errors.length)f.push('lab ruleset has parse errors: '+FWRS.errors.join('; '));
  if(hd('203.0.113.140','10.1.2.40',3389)!==12)f.push('lab: internet RDP should hit handle 12');
  if(hd('198.51.100.77','10.1.1.20',443)!==8)f.push('lab: scanner to 443 should hit handle 8');
  if(hd('10.1.3.17','203.0.113.250',4444)!==20||hd('10.1.3.17','10.1.4.5',5432)!==20)f.push('lab: user traffic should hit handle 20');
  if(hd('10.1.1.20','203.0.113.99',4444)!=='policy')f.push('lab: DMZ egress should fall to policy');
  if(FLOWS.filter(l=>/handle 14/.test(l)).some(l=>{const m=/ (\S+):\d+ -> (\S+):(\d+) /.exec(l);return !m||m[1]!=='198.51.100.77'}))f.push('lab: handle 14 should only see the scanner');
  if(!FLOWS.some(l=>/198\.51\.100\.77:\d+ -> 10\.1\.1\.20:443 .*ACCEPT handle 8/.test(l)))f.push('lab: scanner should get through on 443');
  const ips=new Set(FLOWS.filter(l=>/:3389 in=wan/.test(l)).map(l=>l.split(' ')[3].split(':')[0]));if(ips.size!==9)f.push('lab: expected 9 internet RDP sources, got '+ips.size);
  if(!FLOWS.some(l=>/10\.1\.3\.17:\d+ -> 203\.0\.113\.250:4444 .*ACCEPT handle 20/.test(l)))f.push('lab: the 4444 beacon line is missing');
  return f};

/* ---------- zones diagram ---------- */
const zone=(x,y,w,name,net,col)=>`<rect x="${x}" y="${y}" width="${w}" height="54" rx="8" fill="var(--panel)" stroke="${col||'var(--ink)'}" stroke-width="2"/><text x="${x+w/2}" y="${y+23}" text-anchor="middle" font-weight="700">${name}</text><text x="${x+w/2}" y="${y+43}" text-anchor="middle" style="fill:var(--muted)" font-size="12">${net}</text>`;
const ln=(x1,y1,x2,y2)=>`<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="var(--ink)" stroke-width="2"/>`;
const ZONES=`<div class="fig"><svg viewBox="0 0 360 380" role="img" aria-label="Network zones around the fw01 firewall: internet above; DMZ, users, servers, data and management networks around it. Every flow between zones crosses the firewall.">
${ln(180,40,180,160)}${ln(81,126,150,160)}${ln(279,126,210,160)}${ln(81,240,150,200)}${ln(279,240,210,200)}${ln(180,320,180,200)}
<rect x="105" y="4" width="150" height="36" rx="8" fill="var(--soft)" stroke="var(--ink)" stroke-width="2"/><text x="180" y="27" text-anchor="middle" font-weight="700">Internet</text>
${zone(6,72,150,'DMZ','10.1.1.0/24')}${zone(204,72,150,'Users','10.1.3.0/24')}
<rect x="110" y="160" width="140" height="40" rx="8" fill="var(--panel)" stroke="var(--red)" stroke-width="3"/><text x="180" y="185" text-anchor="middle" font-weight="700">fw01</text>
${zone(6,240,150,'Servers','10.1.2.0/24')}${zone(204,240,150,'Data','10.1.4.0/24')}${zone(105,320,150,'Management','10.1.9.0/24','var(--ip)')}
</svg></div>`;

CFM.register({id:11,title:'Network defense',
intro:`<p class="lead">A firewall decides which packets may pass. A VPN carries traffic safely across networks you do not trust. Segmentation limits how far an intruder can move once inside.</p><p>Start by writing a real nftables ruleset for a web server and testing it against ten packets. Then learn how stateful filtering, zones, zero trust and WireGuard work, and review a company's edge firewall the way an auditor would.</p>`,
hero:{t:'custom',render:sandbox,test:sandboxTest},
sections:[
{id:'kinds',title:'Kinds of firewalls',nav:'Firewalls',blocks:[
{t:'html',h:`<p>Every firewall compares traffic with an ordered list of rules. They differ in how much of the traffic they can see. NIST's firewall guide, <a href="${SP41}">SP 800-41 Rev. 1</a>, still describes these families; its core advice is a <b>default-deny</b> policy: block everything, then allow only what is needed.</p>
<div class="tablebox"><table class="stack"><thead><tr><th>Type</th><th>Decides using</th><th>Examples</th><th>Blind spot</th></tr></thead><tbody>
<tr><td><b>Stateless packet filter</b></td><td>Each packet's addresses, protocol and ports, alone</td><td>Router access lists, AWS network ACLs</td><td>Replies must be allowed by wide rules, which attackers abuse</td></tr>
<tr><td><b>Stateful firewall</b></td><td>The same, plus a table of connections it has seen</td><td>Linux nftables, Windows Defender Firewall, AWS security groups</td><td>Anything allowed on an open port, such as an attack inside HTTPS</td></tr>
<tr><td><b>Application-aware (next-generation)</b></td><td>The application and user behind a flow, often with TLS inspection and intrusion prevention</td><td>Enterprise firewall appliances, OPNsense with plugins</td><td>Encrypted traffic it cannot inspect; complexity, and the appliance itself becomes a target</td></tr>
<tr><td><b>Web application firewall</b></td><td>The content of HTTP requests</td><td>ModSecurity or Coraza with the OWASP Core Rule Set</td><td>Only HTTP, and it can be bypassed. Fix the code too (module 9)</td></tr>
<tr><td><b>Host firewall</b></td><td>Traffic to and from one machine</td><td>nftables on a server, Windows Defender Firewall on a laptop</td><td>Must be managed on every machine; malware with admin rights can change it</td></tr>
</tbody></table></div>
<h3>Rules of thumb</h3><ul><li><b>Order matters.</b> The first matching rule wins, so a broad accept above a narrow drop silently disables the drop. Auditors call that a <b>shadowed</b> rule.</li><li><b>Filter outbound too.</b> Most firewalls are strict inbound and wide open outbound, so malware can call home on any port. Egress filtering is in NIST's guide for exactly this reason.</li><li><b>Do not block all ICMP.</b> Path MTU discovery depends on "packet too big" messages (<a href="${RFC(1191)}">RFC 1191</a>; for IPv6, <a href="${RFC(4890)}">RFC 4890</a> lists which ICMPv6 types must pass).</li><li><b>Every temporary rule needs an owner and an expiry date.</b> "Temporary" openings are a common way in, as you will see in the lab.</li></ul>`}]},
{id:'state',title:'Stateful filtering',nav:'State',cols:true,blocks:[
{t:'steps',title:'One HTTPS connection through a stateful firewall',steps:[
{m:'SYN arrives',tag:'new',d:'A customer\'s laptop sends a TCP SYN to web01 port 443. The connection tracker (conntrack in Linux) has no entry for it, so the state is <b>new</b>. The rules run, and <code>tcp dport { 80, 443 } accept</code> lets it in. Conntrack records the connection: both addresses, both ports, protocol.'},
{m:'SYN-ACK goes back',tag:'established',d:'web01\'s reply matches the recorded connection in reverse. Once traffic has been seen in both directions, the state is <b>established</b>, and <code>ct state established,related accept</code> passes it with no port-specific rule.'},
{m:'Data flows',tag:'established',d:'Every later packet of this connection matches the entry, so it is accepted by the first rule, which is also why that rule usually goes at the top: it is fast.'},
{m:'An ICMP error about the connection',tag:'related',d:'If a router on the path sends "fragmentation needed" for this connection, conntrack links it to the entry and marks it <b>related</b>, so it is allowed too.'},
{m:'A packet that fits nothing',tag:'invalid',d:'Malformed packets, or TCP packets far outside the connection\'s sequence window, are marked <b>invalid</b>. Drop them early.'},
{m:'FIN or timeout',d:'When the connection closes or goes idle long enough, conntrack forgets it. A late packet would be judged as new again.'}],
src:`Connection states from the <a href="${NFTMAN}">nft manual</a> (ct state) and the <a href="${NFTQ}">nftables quick reference</a>.`},
{t:'html',h:`<h3>Why stateless rules are risky</h3><p>A stateless filter cannot tell a reply from a new connection. To let web01 receive DNS answers, it needs a rule such as "allow UDP from source port 53 to any port". An attacker can then send anything to any UDP port, simply by using source port 53. Nmap has an option for exactly this (<code>--source-port</code>).</p><p>A stateful firewall only lets in replies to connections that were actually started from inside, so no such hole is needed.</p>
<h3>What a firewall cannot do</h3><ul><li>It cannot see an attack inside an allowed connection, such as SQL injection over HTTPS (module 9).</li><li>It does not help against stolen credentials used on an allowed service (module 8).</li><li>It is itself software with vulnerabilities. Firewalls and VPN gateways are among the most exploited products in CISA's KEV catalog (module 10).</li></ul>`}]},
{id:'zones',title:'Segmentation and zero trust',nav:'Segmentation',cols:true,blocks:[
{t:'html',h:`${ZONES}<p>Segmentation splits a network into zones with a firewall between them, so a break-in in one zone does not hand over the rest. The public-facing servers sit in a <b>DMZ</b>; staff laptops, servers, the database and the admin network each get their own zone, and every flow between zones needs an explicit rule.</p>`},
{t:'html',h:`<h3>Why it matters</h3><p>After the first foothold, attackers move sideways (<a href="${ATT('T1021')}">ATT&amp;CK T1021, Remote Services</a>) using RDP, SMB and SSH to reach the systems they really want. On a flat network, one phished laptop can reach the database directly.</p>
<h3>Zero trust</h3><p><a href="${SP207}">NIST SP 800-207</a> defines zero trust: no implicit trust based on network location. Each request to a resource is authenticated and authorized, based on the user, the device's health and policy, by a policy decision point, and enforced as close to the resource as possible. Being "inside the network" proves nothing.</p><p>CISA's <a href="${ZTMM}">Zero Trust Maturity Model</a> (version 2.0) tracks progress in five pillars: identity, devices, networks, applications and workloads, and data. Microsegmentation, down to individual workloads, is the network pillar's advanced stage.</p>`},
{t:'sort',title:'Which flows should a segmented network allow?',intro:'Think about which zone needs what, and nothing more.',itemLabel:'Flow',options:['Allow','Block'],items:[
['Web server in the DMZ to the database, PostgreSQL port 5432',0,'The app needs its data. Allow exactly this source, destination and port.'],
['Staff laptop to the database, port 5432',1,'Users reach data through the application, not directly. This is the path a phished laptop would take.'],
['Jump host in the management zone to servers, SSH port 22',0,'Admin access goes through one hardened, monitored host with phishing-resistant MFA.'],
['Staff laptop to a server, RDP port 3389',1,'Remote desktop from every laptop is a lateral movement highway. Admins use the jump host.'],
['Staff laptops to the domain controller, Kerberos port 88',0,'Sign-in needs it. Domain controllers must be reachable, and well watched.'],
['Network printer to the internet, any port',1,'Printers and other devices rarely need the internet. Unneeded outbound access is how infected devices call home.'],
['DMZ web server to the internet, port 4444',1,'4444 is the default listening port of Metasploit\'s handler. A server starting connections out to the internet is a red flag.']]}]},
{id:'vpn',title:'VPNs and remote access',nav:'VPNs',cols:true,blocks:[
{t:'html',h:`<p>A VPN builds an encrypted tunnel across an untrusted network. <b>Site-to-site</b> VPNs join two offices; <b>remote access</b> VPNs connect a laptop to the company network.</p>
<div class="tablebox"><table class="stack"><thead><tr><th>Kind</th><th>How it works</th></tr></thead><tbody>
<tr><td><b>IPsec</b></td><td>IKEv2 (<a href="${RFC(7296)}">RFC 7296</a>) authenticates both ends and agrees keys; ESP (<a href="${RFC(4303)}">RFC 4303</a>) encrypts the packets. The long-standing standard for site-to-site links. NIST's guide: <a href="${SP77}">SP 800-77 Rev. 1</a>.</td></tr>
<tr><td><b>TLS ("SSL") VPN</b></td><td>Runs over HTTPS port 443 through a web portal on the gateway, so it works almost anywhere. The portal is a large, internet-facing web application, often reachable before login.</td></tr>
<tr><td><b>WireGuard</b></td><td>A deliberately small protocol with one fixed set of modern algorithms (Curve25519, ChaCha20-Poly1305, BLAKE2s) in the Noise IK handshake, over UDP. No algorithm negotiation means no downgrade attacks, and it stays silent to packets from unknown keys.</td></tr>
</tbody></table></div>
<h3>The gateway is the target</h3><p>VPN gateways sit on the internet, accept connections before anyone logs in, and usually cannot run endpoint security software. Remote access gateways from major vendors fill the KEV catalog (<a href="${ATT('T1133')}">ATT&amp;CK T1133, External Remote Services</a>). CISA and partner agencies' <a href="${EDGE}">edge device guidance</a> asks for an inventory, fast patching, phishing-resistant MFA for admins, management interfaces off the internet, and logs kept off the device. <a href="${BOD2602}">BOD 26-02</a> (February 5, 2026) orders federal agencies to inventory end-of-support edge devices within 3 months, remove them within 12 to 18 months, and run a lifecycle process within 24 months.</p>
<p>Zero trust access products (ZTNA) replace the network-wide tunnel with per-application access checked on every request, following the same NIST SP 800-207 principles.</p>`},
{t:'custom',panel:true,render:wgBox,test:wgTest}]},
{id:'lab',title:'Lab: audit the edge firewall',nav:'Lab',blocks:[
{t:'terminal',prompt:'audit@fw01:~$',start:'help',cmds:CMDS,fallback,intro:`<p>fw01 has grown for years. Nobody remembers why some rules exist. Read the ruleset and yesterday's connection log, and use <code>trace</code> to test what a rule really does.</p>`,
chips:['help','ip -br addr','nft -a list ruleset','cat flows.log','grep 3389 flows.log','grep 4444 flows.log','trace 198.51.100.77 10.1.1.20 tcp 443','trace 10.1.3.17 10.1.4.5 tcp 5432'],testCmds:['nft list ruleset','grep 198.51.100.77 flows.log','trace 203.0.113.5 10.1.2.40 tcp 3389','trace 10.1.1.20 203.0.113.99 tcp 4444','trace 10.1.9.5 10.1.2.40 tcp 22','trace nope 10.1.1.1 tcp 1'],expectErr:['trace nope 10.1.1.1 tcp 1']},
{t:'custom',render:()=>{},test:labTest},
{t:'check',title:'Your audit findings',intro:'Every answer is in the ruleset, the log, or a trace.',qs:[
{q:'Which rule handle lets anyone on the internet open RDP to internal servers?',ph:'handle number',ans:['12'],ok:'Correct. Handle 12 has no destination limit: RDP from the whole internet to every internal host, labelled "temporary" since 2024. Delete it and give the vendor access through the jump host or a supervised remote session.',hint:'Look for dport 3389 with iifname "wan".'},
{q:'How many different internet addresses tried RDP yesterday?',ph:'number',ans:['9'],ok:'Correct: nine sources within minutes, a typical password-guessing sweep. Exposed RDP is one of the most common ransomware entry points.',hint:'grep 3389 flows.log, then count the distinct source addresses with in=wan.'},
{q:'The rule meant to block the scanner 198.51.100.77 never stops anything that would otherwise get in. Which handle is it?',ph:'handle number',ans:['14'],ok:'Correct. Handle 14 is shadowed: the scanner\'s connections to 443 and 25 are accepted earlier by handles 8 and 9, and the ports it does drop would have hit the drop policy anyway. To work, it must sit above handle 8.',hint:'grep 198.51.100.77 flows.log and see which handles decided its connections.'},
{q:'Which internal host connected to 203.0.113.250 on port 4444?',ph:'IP address',ans:['10.1.3.17'],ok:'Correct. A staff laptop calling out to port 4444 (Metasploit\'s default handler port, ATT&CK T1571 Non-Standard Port) looks like malware checking in.',hint:'grep 4444 flows.log'},
{q:'Which rule handle allowed that connection?',ph:'handle number',ans:['20'],ok:'Correct. "Users can reach anything" means no egress filtering. Compare web01: its attempt to reach port 4444 was dropped by the policy, because the DMZ only has narrow outbound rules.',hint:'The end of the log line names the handle.'},
{q:'Can a staff laptop open a connection straight to the database on port 5432? (yes or no)',mode:'ci',ans:['yes'],ok:'Correct, and it should not. 10.1.3.17 did exactly that minutes after the beacon. Replace handle 20 with specific rules: web proxy, DNS, file server, domain controllers, and nothing to the data zone.',hint:'trace 10.1.3.17 10.1.4.5 tcp 5432'}]}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'nft (nftables)',w:'The command-line tool for Linux\'s packet filtering framework, which replaced iptables as the default in most distributions.',h:'Rules live in tables and chains attached to kernel hooks (input, forward, output). Each rule is a list of matches and a verdict; sets and maps let one rule cover many addresses or ports.',c:['sudo nft list ruleset','sudo nft -a list chain inet filter input','sudo nft add rule inet filter input ip saddr 10.20.0.0/24 tcp dport 22 accept','sudo nft delete rule inet filter input handle 12','sudo nft -c -f /etc/nftables.conf'],r:'-a shows each rule\'s handle. -c checks a file without loading it, so a typo cannot lock you out of a remote server. Add "counter" to a rule to see how many packets hit it.',sec:'Write host and gateway firewalls, review rules for shadowing and overly broad accepts, and log what gets dropped.',src:[['https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes','nftables quick reference'],[NFTMAN,'nft manual']]},
{n:'Windows Defender Firewall (PowerShell)',w:'The host firewall built into Windows, managed with the NetSecurity PowerShell module or Group Policy.',h:'It applies a profile (Domain, Private or Public) based on the network you are on. Each profile has default inbound and outbound actions, then allow and block rules by program, port and remote address.',c:['Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction','Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | Format-Table DisplayName, Profile','New-NetFirewallRule -DisplayName "RDP from admin net" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.20.0.0/24 -Action Allow','Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True'],r:'Block rules beat allow rules in Windows Firewall, unlike first-match nftables. Rules for the Public profile matter most on laptops.',sec:'Stop lateral movement on laptops: block inbound SMB and RDP from other workstations, allow it only from admin hosts.',src:[['https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules','Microsoft: Windows Firewall rules and precedence'],[MSFW,'Microsoft: New-NetFirewallRule']]},
{n:'wg and wg-quick (WireGuard)',w:'The tools for creating keys and bringing up WireGuard tunnels.',h:'wg-quick reads a config file like the one in the VPN section, creates the interface and adds routes for each peer\'s AllowedIPs. wg shows live peer status.',c:['wg genkey | tee private.key | wg pubkey > public.key','sudo wg-quick up wg0','sudo wg show','sudo wg-quick down wg0'],r:'wg show lists each peer with its endpoint, allowed IPs, latest handshake and bytes transferred. A handshake older than about two minutes on a busy tunnel means traffic is not flowing.',sec:'Build small, auditable tunnels for admin access and site links. Protect private keys like passwords.',src:[[WGQ,'WireGuard quick start'],[WGP,'WireGuard protocol']]},
{n:'nmap (testing a firewall from outside)',w:'The network scanner from module 3, used here to check what a firewall really lets through.',h:'A normal scan shows which ports answer. An ACK scan sends lone ACK packets: a stateful firewall drops them, a stateless one often passes them, which maps the rule set rather than the services.',c:['nmap -Pn -p 22,80,443,3306,3389 web01.shop.test','nmap -sA -p 22,443 web01.shop.test','sudo nmap -sU -p 53,123,161 web01.shop.test','nmap -Pn -g 53 -p 1-1024 web01.shop.test'],r:'open: a service answered. closed: reachable, nothing listening. filtered: no answer, a firewall dropped it. In an ACK scan, unfiltered means packets got through.',sec:'Verify every change from the outside: the ruleset says what you meant, the scan shows what you did. Only scan systems you are authorized to test.',src:[[NMAPSTATES,'Nmap: port states'],[NMAPACK,'Nmap: ACK scan']]},
{n:'ss (what is listening)',w:'Linux\'s socket statistics tool, the modern replacement for netstat.',h:'It lists listening ports and connections with the owning process, straight from the kernel.',c:['sudo ss -tulpn','ss -tn state established','Get-NetTCPConnection -State Listen   (Windows equivalent)'],r:'A service listening on 0.0.0.0 or [::] accepts connections on every interface; 127.0.0.1 means local only. Every listening port should be one you expect.',sec:'Closing a port at the service is stronger than filtering it. Use ss to find services that should not be running at all.',src:[['https://man7.org/linux/man-pages/man8/ss.8.html','ss(8) manual']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'What does a default-deny firewall policy mean?',o:['Block everything, then allow only what is needed','Allow everything, then block known bad traffic','Deny all outbound traffic only','Ask the user each time'],a:0,e:'NIST SP 800-41 recommends it: anything you did not plan for is blocked.',s:SP41},
{q:'How does a stateful firewall let replies in without opening ports?',o:['It allows all high ports','It tracks connections and accepts packets that belong to one started from inside','It trusts source port 53 and 80','It decrypts the traffic'],a:1,e:'The connection table matches replies to the original connection: ct state established.',s:NFTMAN},
{q:'In an nftables chain, an accept rule for 10.0.0.0/8 sits above a drop rule for 10.1.3.17. What happens to traffic from 10.1.3.17?',o:['It is dropped, because the drop is more specific','It is accepted: the first matching rule wins and the drop never fires','Both rules apply','nft refuses to load the ruleset'],a:1,e:'First match wins. The drop rule is shadowed; it must move above the broader accept.',s:NFTQ},
{q:'Why should you not block all ICMP?',o:['ICMP carries web traffic','Path MTU discovery needs "packet too big" messages, and ICMPv6 is essential for IPv6 itself','Firewalls cannot block ICMP','It is required by TLS'],a:1,e:'Allow the ICMP types the network needs. RFC 4890 lists them for IPv6.',s:RFC(4890)},
{q:'In WireGuard, what does a peer\'s AllowedIPs control?',o:['Which users may log in','Both which destinations are routed to that peer and which source addresses are accepted from it','Only the DNS server','The cipher suite'],a:1,e:'WireGuard calls this cryptokey routing: the most specific prefix picks the peer.',s:WGP},
{q:'What is the core idea of zero trust (NIST SP 800-207)?',o:['Trust nobody outside the firewall','No implicit trust based on network location: every request is authenticated and authorized','Remove all firewalls','Use only VPNs'],a:1,e:'Being on the internal network grants nothing by itself.',s:SP207},
{q:'Why are VPN gateways such frequent targets?',o:['They hold no data','They are internet-facing, reachable before login, sit at the network edge and rarely run endpoint security','They use weak encryption by design','They are always old'],a:1,e:'That is why CISA\'s edge device guidance and BOD 26-02 focus on inventory, patching and retiring unsupported devices.',s:EDGE},
{q:'In the lab, what single control would most likely have stopped the laptop\'s call to port 4444?',o:['A WAF','Egress filtering: only allowing staff laptops out through specific services such as the web proxy','Longer passwords','Disabling ICMP'],a:1,e:'Handle 20 let users reach anything. Narrow outbound rules turn malware check-ins into dropped, logged connections.',s:SP41}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[SP41,'NIST SP 800-41 Rev. 1','Guidelines on Firewalls and Firewall Policy'],[SP207,'NIST SP 800-207','Zero Trust Architecture'],[SP77,'NIST SP 800-77 Rev. 1','Guide to IPsec VPNs'],[ZTMM,'CISA Zero Trust Maturity Model'],
[EDGE,'CISA and partners','Guidance and strategies to protect network edge devices'],[BOD2602,'CISA BOD 26-02','Mitigating risk from end-of-support edge devices'],
[NFTQ,'nftables wiki','Quick reference: nftables in 10 minutes'],[NFTMAN,'nft(8) manual'],[MSFW,'Microsoft Learn','New-NetFirewallRule'],['https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules','Microsoft Learn','Windows Firewall rules'],
[WGP,'WireGuard','Protocol and cryptography'],[WGPDF,'WireGuard whitepaper'],[WGQ,'WireGuard quick start'],
[RFC(7296),'RFC 7296','IKEv2'],[RFC(4303),'RFC 4303','IP Encapsulating Security Payload (ESP)'],[RFC(1191),'RFC 1191','Path MTU discovery'],[RFC(4890),'RFC 4890','Recommendations for filtering ICMPv6'],
[ATT('T1021'),'MITRE ATT&CK T1021','Remote Services'],[ATT('T1133'),'MITRE ATT&CK T1133','External Remote Services'],[ATT('T1571'),'MITRE ATT&CK T1571','Non-Standard Port'],
[NMAPSTATES,'Nmap reference guide','Port scanning basics'],[NMAPACK,'Nmap network scanning','TCP ACK scan'],['https://man7.org/linux/man-pages/man8/ss.8.html','ss(8) manual']
]}]}
]});
}
