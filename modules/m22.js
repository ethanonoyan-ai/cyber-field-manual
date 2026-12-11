/* Module 22: Active Directory, from the defender's side
   How Kerberos and the directory work, the AD DS tier model and Enterprise Access Model, attack-path remediation,
   common weaknesses with their fixes and detections, and a read-only PowerShell audit.
   No attack tooling or step-by-step attack instructions: weaknesses are described by what they expose and how to close them.
   Sources checked December 2026: Microsoft Learn (AD DS tier model; enterprise access model; Protected Users;
   RC4 detection and CVE-2026-20833 enforcement, July 2026; krbtgt reset; Defender for Identity event list),
   MITRE ATT&CK v19, BloodHound CE docs, PingCastle (Netwrix). The domain corp.example and its accounts are fictional. */
{
const {esc,h,$,$$}=CFM;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const TIER='https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model';
const EAM='https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model';
const PU='https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group';
const RC4='https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos';
const KB='https://support.microsoft.com/help/5073381';
const KRB='https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password';
const MDIEV='https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection';
const MDI='https://learn.microsoft.com/en-us/defender-for-identity/what-is';
const GETU='https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser';
const BH='https://bloodhound.specterops.io/get-started/introduction';
const PC='https://github.com/netwrix/pingcastle';
const GMSA='https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview';

/* ---------- hero: Kerberos ---------- */
const KS=[
 {f:0,t:1,m:'AS-REQ',s:'"I am a.khan." Pre-authentication data: a timestamp encrypted with a key derived from a.khan\'s password.',ev:'',d:'The password itself never crosses the network. If an account has pre-authentication turned off, anyone can ask for its reply and guess the password offline (<a href="'+ATT('T1558/004')+'">AS-REP roasting</a>): keep pre-auth on for every account.'},
 {f:1,t:0,m:'AS-REP',s:'A ticket-granting ticket (TGT), encrypted with the krbtgt account\'s key, plus a session key for the client.',ev:'4768',d:'Every TGT in the domain is protected by krbtgt\'s key. Anyone who steals it can forge TGTs for any user (<a href="'+ATT('T1558/001')+'">Golden Ticket</a>). Microsoft says to <a href="'+KRB+'">reset the krbtgt password twice</a>, at least 10 hours apart, after a compromise and periodically.'},
 {f:0,t:1,m:'TGS-REQ',s:'"Here is my TGT. I need a ticket for cifs/FS-01.corp.example."',ev:'',d:'Any authenticated user can request a service ticket for any service principal name (SPN). That is by design.'},
 {f:1,t:0,m:'TGS-REP',s:'A service ticket encrypted with the key of the account that runs the service.',ev:'4769',d:'If that account has a short, human-chosen password, the ticket can be guessed offline (<a href="'+ATT('T1558/003')+'">Kerberoasting</a>). Use group managed service accounts with long random passwords, and AES: since the July 2026 updates, domain controllers <a href="'+KB+'">enforce AES by default</a> for accounts without an explicit setting.'},
 {f:0,t:2,m:'AP-REQ',s:'The client presents the service ticket to FS-01, which decrypts it with its own key and reads the user\'s groups from it.',ev:'4624',d:'FS-01 logs a network logon (type 3) with the Kerberos package. The domain controller is not contacted again for this session.'}];
const NODES=[['WS-114','a.khan\'s PC',70],['DC-01','Domain controller (KDC)',280],['FS-01','File server',490]];
function hero(box){box.className='panel';
  box.innerHTML=`<h3>Follow one Kerberos logon</h3><p class="mini" style="margin:0 0 8px">a.khan opens a file share. Five messages, two event IDs worth watching, and the defensive point at each step.</p>
<svg class="ksv" viewBox="0 0 560 170" style="width:100%;height:auto" role="img" aria-label="Kerberos messages between a workstation, a domain controller and a file server"></svg>
<div class="row" style="margin:6px 0"><button type="button" class="go kn">Next message</button><button type="button" class="kr">Start over</button></div>
<div class="kt" aria-live="polite" style="min-height:7em"></div>`;
  let k=0;
  const draw=()=>{const st=KS[k-1];
    const node=([n,s,x])=>`<rect x="${x-70}" y="20" width="140" height="48" rx="8" fill="var(--soft)" stroke="var(--line)"/><text x="${x}" y="40" text-anchor="middle" style="font:700 14px Inter,sans-serif;stroke:var(--soft)">${n}</text><text x="${x}" y="58" text-anchor="middle" style="font:11px Inter,sans-serif;fill:var(--muted);stroke:var(--soft)">${esc(s)}</text>`;
    let arr='';if(st){const x1=NODES[st.f][2],x2=NODES[st.t][2],dir=x2>x1?1:-1,y=st.t===2||st.f===2?140:100;
      arr=`<path d="M${x1} 68 V${y} H${x2-dir*6} V74" fill="none" stroke="var(--red)" stroke-width="3" marker-end="url(#ka)"/><text x="${(x1+x2)/2}" y="${y-8}" text-anchor="middle" style="font:700 13px 'JetBrains Mono',monospace;fill:var(--red)">${st.m}</text>`}
    $('.ksv',box).innerHTML=`<defs><marker id="ka" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="var(--red)"/></marker></defs>${NODES.map(node).join('')}${arr}`;
    $('.kt',box).innerHTML=st?`<p style="margin:4px 0"><b>${k}. ${st.m}</b>: ${esc(st.s)}</p><p style="margin:4px 0">${st.d}</p>${st.ev?`<p class="mini" style="margin:4px 0">Logged as event <b>${st.ev}</b>${st.ev==='4769'?'; the Ticket Encryption Type field shows 0x17 for RC4.':st.ev==='4768'?' on the domain controller.':' on FS-01.'}</p>`:''}`:'<p class="mini">Press Next message to start.</p>';
    $('.kn',box).disabled=k>=KS.length};
  $('.kn',box).onclick=()=>{k=Math.min(KS.length,k+1);draw()};$('.kr',box).onclick=()=>{k=0;draw()};draw();box._k=()=>k}
const heroTest=box=>{const f=[];$('.kr',box).click();for(let i=0;i<KS.length;i++)$('.kn',box).click();if(box._k()!==5||!$('.kn',box).disabled)f.push('kerberos: should stop after 5 messages');
  if(!/4624/.test($('.kt',box).textContent))f.push('kerberos: last step should mention 4624');if(!$('.ksv path[marker-end]',box))f.push('kerberos: arrow missing');$('.kr',box).click();return f};

/* ---------- attack path remediation ---------- */
const GN={u:['j.lee','Phished user',60,40],du:['Domain Users','Group',60,150],hd:['Helpdesk','Group',60,260],ws:['WS-207','Shared PC',250,95],sql:['SQL-01','Server',250,205],it:['IT-Admins','Group',250,300],ak:['admin.k','Domain Admin',440,40],bk:['svc-backup','Service account',440,150],sv:['svc-sql','Service account',440,250],da:['Domain Admins','Target',600,170]};
const GE=[
 {id:'m1',a:'u',b:'du',t:'MemberOf',fix:false},
 {id:'m2',a:'u',b:'hd',t:'MemberOf',fix:false},
 {id:'e1',a:'du',b:'ws',t:'AdminTo',fix:true,why:'Domain Users is in the local Administrators group on WS-207, a shared PC. Remove it.'},
 {id:'e2',a:'ws',b:'ak',t:'HasSession',fix:true,why:'admin.k signed in to WS-207 with a Domain Admin account to fix a printer. Tier 0 accounts sign in only to Tier 0 devices.'},
 {id:'e3',a:'ws',b:'bk',t:'HasSession',fix:true,why:'The backup agent on WS-207 runs as svc-backup, leaving its credentials on the PC.'},
 {id:'e4',a:'bk',b:'da',t:'MemberOf',fix:true,why:'svc-backup is a Domain Admin. Microsoft lists backup agents with Domain Admin rights as a tier-model anti-pattern.'},
 {id:'m3',a:'ak',b:'da',t:'MemberOf',fix:false},
 {id:'e5',a:'hd',b:'it',t:'GenericAll',fix:true,why:'Helpdesk has full control of the IT-Admins group, so a helpdesk member can add anyone to it. Remove the permission.'},
 {id:'e6',a:'it',b:'da',t:'MemberOf',fix:true,why:'IT-Admins is nested inside Domain Admins. Nested groups hide who really holds Tier 0 rights.'},
 {id:'e7',a:'du',b:'sql',t:'CanRDP',fix:true,why:'Domain Users can sign in to SQL-01 over Remote Desktop.'},
 {id:'e8',a:'sql',b:'sv',t:'HasSession',fix:true,why:'svc-sql runs the database on SQL-01. It has no further rights, so this edge leads nowhere.'}];
function paths(cut){const out=[],adj={};GE.forEach(e=>{if(!cut.has(e.id))(adj[e.a]=adj[e.a]||[]).push(e)});
  const walk=(n,trail,seen)=>{if(n==='da'){out.push(trail);return}(adj[n]||[]).forEach(e=>{if(!seen.has(e.b))walk(e.b,[...trail,e],new Set([...seen,e.b]))})};walk('u',[],new Set(['u']));return out}
function pathLab(box){box.className='panel';
  box.innerHTML=`<h3>Break every path to Domain Admins</h3><p class="mini" style="margin:0 0 8px">This graph is what tools like BloodHound show defenders: who can reach Tier 0, through which permissions and sign-ins. j.lee has just been phished. Click a red edge (or its button) to fix it. Can you cut every path with two fixes?</p>
<svg class="gsv" viewBox="0 0 680 340" style="width:100%;height:auto" role="img" aria-label="Attack path graph from a phished user to Domain Admins"></svg>
<p class="fb gs" style="margin:6px 0"></p><div class="gl" style="display:grid;gap:6px"></div><div class="row" style="margin-top:8px"><button type="button" class="gr">Undo all fixes</button></div>`;
  const cut=new Set();
  const draw=()=>{const P=paths(cut),onPath=new Set(P.flat().map(e=>e.id));
    const edge=e=>{const [,, x1,y1]=GN[e.a],[,,x2,y2]=GN[e.b],c=cut.has(e.id),hot=onPath.has(e.id);const mx=(x1+x2)/2,my=(y1+y2)/2;
      return`<g class="ge" data-id="${e.id}" style="cursor:${e.fix?'pointer':'default'}"><line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="transparent" stroke-width="14"/><line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${c?'var(--muted)':hot?'var(--red)':'var(--line)'}" stroke-width="${hot?3:2}" ${c?'stroke-dasharray="5 5"':''} marker-end="url(#ga${hot&&!c?'r':''})"/><text x="${mx}" y="${my-5}" text-anchor="middle" style="font:600 10px Inter,sans-serif;fill:${c?'var(--muted)':hot?'var(--red)':'var(--muted)'}">${c?'fixed':e.t}</text></g>`};
    const node=([n,s,x,y],k)=>`<g><rect x="${x-58}" y="${y-18}" width="116" height="36" rx="8" fill="${k==='da'?'var(--ink)':k==='u'?'color-mix(in srgb,var(--red) 18%,var(--panel))':'var(--soft)'}" stroke="var(--line)"/><text x="${x}" y="${y-1}" text-anchor="middle" style="font:700 12px Inter,sans-serif;fill:${k==='da'?'var(--bg)':'var(--ink)'};stroke:${k==='da'?'var(--ink)':'var(--soft)'}">${esc(n)}</text><text x="${x}" y="${y+12}" text-anchor="middle" style="font:10px Inter,sans-serif;fill:${k==='da'?'var(--bg)':'var(--muted)'};stroke:${k==='da'?'var(--ink)':'var(--soft)'}">${esc(s)}</text></g>`;
    $('.gsv',box).innerHTML=`<defs><marker id="ga" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="var(--muted)"/></marker><marker id="gar" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="var(--red)"/></marker></defs>${GE.map(edge).join('')}${Object.entries(GN).map(([k,v])=>node(v,k)).join('')}`;
    const n=cut.size;$('.gs',box).className='fb gs '+(P.length?'':'ok');
    $('.gs',box).innerHTML=P.length?`<b>${P.length} path${P.length>1?'s':''}</b> from j.lee to Domain Admins. Fixes made: ${n}.<br><span class="mini">${P.map(p=>['j.lee',...p.map(e=>GN[e.b][0])].join(' → ')).map(esc).join('<br>')}</span>`:`No paths left, with ${n} fix${n>1?'es':''}. ${n<=2?'That is the minimum: WS-207\'s local admin group was a choke point for two paths.':'Two would have been enough: look for an edge that several paths share.'}`;
    $('.gl',box).innerHTML=GE.filter(e=>e.fix).map(e=>`<button type="button" class="toggle gb${cut.has(e.id)?' on':''}" data-id="${e.id}" style="display:block;width:100%;text-align:left;min-width:0;font-family:Inter,sans-serif;font-size:14px;padding:6px 10px;white-space:normal">${cut.has(e.id)?'Fixed: ':''}<b style="display:block">${esc(GN[e.a][0])} ${e.t} ${esc(GN[e.b][0])}</b>${esc(e.why)}</button>`).join('');
    return P.length};
  const tog=id=>{const e=GE.find(x=>x.id===id);if(!e||!e.fix)return;cut.has(id)?cut.delete(id):cut.add(id);draw()};
  box.addEventListener('click',e=>{const g=e.target.closest('.ge,.gb');if(g)tog(g.dataset.id)});$('.gr',box).onclick=()=>{cut.clear();draw()};
  draw();box._t=id=>{tog(id);return paths(cut).length};box._r=()=>{cut.clear();return draw()}}
const pathTest=box=>{const f=[];if(box._r()!==3)f.push('paths: should start with 3');if(box._t('e8')!==3)f.push('paths: svc-sql edge should not help');box._r();
  if(box._t('e1')!==1)f.push('paths: fixing WS-207 admin should leave 1');if(box._t('e6')!==0)f.push('paths: two fixes should clear all');if(!/minimum/.test($('.gs',box).textContent))f.push('paths: success message missing');
  box._r();box._t('e2');if(box._t('e3')!==1)f.push('paths: fixing both sessions should leave 1');box._r();return f};

/* ---------- audit lab ---------- */
const P='PS C:\\audit>';
const LCMD={
help:{o:`Read-only audit of corp.example with the ActiveDirectory PowerShell module.
Every command below is real; the domain is fictional.

  Get-ADDomain | Select-Object DNSRoot,DomainMode
  Get-ADGroupMember "Domain Admins" -Recursive | Select-Object Name,objectClass
  Get-ADUser -Filter "ServicePrincipalName -like '*'" -Properties ServicePrincipalName,PasswordLastSet,msDS-SupportedEncryptionTypes | Select-Object Name,PasswordLastSet,msDS-SupportedEncryptionTypes
  Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | Select-Object Name
  Get-ADUser krbtgt -Properties PasswordLastSet | Select-Object Name,PasswordLastSet
  (Get-ADGroupMember "Protected Users").Count
  Get-ADDefaultDomainPasswordPolicy
  Search-ADAccount -ComputersOnly -AccountInactive -TimeSpan 90.00:00:00 | Select-Object Name`},
'Get-ADDomain | Select-Object DNSRoot,DomainMode':{o:`DNSRoot      DomainMode
-------      ----------
corp.example Windows2016Domain`},
'Get-ADGroupMember "Domain Admins" -Recursive | Select-Object Name,objectClass':{o:`Name          objectClass
----          -----------
Administrator user
admin.k       user
svc-backup    user
a.martin      user`,x:'-Recursive flattens nesting: a.martin is only here through IT-Admins. svc-backup is a service account with full domain control.'},
[`Get-ADUser -Filter "ServicePrincipalName -like '*'" -Properties ServicePrincipalName,PasswordLastSet,msDS-SupportedEncryptionTypes | Select-Object Name,PasswordLastSet,msDS-SupportedEncryptionTypes`]:{o:`Name       PasswordLastSet       msDS-SupportedEncryptionTypes
----       ---------------       -----------------------------
krbtgt     11/06/2019 09:14:02
svc-sql    02/03/2017 16:40:55   4
svc-web    14/08/2025 10:02:31   24`,x:'msDS-SupportedEncryptionTypes is a bit field: 4 is RC4 only, 24 is AES128 plus AES256. krbtgt always appears because it has the kadmin/changepw SPN.'},
"Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | Select-Object Name":{o:`Name
----
legacy-scan`,x:'Kerberos pre-authentication is off for this account. Turn it back on unless a documented system truly needs it.'},
'Get-ADUser krbtgt -Properties PasswordLastSet | Select-Object Name,PasswordLastSet':{o:`Name   PasswordLastSet
----   ---------------
krbtgt 11/06/2019 09:14:02`,x:'Dates here are day/month/year. Defender for Identity flags krbtgt passwords older than 180 days.'},
'(Get-ADGroupMember "Protected Users").Count':{o:'0',x:'Nobody is in Protected Users, so admin credentials can still be cached with NTLM and RC4 keys on the machines they sign in to.'},
'Get-ADDefaultDomainPasswordPolicy':{o:`ComplexityEnabled           : True
LockoutDuration             : 00:30:00
LockoutObservationWindow    : 00:30:00
LockoutThreshold            : 0
MaxPasswordAge              : 42.00:00:00
MinPasswordAge              : 1.00:00:00
MinPasswordLength           : 7
PasswordHistoryCount        : 24`,x:'A lockout threshold of 0 means accounts never lock, which makes password spraying and guessing easy to sustain.'},
'Search-ADAccount -ComputersOnly -AccountInactive -TimeSpan 90.00:00:00 | Select-Object Name':{o:`Name
----
FS-OLD$
KIOSK-03$`,x:'Stale computer accounts are unmanaged attack surface: disable, then delete after a waiting period.'}};
const lfb=c=>{if(/^Get-AD|^Search-AD|^\(Get-AD/i.test(c))return{e:'This lab knows the commands listed in help. Copy one exactly.'};if(/^(Set|Add|Remove|New|Enable|Disable)-AD/i.test(c))return{e:'Access denied: this audit account is read-only. Fixes go through change control.'};return null};

CFM.register({id:22,title:'Active Directory',
intro:`<p class="lead">Active Directory decides who can sign in to almost every Windows network, and what they can reach. That makes it the most valuable target inside most organisations: whoever controls it controls everything joined to it.</p><p>You will follow a Kerberos logon, see the tier model that keeps admin credentials safe, cut attack paths the way defenders do with graph tools, and audit a domain with real PowerShell commands.</p>`,
hero:{t:'custom',render:hero,test:heroTest},
sections:[
{id:'basics',title:'How Active Directory fits together',nav:'Basics',cols:true,blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><tbody>
<tr><td><b>Domain</b></td><td>A shared database of users, groups and computers, such as corp.example. Several domains form a <b>forest</b>, the real security boundary.</td></tr>
<tr><td><b>Domain controllers</b></td><td>Servers that hold the database, answer LDAP queries and issue Kerberos tickets. Every one is Tier 0.</td></tr>
<tr><td><b>Organisational units</b></td><td>Folders for objects, used to delegate administration and link policy.</td></tr>
<tr><td><b>Group Policy</b></td><td>Settings pushed to every computer and user in scope. Whoever can edit a policy controls the machines it applies to (<a href="${ATT('T1484/001')}">T1484.001</a>).</td></tr>
<tr><td><b>Permissions (ACLs)</b></td><td>Every object has its own access list: who can reset a password, change a group, or write an attribute.</td></tr></tbody></table></div>`},
{t:'html',h:`<h3>What counts as Tier 0</h3><p>Microsoft's <a href="${TIER}">AD DS tier model</a> puts in Tier 0 everything that directly or indirectly controls the directory:</p><ul><li>Domain controllers and their backups</li><li>Tier 0 admin accounts and groups, including built-in ones like Backup Operators and Server Operators</li><li>Identity services: Microsoft Entra Connect, AD FS, AD CS</li><li>Any system that manages those, such as a jump server used to reach DCs</li></ul><p>The tier model now sits inside Microsoft's broader <a href="${EAM}">Enterprise Access Model</a>, where Tier 0 becomes the <b>control plane</b>.</p>`}]},
{id:'tiers',title:'The tier model',nav:'Tiers',cols:true,blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Tier</th><th>Controls</th><th>Admins sign in from</th></tr></thead><tbody>
<tr><td><b>0</b></td><td>Identity: DCs, AD CS, AD FS, Entra Connect</td><td>A Tier 0 privileged access workstation</td></tr>
<tr><td><b>1</b></td><td>Servers and enterprise applications</td><td>A Tier 1 PAW</td></tr>
<tr><td><b>2</b></td><td>User workstations and devices</td><td>A Tier 2 PAW</td></tr></tbody></table></div>
<p>The rule that makes it work: <b>a credential never touches a system in a lower tier</b>. When a Domain Admin signs in to a user's PC, their credentials are on that PC, and anyone who controls the PC can take them (<a href="${ATT('T1550')}">T1550</a>). As Microsoft puts it, the credential and the keyboard define the tier, not the IP address.</p>`},
{t:'sort',title:'Keeps the tiers, or breaks them?',intro:'Judge each practice against the tier model.',itemLabel:'Practice',options:['Keeps tiers separate','Breaks the tier model'],items:[
['A server admin manages SQL servers from a Tier 1 PAW with a Tier 1 account',0,'Right account, right device, right tier.'],
['Help desk resets ordinary users\' passwords with a Tier 2 admin account',0,'Tier 2 accounts manage Tier 2 objects.'],
['A Domain Admin signs in to a user\'s laptop to fix Outlook',1,'Tier 0 credentials are now exposed on a Tier 2 device.'],
['The backup agent on every server runs as a Domain Admin',1,'Microsoft names this anti-pattern: every server becomes a way to steal Tier 0 credentials.'],
['The Entra Connect server is patched and managed by the server team as Tier 1',1,'Entra Connect is Tier 0: it can change identities in both directories.'],
['One service account runs on both DCs and member servers',1,'Shared credentials across tiers collapse the boundary.'],
['Admins add their Tier 0 accounts to Protected Users',0,'Protected Users stops NTLM, RC4 and delegation for those accounts and limits TGTs to four hours.']]}]},
{id:'paths',title:'Attack paths: think in graphs',nav:'Paths',blocks:[
{t:'html',h:`<p>Attackers rarely go straight to Domain Admins. They chain small things: a group with too many rights, an admin who signed in somewhere they shouldn't, a service account in the wrong group. Defenders map those chains as a graph and remove the edges that many paths share. Each edge below is a real kind of relationship that graph tools collect.</p>`},
{t:'custom',render:pathLab,test:pathTest}]},
{id:'weak',title:'Common weaknesses and their fixes',nav:'Weaknesses',blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Weakness</th><th>Why it matters</th><th>Fix</th><th>Watch for</th></tr></thead><tbody>
<tr><td>Service accounts with SPNs and human-chosen passwords</td><td>Their service tickets can be guessed offline (<a href="${ATT('T1558/003')}">T1558.003</a>)</td><td><a href="${GMSA}">Group managed service accounts</a>; AES only (<a href="${RC4}">detect RC4 use</a>)</td><td>4769 with encryption type 0x17; one account requesting many service tickets</td></tr>
<tr><td>Pre-authentication turned off</td><td>Replies can be guessed offline (<a href="${ATT('T1558/004')}">T1558.004</a>)</td><td>Turn pre-authentication back on</td><td>4768 with pre-authentication type 0</td></tr>
<tr><td>Old krbtgt password</td><td>Forged TGTs stay valid (<a href="${ATT('T1558/001')}">T1558.001</a>)</td><td><a href="${KRB}">Reset twice</a>, 10+ hours apart</td><td>Tickets with impossible lifetimes; Defender for Identity alerts</td></tr>
<tr><td>Replication rights outside the DCs</td><td>Allows copying every password hash (<a href="${ATT('T1003/006')}">DCSync, T1003.006</a>)</td><td>Only DCs should hold Replicating Directory Changes All</td><td>4662 with GUID 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 from a non-DC account</td></tr>
<tr><td>Admins signing in to lower tiers</td><td>Credential theft and reuse (<a href="${ATT('T1550')}">T1550</a>)</td><td>Tiering, PAWs, <a href="${PU}">Protected Users</a></td><td>4624 for Tier 0 accounts on non-Tier-0 hosts</td></tr>
<tr><td>No lockout and short passwords</td><td>Password spraying (<a href="${ATT('T1110/003')}">T1110.003</a>)</td><td>Longer passwords, banned-password lists, sensible lockout, MFA where possible</td><td>4625 and 4771 spread across many accounts from one source</td></tr>
<tr><td>Loose permissions on groups, OUs and GPOs</td><td>Quiet routes to Tier 0 (<a href="${ATT('T1484/001')}">T1484.001</a>)</td><td>Review ACLs with BloodHound or PingCastle</td><td>5136 directory changes; 4728, 4732, 4756 group additions</td></tr>
<tr><td>Misconfigured AD CS certificate templates</td><td>Certificates that work as credentials (<a href="${ATT('T1649')}">T1649</a>)</td><td>Audit templates; treat AD CS as Tier 0</td><td>4886 and 4887 on the CA for unusual requests</td></tr></tbody></table></div>`}]},
{id:'lab',title:'Lab: audit corp.example',nav:'Lab',blocks:[
{t:'terminal',prompt:P,start:'help',cmds:LCMD,fallback:lfb,intro:'<p>You have read-only rights. Every command is read-only and real.</p>',
chips:Object.keys(LCMD).filter(k=>k!=='help'),
testCmds:['help','Get-ADUser bob','Remove-ADUser legacy-scan'],expectErr:['Get-ADUser bob','Remove-ADUser legacy-scan']},
{t:'check',title:'Audit findings',intro:'Everything you need is in the terminal above.',qs:[
{q:'Which service account is RC4-only, with a password from 2017?',ph:'account',mode:'ci',ans:['svc-sql'],ok:'Correct. Move it to a gMSA, or at least a long random password with AES; since July 2026 an RC4-only setting may also break it.',hint:'The ServicePrincipalName query.'},
{q:'Which account does not require Kerberos pre-authentication?',ph:'account',mode:'ci',ans:['legacy-scan'],ok:'Correct.',hint:'DoesNotRequirePreAuth.'},
{q:'In which year was the krbtgt password last set?',ph:'year',mode:'ci',ans:['2019'],ok:'Correct: years old. Plan two resets, 10+ hours apart.',hint:'Get-ADUser krbtgt.'},
{q:'Which service account is a Domain Admin?',ph:'account',mode:'ci',ans:['svc-backup'],ok:'Correct: the anti-pattern from the attack-path graph. Give the backup tool only the rights it needs.',hint:'Domain Admins, recursively.'},
{q:'How many accounts are in Protected Users?',ph:'number',mode:'ci',ans:['0'],ok:'Correct. Start with Tier 0 admin accounts (never service or computer accounts).',hint:'The Count command.'},
{q:'What is the account lockout threshold?',ph:'number',mode:'ci',ans:['0'],ok:'Correct: accounts never lock. Pair a sensible threshold with monitoring for spraying.',hint:'Get-ADDefaultDomainPasswordPolicy.'}]}]},
{id:'detect',title:'Detection',nav:'Detect',blocks:[
{t:'html',h:`<p>Domain controllers see almost every attack on AD. Turn on the advanced audit subcategories that <a href="${MDIEV}">Defender for Identity requires</a>, forward them to the SIEM (module 16), and alert on these:</p><div class="tablebox"><table class="stack"><thead><tr><th>Event</th><th>Meaning</th><th>Alert when</th></tr></thead><tbody>
<tr><td class="mono">4768</td><td>A TGT was requested</td><td>Pre-authentication type 0; RC4 for accounts that support AES</td></tr>
<tr><td class="mono">4769</td><td>A service ticket was requested</td><td>Encryption type 0x17; one user requesting tickets for many services</td></tr>
<tr><td class="mono">4771</td><td>Kerberos pre-authentication failed</td><td>Failures across many accounts from one source</td></tr>
<tr><td class="mono">4728, 4732, 4756</td><td>Member added to a global, local or universal security group</td><td>Any change to Tier 0 groups</td></tr>
<tr><td class="mono">4662</td><td>An operation was performed on an object</td><td>Replication rights used by an account that is not a DC</td></tr>
<tr><td class="mono">5136</td><td>A directory object was modified</td><td>Changes to GPOs, AdminSDHolder or Tier 0 ACLs</td></tr></tbody></table></div>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'BloodHound Community Edition',w:'SpecterOps\' open-source tool that maps Active Directory and Entra ID as a graph.',h:'Collected relationships (group membership, local admin rights, sessions, ACLs) become nodes and edges, so you can see every path to a target and which edges matter most.',c:['Query: shortest paths from Domain Users to Domain Admins','Pathfinding from any principal to any Tier 0 object'],r:'Each path lists the edges in order; edges that appear in many paths are your best fixes.',sec:'Find and remove attack paths before attackers find them. Use only on directories you are authorised to assess.',src:[[BH,'BloodHound documentation']]},
{n:'PingCastle',w:'A free AD health check, now maintained by Netwrix.',h:'It reads the directory and scores risks in four areas (stale objects, privileged accounts, trusts, anomalies), with an explanation and fix for each rule.',c:['PingCastle.exe','PingCastle.exe --help'],r:'The interactive menu\'s first option, healthcheck, writes an HTML report with an overall risk score and each finding.',sec:'A quick baseline for the weaknesses in this module.',src:[[PC,'PingCastle on GitHub']]},
{n:'Microsoft Defender for Identity',w:'Microsoft\'s cloud service that watches domain controllers for identity attacks.',h:'Sensors on DCs, AD FS, AD CS and Entra Connect read traffic and events, and raise alerts for patterns such as DCSync, unusual ticket requests and lateral movement. It also lists posture issues, such as an old krbtgt password.',c:['Security posture assessments in the Defender portal'],r:'Alerts include the accounts, devices and timeline; posture assessments list exposed entities and the fix.',sec:'Detection tuned for AD attacks without writing every rule yourself.',src:[[MDI,'What is Defender for Identity?']]},
{n:'ActiveDirectory PowerShell module',w:'Microsoft\'s cmdlets for reading and managing AD, part of RSAT.',h:'Get-ADUser, Get-ADGroupMember, Search-ADAccount and friends query the directory over AD Web Services.',c:['Get-ADUser -Filter \'DoesNotRequirePreAuth -eq $true\'','Get-ADGroupMember "Domain Admins" -Recursive'],r:'Objects come back with the properties you ask for with -Properties; pipe to Select-Object for tables.',sec:'Scripted, repeatable audits like this module\'s lab.',src:[[GETU,'Get-ADUser reference']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'Which account\'s key protects every TGT in a domain?',o:['Administrator','krbtgt','Guest','The computer account of each DC'],a:1,e:'Steal it and you can forge TGTs; reset it twice after a compromise.',s:KRB},
{q:'Why is a service account with an SPN and a short password risky?',o:['It cannot sign in','Any user can request a ticket encrypted with its key and guess the password offline','It disables Kerberos','It breaks Group Policy'],a:1,e:'Kerberoasting; use gMSAs and AES.',s:ATT('T1558/003')},
{q:'What changed for Kerberos RC4 with the July 2026 Windows updates?',o:['RC4 became the default','Domain controllers enforce AES for service tickets when no explicit setting exists, with no rollback','Kerberos was removed','Nothing'],a:1,e:'Part of the CVE-2026-20833 hardening, phased in from January 2026.',s:KB},
{q:'Under the tier model, where may a Domain Admin sign in?',o:['Anywhere, with MFA','Only on Tier 0 systems such as DCs and Tier 0 PAWs','Any server','Their normal laptop'],a:1,e:'The credential and the keyboard define the tier.',s:TIER},
{q:'Which event can reveal DCSync from a non-DC account?',o:['4624','4662 with replication rights','4720','1102'],a:1,e:'Directory Service Access auditing must be configured.',s:ATT('T1003/006')},
{q:'In the attack-path graph, why was removing Domain Users from WS-207\'s administrators the best first fix?',o:['It was the first edge','Two separate paths ran through it','It removed j.lee','It deleted Domain Admins'],a:1,e:'Fix the edges many paths share: choke points.',s:BH}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[TIER,'Microsoft Learn','Tier model for Active Directory Domain Services'],[EAM,'Microsoft Learn','Enterprise access model'],[PU,'Microsoft Learn','Protected Users security group'],[RC4,'Microsoft Learn','Detect and remediate RC4 usage in Kerberos'],[KB,'Microsoft Support','KB5073381: Kerberos KDC RC4 changes for CVE-2026-20833'],[KRB,'Microsoft Learn','Reset the krbtgt password'],[MDIEV,'Microsoft Learn','Defender for Identity: configure Windows event auditing'],[MDI,'Microsoft Learn','What is Defender for Identity?'],[GMSA,'Microsoft Learn','Group managed service accounts overview'],[GETU,'Microsoft Learn','Get-ADUser'],[BH,'SpecterOps','BloodHound documentation'],[PC,'Netwrix','PingCastle'],
[ATT('T1558/003'),'MITRE ATT&CK T1558.003','Kerberoasting'],[ATT('T1558/004'),'MITRE ATT&CK T1558.004','AS-REP Roasting'],[ATT('T1558/001'),'MITRE ATT&CK T1558.001','Golden Ticket'],[ATT('T1003/006'),'MITRE ATT&CK T1003.006','DCSync'],[ATT('T1550'),'MITRE ATT&CK T1550','Use Alternate Authentication Material'],[ATT('T1484/001'),'MITRE ATT&CK T1484.001','Group Policy Modification'],[ATT('T1649'),'MITRE ATT&CK T1649','Steal or Forge Authentication Certificates']
]}]}
]});
}
