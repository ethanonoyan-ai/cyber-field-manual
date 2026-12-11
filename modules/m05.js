/* Module 5: Security principles and risk */
{
const {esc,h,$,$$}=CFM;
const CSF='https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf';
const SP=(n,r)=>`https://csrc.nist.gov/pubs/sp/800/${n}${r?'/'+r:''}/final`;
const GL=t=>`https://csrc.nist.gov/glossary/term/${t}`;

/* ---------- hero: risk register and heat map ---------- */
const RISKS=[
['Phishing steals an employee\'s email password',4,3],
['Ransomware encrypts the file server',3,5],
['Attackers exploit the unpatched VPN appliance',3,4],
['A laptop holding customer data is stolen',2,3],
['A cloud storage bucket is left public',2,4],
['A flood takes out the server room',1,5]
];
const rate=s=>s>=20?['Critical','#e8251a']:s>=10?['High','#f28c28']:s>=5?['Medium','#f2c94c']:['Low','#7cc68d'];
const RESP={Critical:'Mitigate now; escalate to leadership',High:'Mitigate soon with funded controls',Medium:'Mitigate or accept with an owner and review date',Low:'Accept and monitor'};
function risk(box){
  box.className='panel';
  box.innerHTML=`<h3>Risk register for a small online shop</h3><p class="mini" style="margin:0 0 8px">Sample risks. Score = likelihood × impact on 1 to 5 scales. Drag the sliders and watch the map.</p><div class="heat" role="img" aria-label="Risk heat map, likelihood up the side, impact along the bottom"></div><div class="mini" style="text-align:center;margin-top:4px">Impact →</div><div class="tablebox" style="margin-top:12px"><table class="stack rr"><thead><tr><th>#</th><th>Risk</th><th>Likelihood</th><th>Impact</th><th>Score</th></tr></thead><tbody></tbody></table></div><p class="src">Method in the spirit of <a href="${SP(30,'r1')}">NIST SP 800-30 Rev. 1</a>, which assesses risk from likelihood and impact on five-level scales.</p>`;
  const st=RISKS.map(r=>({n:r[0],l:r[1],i:r[2]}));
  const tb=$('tbody',box);
  tb.innerHTML=st.map((r,k)=>`<tr><td class="mono">${k+1}</td><td>${esc(r.n)}</td><td><input type="range" min="1" max="5" step="1" value="${r.l}" data-k="${k}" data-f="l" aria-label="Likelihood of risk ${k+1}"></td><td><input type="range" min="1" max="5" step="1" value="${r.i}" data-k="${k}" data-f="i" aria-label="Impact of risk ${k+1}"></td><td class="sc mono" data-s="${k}"></td></tr>`).join('');
  const draw=()=>{
    let g='';for(let L=5;L>=1;L--){g+=`<div class="ax">${L===5?'Likely':L===1?'Rare':''} ${L}</div>`;for(let I=1;I<=5;I++){const [,c]=rate(L*I);const here=st.map((r,k)=>r.l===L&&r.i===I?k+1:0).filter(Boolean);g+=`<div style="background:${c}" data-cell="${L}-${I}">${here.join(' ')}</div>`}}
    g+='<div class="ax"></div>'+[1,2,3,4,5].map(I=>`<div class="ax">${I}</div>`).join('');
    $('.heat',box).innerHTML=g;
    st.forEach((r,k)=>{const s=r.l*r.i,[lab]=rate(s);const td=$(`[data-s="${k}"]`,box);td.textContent=`${s} ${lab}`;td.title=RESP[lab]});
  };
  box.addEventListener('input',e=>{const x=e.target.closest('input[type=range]');if(!x)return;st[+x.dataset.k][x.dataset.f]=+x.value;draw()});
  box._set=(k,l,i)=>{st[k].l=l;st[k].i=i;$(`[data-k="${k}"][data-f="l"]`,box).value=l;$(`[data-k="${k}"][data-f="i"]`,box).value=i;draw()};
  draw();
}
const riskTest=box=>{const f=[];box._set(0,5,5);if(!$('[data-s="0"]',box).textContent.startsWith('25 Critical'))f.push('risk: 5x5 should be 25 Critical');if(!$('[data-cell="5-5"]',box).textContent.includes('1'))f.push('risk: marker not placed in the 5-5 cell');box._set(0,4,3);if(!$('[data-s="0"]',box).textContent.startsWith('12 High'))f.push('risk: 4x3 should be 12 High');box._set(5,1,4);if(!$('[data-s="5"]',box).textContent.startsWith('4 Low'))f.push('risk: 1x4 should be 4 Low');box._set(5,1,5);return f};

CFM.register({id:5,title:'Security principles and risk',
intro:`<p class="lead">Security is not about stopping everything. It is about protecting what matters most, against the threats most likely to happen, with the money and time you have. That is risk management.</p><p>Start with the register on the right: move the sliders and watch where each risk lands. Then learn the principles and frameworks professionals use to decide what to fix first.</p>`,
hero:{t:'custom',render:risk,test:riskTest},
sections:[
{id:'cia',title:'What security protects: the CIA triad',nav:'CIA',cols:true,blocks:[
{t:'html',h:`<p>Almost every security goal is one of three properties (<a href="${GL('confidentiality')}">NIST glossary</a>):</p><div class="tablebox"><table><thead><tr><th>Property</th><th>Means</th><th>Broken by</th><th>Protected by</th></tr></thead><tbody>
<tr><td><b>Confidentiality</b></td><td>Only the right people can see it</td><td>Data breaches, eavesdropping</td><td>Encryption, access control</td></tr>
<tr><td><b>Integrity</b></td><td>It hasn't been changed without permission</td><td>Tampering, fraud, malware</td><td>Hashes, signatures, change control</td></tr>
<tr><td><b>Availability</b></td><td>It works when needed</td><td>Ransomware, DDoS, outages</td><td>Backups, redundancy, capacity</td></tr></tbody></table></div><p>Two more you'll hear: <b>authenticity</b> (it really came from who it claims) and <b>non-repudiation</b> (they can't deny doing it). Logs and digital signatures provide both.</p>`},
{t:'sort',title:'Which property was attacked?',intro:'Pick the main property each incident breaks.',itemLabel:'Incident',options:['Confidentiality','Integrity','Availability'],items:[
['A hacker posts a hospital\'s patient records online',0,'Private data was exposed.'],
['Ransomware encrypts every file on the file server',2,'Ransomware often steals data too, but the immediate harm is that files cannot be used.'],
['An insider changes a bank transfer\'s destination account',1,'The record was altered without authorization.'],
['A flood of traffic knocks a shop\'s website offline',2,'A denial-of-service attack targets availability.'],
['Someone reads a coworker\'s email over their shoulder',0,'Information reached someone not authorized to see it.'],
['Malware silently edits a software update before it ships',1,'A supply chain attack breaks the integrity of the update.']]}
]},
{id:'principles',title:'Principles that hold up everywhere',nav:'Principles',blocks:[{t:'html',h:`<div class="grid3">
<div class="panel"><h3>Least privilege</h3><p>Give each person and program only the access it needs, for only as long as it needs it. In module 4, a shared helpdesk account with admin rights turned one guessed password into a full compromise. (<a href="${GL('least_privilege')}">NIST</a>)</p></div>
<div class="panel"><h3>Defense in depth</h3><p>Layer controls so one failure is not fatal: MFA behind passwords, monitoring behind firewalls, backups behind everything. Assume each layer will sometimes fail. (<a href="${GL('defense_in_depth')}">NIST</a>)</p></div>
<div class="panel"><h3>Zero trust</h3><p>Never trust a request because of where it comes from. Verify every access request based on identity, device health and context, even inside the network. (<a href="${SP(207,'')}">NIST SP 800-207</a>)</p></div>
<div class="panel"><h3>Separation of duties</h3><p>No single person can complete a sensitive action alone, such as both creating and approving a payment. It stops fraud and limits what one stolen account can do. (<a href="${GL('separation_of_duty')}">NIST</a>)</p></div>
<div class="panel"><h3>Secure by default, fail securely</h3><p>Ship with the safe setting on. When something breaks, deny access rather than allow it. A login service that errors out should not let everyone in.</p></div>
<div class="panel"><h3>Authentication, authorization, accounting</h3><p>Who are you (authentication), what may you do (authorization), and what did you do (accounting, meaning logs). Every access decision needs all three.</p></div></div>`}]},
{id:'risk',title:'Speaking risk',nav:'Risk',cols:true,blocks:[
{t:'html',h:`<p>Risk work uses precise words. These are NIST's definitions, simplified:</p><div class="tablebox"><table><thead><tr><th>Term</th><th>Meaning</th><th>Example</th></tr></thead><tbody>
<tr><td><a href="${GL('asset')}">Asset</a></td><td>Something of value</td><td>The customer database</td></tr>
<tr><td><a href="${GL('threat')}">Threat</a></td><td>Anything that could cause harm</td><td>A ransomware gang</td></tr>
<tr><td><a href="${GL('vulnerability')}">Vulnerability</a></td><td>A weakness a threat can exploit</td><td>An unpatched VPN</td></tr>
<tr><td><a href="${GL('likelihood')}">Likelihood</a></td><td>How probable the harm is</td><td>High: the flaw is in CISA's KEV catalog</td></tr>
<tr><td><a href="${GL('impact')}">Impact</a></td><td>How bad it would be</td><td>Days offline, regulator fines</td></tr>
<tr><td><a href="${GL('risk')}">Risk</a></td><td>The combination of likelihood and impact</td><td>High likelihood × severe impact = act now</td></tr></tbody></table></div>`},
{t:'html',h:`<h3>Four ways to respond</h3><p>Once a risk is scored, an organization chooses a response (<a href="${SP(39,'')}">NIST SP 800-39</a>):</p><ul><li><b>Mitigate</b>: add controls to lower likelihood or impact, such as patching the VPN.</li><li><b>Accept</b>: live with it, on purpose, with a named owner.</li><li><b>Avoid</b>: stop the activity, such as retiring the old server.</li><li><b>Share or transfer</b>: move part of it to someone else, such as cyber insurance or a managed provider.</li></ul><h3>Kinds of controls</h3><p>Controls <b>prevent</b> (a firewall rule), <b>detect</b> (an alert), or <b>correct</b> (restoring from backup). They can be <b>technical</b>, <b>administrative</b> (a policy, training) or <b>physical</b> (a locked door). Good programs mix all of them.</p>`}
]},
{id:'frameworks',title:'Frameworks professionals use',nav:'Frameworks',blocks:[
{t:'html',h:`<p>Frameworks turn "be secure" into checklists you can measure against. You will meet these four constantly.</p><div class="tablebox"><table class="stack"><thead><tr><th>Framework</th><th>What it gives you</th><th>Use it to</th></tr></thead><tbody>
<tr><td><a href="https://www.nist.gov/cyberframework">NIST Cybersecurity Framework 2.0</a></td><td>Six functions: Govern, Identify, Protect, Detect, Respond, Recover, broken into outcomes</td><td>Describe where a program is today and where it should be (<a href="${CSF}">CSWP 29</a>, February 2024)</td></tr>
<tr><td><a href="https://www.cisecurity.org/controls">CIS Critical Security Controls</a></td><td>18 prioritized controls, from asset inventory to penetration testing</td><td>Decide what to do first, especially with a small team</td></tr>
<tr><td><a href="${SP(30,'r1')}">NIST SP 800-30</a></td><td>A method for risk assessments</td><td>Score threats, vulnerabilities, likelihood and impact consistently</td></tr>
<tr><td><a href="https://attack.mitre.org/">MITRE ATT&amp;CK</a></td><td>A catalog of real attacker techniques</td><td>Check whether your defenses would see what attackers actually do (modules 14 to 16)</td></tr></tbody></table></div>`},
{t:'sort',title:'Map the activity to its CSF 2.0 function',intro:'Every security activity supports one of the six functions.',itemLabel:'Activity',options:['Govern','Identify','Protect','Detect','Respond','Recover'],items:[
['Leadership approves a cybersecurity policy and assigns who owns risk',0,'Govern covers strategy, policy, roles and oversight. It was added in CSF 2.0.'],
['Keep a list of every laptop, server and cloud account',1,'Asset inventory is the heart of Identify.'],
['Require multi-factor authentication for remote access',2,'Access control is a Protect outcome.'],
['A SIEM alerts on 50 failed logins in a minute',3,'Spotting the event as it happens is Detect.'],
['Isolate an infected laptop from the network',4,'Containment is part of Respond.'],
['Restore the file server from last night\'s backup',5,'Getting operations back is Recover.']]},
{t:'html',h:'<div style="height:20px"></div>'},
{t:'sort',title:'Threat modeling with STRIDE',intro:'STRIDE, from Microsoft, is a checklist of six threat types to consider for every part of a design. Each one attacks a specific property (<a href="https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats">Microsoft threat modeling</a>).',itemLabel:'Threat',options:['Spoofing','Tampering','Repudiation','Information disclosure','Denial of service','Elevation of privilege'],items:[
['An attacker logs in with a stolen session cookie, posing as the user',0,'Pretending to be someone else attacks authentication.'],
['A user edits the price in a hidden form field before checkout',1,'Changing data in transit attacks integrity.'],
['A user denies placing an order and there are no logs to prove otherwise',2,'Without records, actions cannot be proven: non-repudiation fails.'],
['An error page prints the database password',3,'Leaking data attacks confidentiality.'],
['A bot sends 100,000 searches a second and the site stops responding',4,'Exhausting resources attacks availability.'],
['A normal user changes their role to "admin" in an API request and it works',5,'Gaining rights you were not given attacks authorization.']]}
]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'Ransomware encrypts a company\'s servers. Which part of the CIA triad is hit first?',o:['Confidentiality','Integrity','Availability','Non-repudiation'],a:2,e:'The data still exists but can\'t be used. Modern ransomware also steals data, adding a confidentiality breach.',s:GL('availability')},
{q:'A vulnerability with no realistic threat that can reach it is…',o:['A critical risk','A low risk','Not a vulnerability','Always accepted'],a:1,e:'Risk needs a threat that can exploit the weakness and an impact. Without a likely threat, the risk is low, though it should still be tracked.',s:SP(30,'r1')},
{q:'Which function did NIST add in CSF 2.0?',o:['Detect','Recover','Govern','Identify'],a:2,e:'Govern was added in 2024 to cover strategy, policy, roles and supply chain risk. The other five existed in CSF 1.1.',s:CSF},
{q:'Buying cyber insurance is an example of which risk response?',o:['Avoid','Mitigate','Accept','Share or transfer'],a:3,e:'Insurance moves part of the financial impact to another party. The risk itself still exists.',s:SP(39,'')},
{q:'"Never trust, always verify, even inside the network" describes…',o:['Defense in depth','Zero trust','Least privilege','Security through obscurity'],a:1,e:'Zero trust removes implicit trust based on network location; each request is authenticated and authorized.',s:SP(207,'')},
{q:'A daily backup that lets you restore after an attack is which kind of control?',o:['Preventive','Detective','Corrective','Deterrent'],a:2,e:'Corrective controls fix things after an incident. Backups don\'t stop the attack or detect it; they let you recover.',s:CSF}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
['https://www.nist.gov/cyberframework','NIST Cybersecurity Framework'],[CSF,'NIST CSWP 29','The NIST Cybersecurity Framework 2.0'],[SP(30,'r1'),'NIST SP 800-30 Rev. 1','Guide for Conducting Risk Assessments'],[SP(39,''),'NIST SP 800-39','Managing Information Security Risk'],[SP(207,''),'NIST SP 800-207','Zero Trust Architecture'],['https://csrc.nist.gov/glossary','NIST CSRC glossary'],['https://www.cisecurity.org/controls','CIS Critical Security Controls'],['https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats','Microsoft Threat Modeling Tool: STRIDE'],['https://attack.mitre.org/','MITRE ATT&CK']
]}]}
]});
}
