/* Module 17: Incident response
   Model: NIST SP 800-61 Rev. 3 (April 2025), which maps incident response onto the CSF 2.0 Functions and supersedes Rev. 2.
   Evidence order: RFC 3227. Reporting rules: SEC (2023), GDPR Article 33, CIRCIA (CISA's status page, December 2026).
   The scenario continues the synthetic intrusion from module 16. */
{
const {esc,h,$,$$}=CFM;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const R3='https://csrc.nist.gov/pubs/sp/800/61/r3/final';
const R3PDF='https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf';
const RFC3227='https://www.rfc-editor.org/rfc/rfc3227';
const SEC='https://www.sec.gov/newsroom/press-releases/2023-139';
const GDPR='https://eur-lex.europa.eu/eli/reg/2016/679/oj';
const CIRCIA='https://www.cisa.gov/topics/cyber-threats-and-advisories/information-sharing/cyber-incident-reporting-critical-infrastructure-act-2022-circia';
const CSF='https://www.nist.gov/cyberframework';

/* ---------- hero: Rev. 2 vs Rev. 3 ---------- */
const R2=[['Preparation','Policies, an incident response plan, a trained team, tools and contact lists, ready before anything happens.'],['Detection and analysis','Alerts and reports are triaged; analysts decide whether an incident is real, its scope and its priority.'],['Containment, eradication and recovery','Stop the spread, remove the attacker\'s access and tools, restore systems and confirm they are clean.'],['Post-incident activity','Lessons learned, evidence retention, and changes to prevent a repeat.']];
const F3={GV:['Govern','Preparation','Roles, responsibilities and policies for incident response; risk strategy; who decides what, and how fast.'],ID:['Identify','Preparation','Know your assets, risks and suppliers, so responders know what is affected and how much it matters. Includes Improvement (ID.IM).'],PR:['Protect','Preparation','Safeguards that reduce how many incidents happen and how bad they get: identity, data protection, platform security, resilience.'],DE:['Detect','Incident response','Continuous monitoring and adverse event analysis: find possible incidents quickly (module 16).'],RS:['Respond','Incident response','Incident management (RS.MA), analysis (RS.AN), reporting and communication (RS.CO), mitigation (RS.MI).'],RC:['Recover','Incident response','Recovery plan execution (RC.RP) and recovery communication (RC.CO): restore operations and confidence.'],IM:['Improvement (ID.IM)','Lessons learned','Lessons from every Function, during and after incidents, feed back into all of them.']};
const MAP={0:['GV','ID','PR'],1:['DE','IM'],2:['RS','RC'],3:['IM']};
function hero(box){
  box.className='panel';
  box.innerHTML=`<h3>Two ways to draw incident response</h3><p class="mini" style="margin:0 0 8px">NIST SP 800-61 Rev. 3 (April 2025) replaced the familiar four-phase loop with a model built on the six CSF 2.0 Functions. Pick a Rev. 2 phase to see where it lives in Rev. 3, or click a Rev. 3 box.</p>
<div class="mini">Rev. 2 phases</div><div style="display:flex;gap:6px;flex-wrap:wrap;margin:2px 0 8px">${R2.map((p,i)=>`<button type="button" class="toggle r2" data-i="${i}" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${i+1}. ${p[0]}</button>`).join('')}</div>
<div class="sv"></div><p class="fb ex" style="margin:6px 0 0"></p>`;
  let sel={r2:0,f:null};
  const svg=on=>{const bx=(k,x,y,w)=>{const a=on.includes(k);return`<g class="fx" data-k="${k}" style="cursor:pointer"><rect x="${x}" y="${y}" width="${w}" height="44" rx="6" style="fill:${a?'var(--ink)':'var(--soft)'};stroke:var(--line)"/><text x="${x+w/2}" y="${y+27}" text-anchor="middle" font-size="13" font-weight="700" style="fill:${a?'#fff':'var(--ink)'};stroke:${a?'var(--ink)':'var(--soft)'}">${esc(F3[k][0])}</text></g>`};
    return`<svg viewBox="0 0 420 210" role="img" aria-label="Rev. 3 model: Detect, Respond and Recover on top as incident response; Improvement in the middle; Govern, Identify and Protect below as preparation" style="width:100%;height:auto;display:block">
<text x="4" y="14" font-size="11" style="fill:var(--muted)">INCIDENT RESPONSE</text>${bx('DE',4,20,130)}${bx('RS',145,20,130)}${bx('RC',286,20,130)}
<text x="4" y="86" font-size="11" style="fill:var(--muted)">LESSONS LEARNED, ALL THE TIME</text>${bx('IM',4,92,412)}
<text x="4" y="158" font-size="11" style="fill:var(--muted)">PREPARATION</text>${bx('GV',4,164,130)}${bx('ID',145,164,130)}${bx('PR',286,164,130)}</svg>`};
  const draw=()=>{$$('.r2',box).forEach(b=>b.classList.toggle('on',+b.dataset.i===sel.r2));
    if(sel.f){$('.sv',box).innerHTML=svg([sel.f]);const F=F3[sel.f];$('.ex',box).innerHTML=`<b>${esc(F[0])}</b> (${esc(F[1])}): ${esc(F[2])}`;return[sel.f]}
    const on=MAP[sel.r2];$('.sv',box).innerHTML=svg(on);$('.ex',box).innerHTML=`<b>${esc(R2[sel.r2][0])}</b>: ${esc(R2[sel.r2][1])} In Rev. 3 this maps to ${on.map(k=>esc(F3[k][0])).join(', ')}.`;return on};
  box.addEventListener('click',e=>{const b=e.target.closest('.r2');if(b){sel={r2:+b.dataset.i,f:null};draw();return}const g=e.target.closest('.fx');if(g){sel={r2:-1,f:g.dataset.k};draw()}});
  draw();box._r2=i=>{sel={r2:i,f:null};return draw()};
}
const heroTest=box=>{const f=[];
  if(box._r2(0).join()!=='GV,ID,PR')f.push('hero: preparation should map to Govern, Identify, Protect');
  if(box._r2(2).join()!=='RS,RC')f.push('hero: containment should map to Respond, Recover');
  if(box._r2(3).join()!=='IM')f.push('hero: post-incident should map to Improvement');
  box._r2(0);return f};

/* ---------- the decision game ---------- */
const GAME=[
{t:'07:40',s:'The SIEM shows two alerts on FS-01, the file server: a new auto-start service running C:\\ProgramData\\wuh\\wuhelper.exe, and the Security log cleared at 03:41. You are the on-call analyst. What do you do first?',o:[
['Reimage FS-01 right away so the problem is gone',0,'You destroy the evidence, and the attacker still holds the accounts they used. They will be back on another machine.'],
['Declare an incident under the response plan, open an incident log with times, and call the incident lead',2,'Right. A declared incident unlocks authority, people and the plan; a written log is the backbone of every later decision and report (RS.MA).'],
['Email all staff that the company has been hacked',-1,'The attacker may read compromised mailboxes, and an unscoped warning causes panic. Coordinate through out-of-band channels first.'],
['Wait to see whether it happens again',0,'A cleared log and an unknown service are already strong signals. Waiting gives the attacker time.']]},
{t:'08:05',s:'The incident lead asks you to contain FS-01. The server holds the finance share, and your EDR can isolate hosts.',o:[
['Pull the power cable',0,'It stops the attacker, but RAM is lost: running malware, network connections and keys in memory disappear.'],
['Leave it connected to watch what the attacker does',0,'Sometimes done deliberately by mature teams with legal advice and strong monitoring. Here, with finance data at stake, it is too risky.'],
['Use EDR network isolation: FS-01 stays powered on but can talk only to the EDR console',2,'Right. It stops lateral movement and command and control while keeping memory and running processes intact for analysis.'],
['Shut down the entire network',-1,'Disproportionate. It halts the business and can destroy evidence on many machines.']]},
{t:'08:20',s:'FS-01 is isolated. Before anything is cleaned, what evidence do you collect, and in what order?',o:[
['Disk image first, then memory',1,'You get the disk, but memory can change or be lost during a long imaging job.'],
['Memory first, then running processes and connections, then a disk image or triage collection, then pull the SIEM logs',2,'Right. RFC 3227: collect from most to least volatile. Memory vanishes at reboot; the disk and the SIEM copy will still be there.'],
['Run a full antivirus scan and let it delete what it finds',0,'Deletion removes the very files you need to analyse (module 19), and a scan tells you little about how the attacker got in.']]},
{t:'09:10',s:'Logs show the attacker logged in to the VPN as m.garcia, created helpdesk2, and made it a local administrator on FS-01. What do you do with these accounts?',o:[
['Delete helpdesk2',0,'Deleting destroys evidence (its SID, group memberships, logon history), and m.garcia is still compromised.'],
['Force a password reset for every user in the company immediately',1,'Not wrong if compromise is wide, but without scoping it is disruptive, and it does not remove the persistence on FS-01.'],
['Disable helpdesk2; reset m.garcia\'s password, revoke her sessions and re-register her MFA; check what else both accounts touched',2,'Right. Remove every foothold the attacker holds, not just the obvious one, and scope their activity.']]},
{t:'10:30',s:'How do you find out whether FS-01 was the only machine affected?',o:[
['Assume only FS-01, since that is where the alerts fired',0,'Alerts show where you looked, not everywhere the attacker went.'],
['Hunt across all hosts: the SHA-256 of wuhelper.exe, any logon by helpdesk2 or from 10.8.0.66, new services, and the spray IP on other services',2,'Right. Scope with indicators from this incident and with behaviours, across the whole estate (module 23).']]},
{t:'13:00',s:'Root cause: the VPN accepted a password alone, and a spray found m.garcia\'s weak password. What is the fix?',o:[
['Block 198.51.100.23 at the firewall',0,'Attackers change IP addresses in minutes; this is the bottom of the Pyramid of Pain.'],
['Require phishing-resistant MFA on the VPN, enforce banned-password checks, and add a spray detection rule',2,'Right. Fix the weakness and the detection gap. The rule from module 16 would have fired at 03:10.']]},
{t:'15:00',s:'FS-01 holds payroll files with employees\' personal data, including staff in the EU. Who needs to know?',o:[
['Post an update on the company\'s social media to be transparent',-1,'Premature public statements without legal review can be wrong, harm people, and break obligations.'],
['Nobody, unless the data is confirmed stolen',0,'Many rules start the clock at awareness of a likely breach, not at certainty.'],
['Leadership, legal counsel and the privacy officer now, to decide on notifications; GDPR gives 72 hours to notify the supervisory authority once you are aware of a personal data breach',2,'Right. Reporting obligations have short clocks and depend on facts only legal and privacy staff can weigh.']]},
{t:'Week 2',s:'Systems are clean and restored. What now?',o:[
['Skip it: everything is fixed',0,'Without a review, the same gaps open the next incident.'],
['A blameless lessons-learned review: timeline, what worked, what failed, and owners and dates for each fix',2,'Right. In Rev. 3 this is Improvement (ID.IM), and it feeds every other Function.']]}];
const MAX=GAME.reduce((s,g)=>s+Math.max(...g.o.map(o=>o[1])),0);
function game(box){
  box.className='panel';
  let step=0,score=0,log=[];
  const draw=()=>{
    if(step>=GAME.length){box.innerHTML=`<h3>Incident closed</h3><p class="fb ${score>=MAX-2?'ok':'no'}">You scored ${score} of ${MAX}.</p><ol class="mini">${log.map(l=>`<li>${esc(l)}</li>`).join('')}</ol><button type="button" class="go rs">Play again</button>`;$('.rs',box).onclick=()=>{step=0;score=0;log=[];draw()};return}
    const G=GAME[step];
    box.innerHTML=`<div class="mini">Decision ${step+1} of ${GAME.length} · ${esc(G.t)} · score ${score}</div><p style="margin:6px 0 8px">${esc(G.s)}</p><div class="opts" style="display:grid;gap:6px">${G.o.map((o,i)=>`<button type="button" class="toggle op" data-i="${i}" style="text-align:left;white-space:normal;font-family:Inter,sans-serif;font-size:14px;padding:8px 10px">${esc(o[0])}</button>`).join('')}</div><p class="fb gf" style="margin:8px 0 0"></p><button type="button" class="go nx" style="display:none;margin-top:6px">Next</button>`;
    $$('.op',box).forEach(b=>b.onclick=()=>{const o=G.o[+b.dataset.i];score+=o[1];log.push(`${G.t}: ${o[0]} (${o[1]>0?'+':''}${o[1]})`);
      $$('.op',box).forEach(x=>{x.disabled=true;x.classList.toggle('on',x===b)});const best=Math.max(...G.o.map(x=>x[1]));
      $('.gf',box).className='fb gf '+(o[1]===best?'ok':'no');$('.gf',box).textContent=(o[1]===best?'':'Not the best choice. ')+o[2];$('.nx',box).style.display='';$('.nx',box).focus({preventScroll:true})});
    $('.nx',box).onclick=()=>{step++;draw()}};
  draw();box._play=picks=>{step=0;score=0;log=[];draw();picks.forEach(i=>{$$('.op',box)[i].click();$('.nx',box).click()});return score};
}
const gameTest=box=>{const f=[];
  const best=GAME.map(g=>g.o.findIndex(o=>o[1]===Math.max(...g.o.map(x=>x[1]))));
  if(box._play(best)!==MAX)f.push('game: best path should score max');if(MAX!==16)f.push('game: max should be 16, got '+MAX);
  if(box._play(GAME.map(()=>0))!==0)f.push('game: first-option path should score 0, got '+box._play(GAME.map(()=>0)));
  if(!/Incident closed/.test(box.textContent))f.push('game: summary missing');
  box._play([]);return f};

CFM.register({id:17,title:'Incident response',
intro:`<p class="lead">Every organisation gets incidents. What separates a bad day from a disaster is preparation and the first few hours: who decides, what you preserve, how you contain, and who you tell.</p><p>This module follows NIST SP 800-61 Rev. 3, the April 2025 rewrite that ties incident response to the CSF 2.0 Functions, and puts you in charge of the intrusion you uncovered in module 16.</p>`,
hero:{t:'custom',render:hero,test:heroTest},
sections:[
{id:'model',title:'What changed in Rev. 3',nav:'Rev. 3',cols:true,blocks:[
{t:'html',h:`<p>Rev. 2 (2012) drew incident response as a loop of four phases. Rev. 3 (<a href="${R3}">NIST, April 2025</a>) treats it as part of cybersecurity risk management, organised by the six Functions of the <a href="${CSF}">Cybersecurity Framework 2.0</a>:</p><ul>
<li><b>Preparation</b> is Govern, Identify and Protect. NIST notes these activities are not part of the response itself, but they decide how well it goes.</li>
<li><b>Incident response</b> is Detect, Respond and Recover.</li>
<li><b>Improvement</b> (ID.IM) runs through everything: lessons from every Function, during and after incidents, feed back into all of them.</li></ul>
<p>NIST also says organisations should use whichever life cycle model suits them; Table 1 of the publication maps the old phases to the new Functions.</p>`},
{t:'html',h:`<h3>The Respond and Recover categories</h3><div class="tablebox"><table class="stack"><tbody>
<tr><td class="mono">RS.MA</td><td>Incident management: execute the plan, triage, categorise, prioritise, escalate.</td></tr>
<tr><td class="mono">RS.AN</td><td>Incident analysis: what happened, root cause, evidence integrity, magnitude.</td></tr>
<tr><td class="mono">RS.CO</td><td>Incident response reporting and communication with internal and external stakeholders.</td></tr>
<tr><td class="mono">RS.MI</td><td>Incident mitigation: containment and eradication.</td></tr>
<tr><td class="mono">RC.RP</td><td>Incident recovery plan execution: restore, verify integrity, declare the end.</td></tr>
<tr><td class="mono">RC.CO</td><td>Incident recovery communication.</td></tr></tbody></table></div><p class="mini">Category names from <a href="${R3PDF}">SP 800-61r3</a>.</p>`}]},
{id:'scenario',title:'Live scenario: you have the incident',nav:'Scenario',blocks:[
{t:'html',h:`<p>It is the morning after the intrusion in module 16. Each decision has a time stamp; the best choice scores 2. Read the feedback even when you get it right: it explains which part of Rev. 3 you are exercising.</p>`},
{t:'custom',render:game,test:gameTest}]},
{id:'evidence',title:'Evidence: what to collect first',nav:'Evidence',cols:true,blocks:[
{t:'html',h:`<p><a href="${RFC3227}">RFC 3227</a>, the long-standing guidance on evidence collection, says to collect from the most volatile to the least volatile, because volatile data changes or disappears first. It also says to keep a chain of custody: who collected what, when, how, and who has held it since.</p><ul><li>Note the time and time zone of everything; the system clock may be wrong, so record its offset.</li><li>Use trusted tools from external media, not programs on the compromised host.</li><li>Hash every evidence file (module 7) and record the hash in the log.</li><li>Don't power off a running system just to "be safe" unless containment demands it.</li></ul>`},
{t:'sort',title:'Order of volatility',intro:'Sort each source into its place in RFC 3227\'s order.',itemLabel:'Evidence',options:['Collect first','Collect next','Then','Collect last'],items:[
['CPU registers and cache',0,'Changes every instant.'],
['Routing table, ARP cache, process table and kernel statistics',1,'Changes within seconds to minutes and is lost at reboot.'],
['Contents of memory (RAM)',1,'Lost at power-off; holds running malware, keys and connections.'],
['Temporary file systems',2,'Survive briefly, may be cleared at reboot.'],
['Disk',2,'Persistent, but changes as the system keeps running.'],
['Remote logs already in the SIEM',3,'Already preserved elsewhere.'],
['Physical configuration and network topology',3,'Changes rarely.'],
['Archival media such as backups',3,'The least volatile.']]}]},
{id:'timeline',title:'Build the attack timeline',nav:'Timeline',blocks:[
{t:'html',h:`<p>Incident reports, hunting and lessons learned all work from a timeline mapped to ATT&amp;CK tactics. These are the events from module 16's lab.</p>`},
{t:'sort',title:'Map each event to a tactic',itemLabel:'Event',options:['Credential access','Initial access','Persistence','Privilege escalation','Defense impairment'],items:[
['03:08 to 03:13: one failed VPN logon for each of 25 accounts from 198.51.100.23',0,'Password spraying, T1110.003.'],
['03:14:07: successful VPN logon as m.garcia from the same address',1,'Valid accounts through an external remote service: T1078 and T1133.'],
['03:21:12: account helpdesk2 created',2,'Create Account, T1136.'],
['03:22:48: helpdesk2 added to Administrators on FS-01',3,'Account manipulation for higher rights, T1098.'],
['03:30:41: auto-start service WinUpdateHelper installed',2,'Windows Service, T1543.003.'],
['03:41:19: Security log cleared on FS-01',4,'Clear Windows Event Logs, T1685.005 (Defense Impairment, new in ATT&CK v19).']]}]},
{id:'report',title:'Reporting clocks',nav:'Reporting',blocks:[
{t:'html',h:`<p>Legal and regulatory deadlines often start before you know everything. Responders do not decide these alone, but they must know the clocks exist and feed facts to legal counsel quickly.</p><div class="tablebox"><table class="stack"><thead><tr><th>Rule</th><th>Who</th><th>Clock</th></tr></thead><tbody>
<tr><td><b>GDPR Article 33</b></td><td>Organisations processing personal data of people in the EU</td><td>Notify the supervisory authority without undue delay and, where feasible, within 72 hours of becoming aware of a personal data breach (<a href="${GDPR}">Regulation (EU) 2016/679</a>).</td></tr>
<tr><td><b>SEC Form 8-K Item 1.05</b></td><td>US public companies</td><td>Disclose a material cybersecurity incident within four business days of determining it is material (<a href="${SEC}">SEC, July 2023</a>).</td></tr>
<tr><td><b>CIRCIA</b></td><td>US critical infrastructure entities</td><td>The 2022 law sets 72 hours to report covered incidents to CISA and 24 hours after paying a ransom. As of December 2026 CISA says it is still working on the final rule, and reporting is not required until that rule takes effect; meanwhile CISA encourages voluntary reporting (<a href="${CIRCIA}">CISA</a>).</td></tr>
<tr><td><b>Contracts and insurance</b></td><td>Almost everyone</td><td>Customer contracts and cyber insurance policies often require notice within days, and insurers may require their approved responders.</td></tr></tbody></table></div><p class="mini">This is general information, not legal advice; requirements vary by country, state and sector.</p>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Velociraptor',w:'An open-source endpoint visibility and digital forensics tool for collecting evidence and hunting across many machines.',h:'Agents run queries written in VQL (Velociraptor Query Language). Prebuilt "artifacts" collect things such as running processes, event logs or autorun entries, on one host or the whole fleet.',c:['velociraptor gui','velociraptor artifacts collect Windows.System.Pslist --output pslist.zip'],r:'Results come back as tables per artifact, with the exact query used, which helps keep the chain of custody.',sec:'Triage collection and fleet-wide hunting during an incident (the scoping decision in the scenario).',src:[['https://docs.velociraptor.app/','Velociraptor documentation']]},
{n:'Volatility 3',w:'The standard open-source framework for analysing memory images.',h:'It reconstructs operating system structures from a raw RAM capture: processes, network connections, loaded modules, command lines and more.',c:['vol -f memory.raw windows.pslist','vol -f memory.raw windows.netscan','vol -f memory.raw windows.cmdline'],r:'Look for processes with odd parents or paths, and connections to unknown addresses.',sec:'Shows what was running at capture time, including malware that never touched the disk.',src:[['https://volatility3.readthedocs.io/','Volatility 3 documentation']]},
{n:'Plaso (log2timeline)',w:'A tool that extracts time stamps from many kinds of files and logs into one super timeline.',h:'log2timeline parses event logs, registry hives, browser histories, file system metadata and more into a storage file; psort filters and exports it.',c:['log2timeline.py --storage-file case.plaso evidence/','psort.py -o dynamic -w timeline.csv case.plaso'],r:'One row per time stamped event, with source and description, ready to sort and filter.',sec:'Rebuilds the sequence of an intrusion from disk evidence, as in the timeline exercise.',src:[['https://plaso.readthedocs.io/','Plaso documentation']]},
{n:'Timesketch',w:'An open-source tool for collaborative timeline analysis.',h:'Analysts upload Plaso output or CSV, then search, tag, comment and build stories on a shared timeline in the browser.',c:['timesketch_importer --sketch_id 1 timeline.csv'],r:'Starred and tagged events become the incident narrative for the report.',sec:'Lets a whole team work on one timeline during a large incident.',src:[['https://timesketch.org/','Timesketch']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'What is the main change in NIST SP 800-61 Rev. 3?',o:['It drops incident response','It organises incident response around the CSF 2.0 Functions','It only covers ransomware','It requires a specific SIEM'],a:1,e:'Govern, Identify and Protect are preparation; Detect, Respond and Recover are response; Improvement runs throughout.',s:R3},
{q:'Why isolate a compromised server with EDR instead of pulling the power?',o:['It is quicker','It stops the attacker while keeping memory and running state for analysis','It deletes the malware','It is required by law'],a:1,e:'Memory is lost at power-off.',s:RFC3227},
{q:'In RFC 3227\'s order, which is collected before the disk?',o:['Backups','Memory','Network topology','Remote logs'],a:1,e:'Most volatile first.',s:RFC3227},
{q:'Why not delete the attacker\'s account immediately?',o:['Deletion is slow','Disabling stops it but keeps evidence such as its SID, groups and logon history','Accounts cannot be deleted','It notifies the attacker'],a:1,e:'Disable, document, then remove when the investigation no longer needs it.',s:R3},
{q:'Under GDPR Article 33, how long does an organisation have, where feasible, to notify the supervisory authority?',o:['24 hours','72 hours','30 days','No limit'],a:1,e:'Without undue delay and, where feasible, within 72 hours of awareness.',s:GDPR},
{q:'In Rev. 3, where do lessons learned belong?',o:['Only at the end','Improvement (ID.IM), which feeds every Function continuously','Protect','They are optional'],a:1,e:'Improvement is drawn across the whole model.',s:R3PDF}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[R3,'NIST SP 800-61 Rev. 3','Incident Response Recommendations and Considerations for Cybersecurity Risk Management (April 2025)'],[R3PDF,'NIST','SP 800-61r3 full text'],[CSF,'NIST','Cybersecurity Framework 2.0'],[RFC3227,'RFC 3227','Guidelines for Evidence Collection and Archiving'],
[GDPR,'EUR-Lex','General Data Protection Regulation, Article 33'],[SEC,'US SEC','Cybersecurity disclosure rules (July 2023)'],[CIRCIA,'CISA','Cyber Incident Reporting for Critical Infrastructure Act (CIRCIA)'],
[ATT('T1078'),'MITRE ATT&CK T1078','Valid Accounts'],[ATT('T1098'),'MITRE ATT&CK T1098','Account Manipulation'],[ATT('T1685/005'),'MITRE ATT&CK T1685.005','Clear Windows Event Logs'],
['https://docs.velociraptor.app/','Velociraptor'],['https://volatility3.readthedocs.io/','Volatility 3'],['https://plaso.readthedocs.io/','Plaso'],['https://timesketch.org/','Timesketch']
]}]}
]});
}
