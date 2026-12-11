/* Module 15: Privilege escalation defense
   Linux: sudoers(5) from sudo.ws, capabilities(7), Docker post-install guidance.
   Windows: Microsoft Learn pages on User Account Control, Administrator protection (GA September 2026) and Windows LAPS.
   The audit lab host is simulated. */
{
const {esc,h,$,$$}=CFM;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const SUDOERS='https://www.sudo.ws/docs/man/sudoers.man/';
const CAPS='https://man7.org/linux/man-pages/man7/capabilities.7.html';
const UAC='https://learn.microsoft.com/windows/security/application-security/application-control/user-account-control/how-it-works';
const ADMP='https://learn.microsoft.com/windows/security/application-security/application-control/administrator-protection/';
const LAPS='https://learn.microsoft.com/windows-server/identity/laps/laps-overview';
const DOCKER='https://docs.docker.com/engine/install/linux-postinstall/';
const NVD=c=>`https://nvd.nist.gov/vuln/detail/${c}`;

/* ---------- hero: sudo rule reviewer ---------- */
const SPAWNERS=['vi','vim','nano','less','more','man','python','python3','perl','ruby','node','bash','sh','zsh','find','awk','env','tar','git','ftp','ssh','docker'];
function reviewRule(line){
  const out={ok:true,parse:null,find:[]};
  const m=/^\s*(%?[\w.-]+)\s+([\w.-]+|ALL)\s*=\s*(?:\(([^)]*)\)\s*)?((?:NOPASSWD:|PASSWD:|NOEXEC:|SETENV:)\s*)*(.+)$/.exec(line);
  if(!m){out.ok=false;out.find.push(['err','This does not look like a sudoers rule: who host=(runas) commands']);return out}
  const who=m[1],runas=m[3]||'root',tags=(line.match(/NOPASSWD:|NOEXEC:|SETENV:/g)||[]),cmds=m[5].split(/\s*,\s*/).map(s=>s.trim()).filter(Boolean);
  out.parse={who,host:m[2],runas,tags,cmds};
  const add=(lvl,t)=>out.find.push([lvl,t]);
  if(cmds.some(c=>c==='ALL'))add('high','ALL commands: this user can do anything root can. Fine for a real administrator, but then protect the account like root: strong MFA and no NOPASSWD.');
  if(tags.includes('NOPASSWD:'))add('med','NOPASSWD: anyone who gets this user\'s session, for example through a stolen SSH key or a compromised app, gets these commands without knowing the password.');
  cmds.filter(c=>c!=='ALL').forEach(c=>{const bin=c.split(/\s+/)[0],base=bin.split('/').pop();
    if(!bin.startsWith('/')&&bin!=='sudoedit')add('err',`"${bin}" is not a full path. sudoers requires full paths, so this line is rejected by visudo.`);
    if(/^\/(home|tmp|var\/tmp)\//.test(bin))add('high',`${bin} lives in a folder the user can write to. Whoever can edit that file decides what runs as ${runas}. Keep privileged scripts root-owned and outside home folders.`);
    if(SPAWNERS.includes(base)&&!tags.includes('NOEXEC:'))add('high',`${base} can start other programs or open a shell, so this rule effectively grants a shell as ${runas}. To let someone edit a file, use sudoedit instead; for other tasks, write a fixed-purpose script.`);
    if(/\*/.test(c))add('med',`The wildcard in "${c}" matches more arguments than you expect, including extra options and paths. List exact arguments instead.`);
    if(base==='sudoedit')add('ok','sudoedit copies the file, lets the user edit the copy with their own rights, then writes it back. The editor never runs as root.');
  });
  if(runas!=='root'&&runas!=='ALL'&&!out.find.some(f=>f[0]==='high'))add('ok',`Runs as ${runas}, not root, which limits the damage if the command is misused.`);
  if(!out.find.some(f=>f[0]!=='ok'))add('ok','A specific command with fixed arguments: this is what least privilege looks like in sudoers.');
  return out;
}
const RULES={broad:'alice ALL=(ALL:ALL) NOPASSWD: ALL',editor:'bob ALL=(root) /usr/bin/vim /etc/nginx/nginx.conf',script:'deploy ALL=(root) NOPASSWD: /home/deploy/release.sh',wild:'%ops ALL=(root) /usr/bin/systemctl restart *',good:'%webadmins ALL=(root) /usr/bin/systemctl restart nginx',edit:'bob ALL=(root) sudoedit /etc/nginx/nginx.conf'};
const RLAB={broad:'Admin with NOPASSWD',editor:'Editor as root',script:'Script in a home folder',wild:'Wildcard',good:'Tight rule',edit:'sudoedit'};
function hero(box){
  box.className='panel';
  box.innerHTML=`<h3>Review a sudo rule</h3><p class="mini" style="margin:0 0 8px">sudo lets a user run chosen commands as root. Pick an example or type your own rule, as it would appear in /etc/sudoers, and see what it really grants.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">${Object.keys(RULES).map(k=>`<button type="button" class="toggle rp" data-k="${k}" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${RLAB[k]}</button>`).join('')}</div>
<input type="text" class="mono rr" spellcheck="false" autocapitalize="off" aria-label="sudoers rule" style="width:100%;box-sizing:border-box">
<div class="rx mini" style="margin:8px 0 0"></div><div class="rf" style="margin:6px 0 0"></div>`;
  const inp=$('.rr',box);
  const col={high:'var(--red)',med:'#b7791f',err:'var(--red)',ok:'var(--tcp)'},lab={high:'HIGH RISK',med:'RISK',err:'ERROR',ok:'GOOD'};
  const draw=()=>{const r=reviewRule(inp.value);
    $('.rx',box).innerHTML=r.parse?`Who: <b>${esc(r.parse.who)}</b>${r.parse.who.startsWith('%')?' (a group)':''} · runs as: <b>${esc(r.parse.runas)}</b> · tags: <b>${esc(r.parse.tags.join(' ')||'none')}</b> · commands: <b>${esc(r.parse.cmds.join(', '))}</b>`:'';
    $('.rf',box).innerHTML=r.find.map(([l,t])=>`<div style="display:flex;gap:8px;margin:4px 0"><span class="mono" style="flex:0 0 6.5em;font-size:12px;font-weight:700;color:${col[l]}">${lab[l]}</span><span>${esc(t)}</span></div>`).join('');return r};
  inp.addEventListener('input',()=>{$$('.rp',box).forEach(x=>x.classList.remove('on'));draw()});
  box.addEventListener('click',e=>{const b=e.target.closest('.rp');if(!b)return;$$('.rp',box).forEach(x=>x.classList.toggle('on',x===b));inp.value=RULES[b.dataset.k];draw()});
  inp.value=RULES.broad;$('.rp',box).classList.add('on');draw();box._run=v=>{inp.value=v;return draw()};
}
const lv=r=>r.find.map(f=>f[0]);
const heroTest=box=>{const f=[],R=box._run;
  let r=R(RULES.broad);if(!lv(r).includes('high')||!lv(r).includes('med'))f.push('hero: ALL with NOPASSWD should be high plus medium');
  r=R(RULES.editor);if(!r.find.some(x=>/vim can start/.test(x[1])))f.push('hero: vim rule should warn about shells');
  r=R(RULES.script);if(!r.find.some(x=>/folder the user can write/.test(x[1])))f.push('hero: home-folder script should be flagged');
  r=R(RULES.wild);if(!r.find.some(x=>/wildcard/i.test(x[1])))f.push('hero: wildcard should be flagged');
  r=R(RULES.good);if(lv(r).some(x=>x!=='ok'))f.push('hero: tight rule should have no risks');
  r=R(RULES.edit);if(lv(r).some(x=>x!=='ok'))f.push('hero: sudoedit rule should be good');
  r=R('carol ALL=(root) systemctl restart nginx');if(!lv(r).includes('err'))f.push('hero: relative path should be an error');
  r=R('this is not a rule');if(r.ok)f.push('hero: nonsense should not parse');
  R(RULES.broad);return f};

/* ---------- audit lab ---------- */
const SUID_NOW=['/usr/bin/chfn','/usr/bin/chsh','/usr/bin/gpasswd','/usr/bin/mount','/usr/bin/newgrp','/usr/bin/passwd','/usr/bin/su','/usr/bin/sudo','/usr/bin/umount','/usr/lib/openssh/ssh-keysign','/usr/local/bin/netdiag'];
const SUID_BASE=SUID_NOW.filter(x=>x!=='/usr/local/bin/netdiag');
const LCMD={
help:{o:`You are auditing web01 before it goes live. You have an admin account.
Find every way an ordinary account could become root, then fix it.

  id alice                             groups of the app's operator account
  sudo -l -U alice                     what sudo lets alice run
  find / -perm -4000 -type f 2>/dev/null    every setuid-root program
  cat /root/baseline-suid.txt          setuid list from the approved image
  getcap -r / 2>/dev/null              files with Linux capabilities
  ls -l /etc/passwd /etc/shadow /etc/sudoers
  cat /etc/cron.d/backup               a root cron job
  ls -l /opt/backup/backup.sh
  uname -r                             running kernel
  apt list --upgradable 2>/dev/null | grep linux-image`},
'id alice':{o:'uid=1001(alice) gid=1001(alice) groups=1001(alice),27(sudo),998(docker)',x:'Two groups matter. sudo means alice can use her sudo rules. docker: Docker\'s own documentation warns that the docker group grants root-level privileges, because anyone who controls the daemon can start a container with the host\'s files mounted.'},
'sudo -l -U alice':{o:`Matching Defaults entries for alice on web01:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin, use_pty

User alice may run the following commands on web01:
    (root) NOPASSWD: /usr/bin/systemctl restart nginx
    (root) NOPASSWD: /usr/bin/less /var/log/nginx/*`,x:'The first rule is tight. The second has two problems: less can open a shell, and the wildcard matches paths such as ../../etc/shadow. Put alice in the adm group to read logs instead.'},
'find / -perm -4000 -type f 2>/dev/null':{o:SUID_NOW.join('\n')},
'cat /root/baseline-suid.txt':{o:SUID_BASE.join('\n')},
'diff <(find / -perm -4000 -type f 2>/dev/null) /root/baseline-suid.txt':{o:'11d10\n< /usr/local/bin/netdiag'},
'ls -l /usr/local/bin/netdiag':{o:'-rwsr-xr-x 1 root root 18344 Nov 28 09:12 /usr/local/bin/netdiag',x:'The s in -rwsr-xr-x is the setuid bit: it runs as its owner, root, whoever starts it. An in-house tool with this bit becomes part of root\'s attack surface. Remove the bit (chmod u-s) unless there is a reviewed reason.'},
'getcap -r / 2>/dev/null':{o:`/usr/bin/ping cap_net_raw=ep
/usr/bin/python3.12 cap_setuid=ep`,x:'cap_net_raw on ping is normal. cap_setuid on an interpreter lets any script it runs switch to any user, including root. Remove it: setcap -r /usr/bin/python3.12.'},
'ls -l /etc/passwd /etc/shadow /etc/sudoers':{o:`-rw-r--r-- 1 root root   2148 Nov 20 14:03 /etc/passwd
-rw-r--r-- 1 root shadow 1402 Nov 20 14:03 /etc/shadow
-r--r----- 1 root root    1671 Nov 25 10:41 /etc/sudoers`,x:'/etc/passwd is meant to be world-readable. /etc/shadow holds password hashes and must not be: on Debian and Ubuntu it is -rw-r----- root:shadow. Fix with chmod 640 /etc/shadow.'},
'cat /etc/cron.d/backup':{o:`# nightly backup of the web root
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
30 2 * * * root /opt/backup/backup.sh`},
'ls -l /opt/backup/backup.sh':{o:'-rwxrwxrwx 1 root root 412 Oct  2 16:20 /opt/backup/backup.sh',x:'Root runs this every night at 02:30, and everyone can write to it (rwxrwxrwx). Any account on the box could add a line and it would run as root. chmod 755 or tighter, and keep it root-owned.'},
'uname -r':{o:'6.8.0-31-generic'},
'apt list --upgradable 2>/dev/null | grep linux-image':{o:'linux-image-generic/noble-updates,noble-security 6.8.0.88.88 amd64 [upgradable from: 6.8.0.31.31]',x:'The kernel is far behind its security updates. Local kernel bugs, such as CVE-2024-1086 in nf_tables, are in CISA\'s KEV catalog because attackers use them to go from any account to root. Patch and reboot.'},
'ls -l /etc/cron.d':{o:'total 8\n-rw-r--r-- 1 root root 165 Oct  2 16:20 backup\n-rw-r--r-- 1 root root 201 Mar 31  2024 e2scrub_all'},
'whoami':{o:'auditor'}};
const lfb=c=>{if(/^(find|ls|cat|getcap|sudo|id|uname|apt|diff)\b/.test(c))return{e:`${c.split(' ')[0]}: try one of the commands listed in help; output for other paths is not part of this lab.`};return null};

CFM.register({id:15,title:'Privilege escalation defense',
intro:`<p class="lead">Most intrusions start with an ordinary account: a phished user, a web app's service account, a contractor's laptop. Privilege escalation is the step from there to root or administrator, and it usually works because of something the defender could have found first.</p><p>This module teaches how privileges work on Linux and Windows, the categories of escalation risk that audits look for, and how to fix and detect each one.</p>`,
hero:{t:'custom',render:hero,test:heroTest},
sections:[
{id:'model',title:'How privilege works',nav:'Model',cols:true,blocks:[
{t:'html',h:`<h3>Linux</h3><div class="tablebox"><table class="stack"><tbody>
<tr><td><b>root (uid 0)</b></td><td>Bypasses file permission checks. Everything else is about who can get to uid 0.</td></tr>
<tr><td><b>sudo</b></td><td>Lets named users or groups run named commands as another user, controlled by /etc/sudoers (<a href="${SUDOERS}">sudoers manual</a>).</td></tr>
<tr><td><b>setuid bit</b></td><td>A program marked setuid runs as its owner, not as the user who starts it. passwd needs it to update /etc/shadow; anything else with it needs a reason.</td></tr>
<tr><td><b>Capabilities</b></td><td>Root's power split into about 40 pieces, such as cap_net_bind_service for binding to ports below 1024, which can be given to a program instead of full root (<a href="${CAPS}">capabilities(7)</a>).</td></tr>
<tr><td><b>Groups</b></td><td>Some groups are root in disguise. Docker warns that membership of the docker group grants root-level privileges (<a href="${DOCKER}">Docker docs</a>).</td></tr></tbody></table></div>`},
{t:'html',h:`<h3>Windows</h3><div class="tablebox"><table class="stack"><tbody>
<tr><td><b>Access token</b></td><td>Every process carries a token listing the user, groups and privileges. Child processes inherit it.</td></tr>
<tr><td><b>Integrity levels</b></td><td>Low (sandboxed browsers), Medium (normal apps), High (elevated admin), System. A lower level cannot modify a higher one (<a href="${UAC}">Microsoft Learn</a>).</td></tr>
<tr><td><b>UAC</b></td><td>An administrator signs in with two tokens; apps run with the standard one until the user approves elevation.</td></tr>
<tr><td><b>Administrator protection</b></td><td>New in Windows 11 in 2026: admins stay deprivileged, and each elevation gets a temporary token from a hidden, separate account after Windows Hello verification. Windows security baselines turn it on from the October 2026 update (<a href="${ADMP}">Microsoft Learn</a>).</td></tr>
<tr><td><b>SYSTEM and services</b></td><td>Services often run as LocalSystem, the most powerful account on the machine, so anything a service loads or runs is a path to it.</td></tr></tbody></table></div>`}]},
{id:'paths',title:'Where escalation risk hides',nav:'Paths',blocks:[
{t:'html',h:`<p>Audits and attackers look in the same places. The difference is who finds them first. Each row maps to MITRE ATT&amp;CK so you can match it to detections later.</p><div class="tablebox"><table class="stack"><thead><tr><th>Risk</th><th>Why it matters</th><th>The fix</th></tr></thead><tbody>
<tr><td><b>Unpatched OS and kernel</b></td><td>Local privilege escalation bugs, such as PwnKit in polkit (<a href="${NVD('CVE-2021-4034')}">CVE-2021-4034</a>) and an nf_tables use-after-free (<a href="${NVD('CVE-2024-1086')}">CVE-2024-1086</a>), are in CISA's KEV catalog, both marked as used in ransomware campaigns. <a href="${ATT('T1068')}">T1068</a></td><td>Patch, including the reboot that loads the new kernel.</td></tr>
<tr><td><b>Over-broad sudo rules</b></td><td>ALL, NOPASSWD, wildcards, and programs that can start a shell. <a href="${ATT('T1548/003')}">T1548.003</a></td><td>Exact commands with fixed arguments; sudoedit for editing.</td></tr>
<tr><td><b>Unexpected setuid programs and capabilities</b></td><td>Every setuid-root program is code that runs as root on behalf of any user. <a href="${ATT('T1548/001')}">T1548.001</a></td><td>Compare with a baseline; remove the bit or capability.</td></tr>
<tr><td><b>Writable things that privileged jobs run</b></td><td>A script run by root's cron, a Windows service binary, or a scheduled task file that ordinary users can modify. <a href="${ATT('T1053')}">T1053</a>, <a href="${ATT('T1574')}">T1574</a></td><td>Privileged code must be owned and writable only by administrators.</td></tr>
<tr><td><b>Stored credentials</b></td><td>Passwords in scripts, shell history, config files and deployment tools. <a href="${ATT('T1552')}">T1552</a></td><td>A secrets manager; scan repositories and hosts for secrets.</td></tr>
<tr><td><b>Shared local admin passwords</b></td><td>One stolen local admin password opens every machine built from the same image.</td><td>Windows LAPS: a unique, rotated password per device (<a href="${LAPS}">Microsoft Learn</a>).</td></tr>
<tr><td><b>Root-equivalent groups</b></td><td>docker, lxd, Windows Backup Operators and similar groups give far more than their names suggest.</td><td>Treat membership as admin; review it like admin.</td></tr>
<tr><td><b>UAC turned down or off</b></td><td>Programs started by an admin elevate silently. <a href="${ATT('T1548/002')}">T1548.002</a></td><td>Keep UAC on; prefer standard user accounts; enable Administrator protection.</td></tr>
</tbody></table></div>`}]},
{id:'lab',title:'Lab: audit web01 before go-live',nav:'Lab',blocks:[
{t:'terminal',prompt:'auditor@web01:~$',start:'help',cmds:LCMD,fallback:lfb,intro:'<p>The output is simulated but follows real Ubuntu 24.04 formats. Every finding comes with the fix.</p>',
chips:['help','id alice','sudo -l -U alice','find / -perm -4000 -type f 2>/dev/null','cat /root/baseline-suid.txt','ls -l /usr/local/bin/netdiag','getcap -r / 2>/dev/null','ls -l /etc/passwd /etc/shadow /etc/sudoers','cat /etc/cron.d/backup','ls -l /opt/backup/backup.sh','uname -r','apt list --upgradable 2>/dev/null | grep linux-image'],
testCmds:['whoami','ls -l /etc/cron.d','diff <(find / -perm -4000 -type f 2>/dev/null) /root/baseline-suid.txt','cat /etc/hosts'],expectErr:['cat /etc/hosts']},
{t:'check',title:'Your audit findings',intro:'Use the terminal above.',qs:[
{q:'Which setuid-root program is not in the approved baseline?',ph:'full path',ans:['/usr/local/bin/netdiag'],ok:'Correct. In-house tools rarely need setuid; remove the bit.',hint:'Compare the find output with /root/baseline-suid.txt.'},
{q:'Which file does root run every night that anyone can modify?',ph:'full path',ans:['/opt/backup/backup.sh'],ok:'Correct. World-writable plus run by root is a direct path to root.',hint:'cat /etc/cron.d/backup, then ls -l the script it runs.'},
{q:'Which program has a dangerous capability?',ph:'full path',ans:['/usr/bin/python3.12'],ok:'Correct. cap_setuid lets it become any user.',hint:'getcap -r / 2>/dev/null'},
{q:'Which group makes alice effectively root even without sudo?',ph:'group name',mode:'ci',ans:['docker'],ok:'Correct. Control of the Docker daemon means control of the host.',hint:'id alice'},
{q:'Which sensitive file has permissions that are too open?',ph:'full path',ans:['/etc/shadow'],ok:'Correct. Password hashes readable by every user can be cracked offline (module 7).',hint:'ls -l /etc/passwd /etc/shadow /etc/sudoers'},
{q:'Which program in alice\'s sudo rules can start a shell?',ph:'program name',mode:'ci',ans:['less','/usr/bin/less'],ok:'Correct. Give alice log access through the adm group instead.',hint:'sudo -l -U alice'}]},
{t:'sort',title:'Prioritise the fixes',intro:'Order matters when you cannot fix everything today.',itemLabel:'Finding',options:['Fix today','Fix this week','Acceptable'],items:[
['/opt/backup/backup.sh is world-writable and run by root',0,'Any local account becomes root at 02:30. Trivial and certain.'],
['Kernel 6.8.0-31 with months of security updates pending',0,'Known local root bugs, some actively exploited. Patch and reboot.'],
['/usr/bin/python3.12 has cap_setuid',0,'Any script it runs can switch to root.'],
['/etc/shadow is world-readable',0,'Hashes can be copied and cracked offline.'],
['alice is in the docker group',1,'Root-equivalent. Move container control to a dedicated, tightly held account or rootless Docker.'],
['/usr/local/bin/netdiag is setuid root',1,'Needs a review; remove the bit unless it is justified and the code is audited.'],
['alice can run "systemctl restart nginx" through sudo without a password',2,'One exact command with fixed arguments.'],
['/usr/bin/passwd is setuid root',2,'Required so users can change their own passwords; part of the baseline.']]}]},
{id:'windows',title:'Windows: least privilege in practice',nav:'Windows',cols:true,blocks:[
{t:'html',h:`<ul><li><b>Daily accounts are standard users.</b> Microsoft recommends running as a standard user as the more secure way to run Windows (<a href="${UAC}">How UAC works</a>).</li>
<li><b>Turn on Administrator protection</b> on Windows 11 for anyone who must stay an admin: just-in-time elevation, no auto-elevation, and Windows Hello for each approval (<a href="${ADMP}">Microsoft Learn</a>).</li>
<li><b>Unique local admin passwords</b> with Windows LAPS, rotated automatically and stored in Active Directory or Microsoft Entra ID (<a href="${LAPS}">Microsoft Learn</a>).</li>
<li><b>Lock down what services run.</b> Service binaries, their folders and their registry keys must be writable only by administrators; quote service paths that contain spaces. Sysinternals AccessChk shows who can write what.</li>
<li><b>Separate admin accounts by tier</b> so a workstation admin cannot log on to servers or domain controllers (module 22).</li></ul>`},
{t:'html',h:`<h3>What to log and alert on</h3><div class="tablebox"><table class="stack"><thead><tr><th>Event</th><th>Meaning</th></tr></thead><tbody>
<tr><td class="mono">4732</td><td>A member was added to a security-enabled local group, such as Administrators.</td></tr>
<tr><td class="mono">4672</td><td>Special privileges assigned to a new logon: an admin-equivalent session started.</td></tr>
<tr><td class="mono">7045</td><td>A new service was installed (System log). Attackers install services to run as SYSTEM.</td></tr>
<tr><td class="mono">4688</td><td>Process creation; the Token Elevation Type field shows elevated processes.</td></tr>
<tr><td class="mono">auth.log</td><td>On Linux, every sudo use is logged with the user, working directory and full command.</td></tr></tbody></table></div><p class="mini">Event descriptions from Microsoft's security auditing reference; module 16 turns these into detection rules.</p>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Lynis',w:'An open-source security auditing tool for Linux, macOS and Unix systems.',h:'It runs hundreds of local checks (file permissions, sudo, kernel hardening, services, logging) and prints findings with suggestions and a hardening index.',c:['sudo lynis audit system','sudo lynis show details AUTH-9252'],r:'Warnings are the urgent items; suggestions are improvements. Each has a test ID you can look up.',sec:'A repeatable host audit that covers most of the lab\'s categories.',src:[['https://cisofy.com/lynis/','CISOfy Lynis']]},
{n:'visudo and sudo -l',w:'The safe way to edit sudo rules, and the way to see what they grant.',h:'visudo locks the file and checks syntax before saving, so a typo cannot lock everyone out. sudo -l -U user lists the commands a user may run.',c:['sudo visudo -c','sudo -l -U alice'],r:'Look for ALL, NOPASSWD, wildcards and programs that can start other programs.',sec:'Regular review of sudo rules is a core least-privilege control.',src:[[SUDOERS,'sudoers manual']]},
{n:'find, getcap and auditd',w:'Built-in Linux tools to inventory privileged files and watch for changes.',h:'find lists setuid and world-writable files; getcap lists capabilities; auditd records changes to watched files such as /etc/sudoers.',c:['find / -perm -4000 -type f 2>/dev/null','find / -xdev -type f -perm -0002 2>/dev/null','getcap -r / 2>/dev/null','sudo auditctl -w /etc/sudoers -p wa -k sudoers'],r:'Compare against a baseline from your approved image; anything new needs an owner and a reason.',sec:'Turns a one-off audit into continuous monitoring.',src:[[CAPS,'capabilities(7)'],['https://man7.org/linux/man-pages/man8/auditctl.8.html','auditctl(8)']]},
{n:'Sysinternals AccessChk',w:'A Microsoft command-line tool that shows the effective permissions on files, registry keys, services and more.',h:'It answers "who can write to this?" for any object, which is exactly the question for service binaries and folders.',c:['accesschk.exe -uwcqv "Authenticated Users" *','accesschk.exe -wus "Users" "C:\\Program Files"'],r:'Any write access for broad groups on a service or its files is a finding.',sec:'Finds weak service and file permissions before someone else does.',src:[['https://learn.microsoft.com/sysinternals/downloads/accesschk','Microsoft Learn: AccessChk']]},
{n:'Windows LAPS',w:'Built into Windows: unique, automatically rotated local administrator passwords.',h:'Each device generates a random password on a schedule and stores it in Active Directory or Microsoft Entra ID, readable only by authorized admins.',c:['Get-LapsADPassword -Identity web01 -AsPlainText','Reset-LapsPassword'],r:'Shows the current password, its expiry and the account name.',sec:'Stops one stolen local admin password from opening every machine.',src:[[LAPS,'Microsoft Learn: Windows LAPS']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'What does the setuid bit on a root-owned program do?',o:['Hides the file','Makes it run as root, whoever starts it','Prevents it from running','Encrypts it'],a:1,e:'That is why every setuid-root program needs a reason to exist.',s:CAPS},
{q:'Why is "bob ALL=(root) /usr/bin/vim /etc/hosts" risky?',o:['vim is slow','vim can start a shell, so bob effectively gets a root shell','/etc/hosts is secret','It is not risky'],a:1,e:'Use sudoedit, which keeps the editor running as bob.',s:SUDOERS},
{q:'A root cron job runs a script that every user can write. What is the risk?',o:['None','Any user can make root run their commands','Only the backup fails','The disk fills up'],a:1,e:'Privileged code must be writable only by administrators.',s:ATT('T1053')},
{q:'Which Windows feature gives each device a unique, rotated local admin password?',o:['BitLocker','Windows LAPS','SmartScreen','Defender Firewall'],a:1,e:'It defeats reuse of one local admin password across many machines.',s:LAPS},
{q:'What is new about Windows 11 Administrator protection compared with classic UAC?',o:['It removes the admin group','Elevation uses a temporary token from a hidden separate account, with no auto-elevation','It disables Windows Hello','It only works on servers'],a:1,e:'Admin rights exist only for the elevated process and are discarded afterwards.',s:ADMP},
{q:'Why does Docker warn about the docker group?',o:['It slows the system','It grants root-level privileges on the host','It disables logging','It exposes ports'],a:1,e:'Controlling the daemon means you can mount the host\'s files into a container.',s:DOCKER},
{q:'Which Windows event shows that someone was added to a local group such as Administrators?',o:['4624','4732','4104','1102'],a:1,e:'4732 covers security-enabled local groups.',s:'https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732'}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[SUDOERS,'sudo project','sudoers manual'],[CAPS,'Linux man-pages','capabilities(7)'],[DOCKER,'Docker','Linux post-installation steps (docker group warning)'],
[UAC,'Microsoft Learn','How User Account Control works'],[ADMP,'Microsoft Learn','Administrator protection'],[LAPS,'Microsoft Learn','What is Windows LAPS?'],['https://learn.microsoft.com/sysinternals/downloads/accesschk','Microsoft Learn','AccessChk'],
['https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732','Microsoft Learn','Event 4732'],['https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672','Microsoft Learn','Event 4672'],
[NVD('CVE-2021-4034'),'NVD','CVE-2021-4034 (PwnKit)'],[NVD('CVE-2024-1086'),'NVD','CVE-2024-1086 (nf_tables)'],
[ATT('T1068'),'MITRE ATT&CK T1068','Exploitation for Privilege Escalation'],[ATT('T1548'),'MITRE ATT&CK T1548','Abuse Elevation Control Mechanism'],[ATT('T1053'),'MITRE ATT&CK T1053','Scheduled Task/Job'],[ATT('T1574'),'MITRE ATT&CK T1574','Hijack Execution Flow'],[ATT('T1552'),'MITRE ATT&CK T1552','Unsecured Credentials'],
['https://cisofy.com/lynis/','CISOfy','Lynis']
]}]}
]});
}
