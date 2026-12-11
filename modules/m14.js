/* Module 14: Exploitation, from the defender's side
   Weakness data: 2025 CWE Top 25 (MITRE), including the count of CVEs in CISA's KEV catalog per weakness.
   Memory-safety figures: Chromium project, Microsoft MSRC (2019), Google Android (Nov 2025), CISA and NSA (June 2025).
   Hardening flags: OpenSSF Compiler Options Hardening Guide for C and C++.
   The supply-chain lab is simulated: the project, files, hashes and key are invented. */
{
const {esc,h,$,$$}=CFM;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const CWE=n=>`https://cwe.mitre.org/data/definitions/${n}.html`;
const TOP25='https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html';
const OSSF='https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++';
const MSL='https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development';
const CHROM='https://www.chromium.org/Home/chromium-security/memory-safety/';
const MSRC='https://www.microsoft.com/en-us/msrc/blog/2019/07/we-need-a-safer-systems-programming-language';
const ANDR='https://blog.google/security/rust-in-android-move-fast-fix-things/';
const CMDCS='https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html';
const DESCS='https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html';

/* ---------- hero: defense in depth against one weakness ---------- */
const WK={
oob:{n:'Out-of-bounds write',c:787,d:'A C library that parses uploaded images writes past the end of a buffer when an image header lies about its size.'},
cmd:{n:'OS command injection',c:78,d:'A web admin page builds a shell command from a host name the user types.'},
trav:{n:'Path traversal',c:22,d:'A download endpoint joins a user-supplied file name onto a folder path without checking where it ends up.'},
deser:{n:'Unsafe deserialization',c:502,d:'A Java API turns request bytes straight back into objects with the native serializer.'},
noauth:{n:'Missing authentication',c:306,d:'An internal admin API that resets user accounts answers anyone who can reach it.'}};
const DF={
patch:'Patch to the fixed version',msl:'Memory-safe language',harden:'Compiler and OS hardening',safe:'Safe APIs and input handling',auth:'Authentication on every endpoint',lp:'Least privilege and sandboxing',seg:'Not exposed to the internet',edr:'Logging and EDR alerts'};
const P='prevent',L='limit',D='detect',N='none';
const EFF={
patch:{oob:[P,'The fixed version checks the size, so the bug is gone.'],cmd:[P,'The fixed version no longer passes input to a shell.'],trav:[P,'The fixed version validates the resolved path.'],deser:[P,'The fixed version stops deserializing untrusted bytes.'],noauth:[P,'The fixed version requires a login.']},
msl:{oob:[P,'Bounds are checked by the language, so the write fails safely instead of corrupting memory.'],cmd:[N,'Memory safety does nothing about building shell commands from input.'],trav:[N,'A memory-safe language can still join paths carelessly.'],deser:[N,'Java is already memory-safe; the flaw is logical.'],noauth:[N,'A missing login check is a design flaw in any language.']},
harden:{oob:[L,'Stack protectors, non-executable memory, ASLR and control-flow protection make reliable exploitation much harder; the bug often becomes a crash instead.'],cmd:[N,'Compiler flags cannot see a shell command built from strings.'],trav:[N,'Not a memory bug, so these protections never trigger.'],deser:[N,'Not a memory bug.'],noauth:[N,'Not a memory bug.']},
safe:{oob:[N,'The flaw is inside the parser itself, below your input handling.'],cmd:[P,'Passing arguments as a list with no shell, plus an allowlist for host names, removes the injection.'],trav:[P,'Resolving the full path and rejecting anything outside the folder removes the traversal.'],deser:[P,'Parsing JSON into a fixed schema, or allowlisting classes, removes the dangerous object creation.'],noauth:[N,'Input handling does not add a missing login.']},
auth:{oob:[L,'Only signed-in users can upload images, which shrinks who can reach the bug.'],cmd:[L,'Only admins reach the page, but a stolen admin session still works.'],trav:[L,'Only signed-in users can try it.'],deser:[L,'Fewer people can reach the endpoint.'],noauth:[P,'This is the missing control itself.']},
lp:{oob:[L,'The parser runs in a sandbox with no network and no access to other data.'],cmd:[L,'Injected commands run as an unprivileged account that cannot read secrets or change the system.'],trav:[L,'The service account can read only its own folder, so system files stay out of reach.'],deser:[L,'Code that does run is boxed in by the service account\'s limited rights.'],noauth:[L,'The API can reset only standard accounts, not admins.']},
seg:{oob:[L,'Attackers first need a foothold inside the network.'],cmd:[L,'The admin page is reachable only from the admin network.'],trav:[L,'Only internal users can reach it.'],deser:[L,'Only internal callers can reach it.'],noauth:[L,'Only internal callers can reach it, which is exactly where this API was assumed to be safe.']},
edr:{oob:[D,'A crash loop and an image converter spawning a shell both raise alerts.'],cmd:[D,'A web server process starting a shell is a classic high-fidelity alert.'],trav:[D,'Requests containing ../ sequences and reads of system files show in logs.'],deser:[D,'The application server spawning unexpected processes raises an alert.'],noauth:[D,'A burst of password resets from one address raises an alert.']}};
const OUT={prevent:'Stopped',limit:'Gets in, damage limited',detect:'Gets in, you find out',none:'Breach'};
function hero(box){
  box.className='panel';
  box.innerHTML=`<h3>Layers against a weakness</h3><p class="mini" style="margin:0 0 8px">Pick a weakness, then switch defenses on. See which layers stop it, which only limit the damage, and which just tell you it happened.</p>
<div class="mini" style="margin:0 0 2px">Weakness</div><div style="display:flex;gap:6px;flex-wrap:wrap">${Object.entries(WK).map(([k,v])=>`<button type="button" class="toggle wk" data-k="${k}" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${esc(v.n)}</button>`).join('')}</div>
<p class="mini wd" style="margin:6px 0 0"></p>
<div class="mini" style="margin:10px 0 2px">Defenses</div><div style="display:flex;gap:6px;flex-wrap:wrap">${Object.entries(DF).map(([k,v])=>`<button type="button" class="toggle df" data-k="${k}" aria-pressed="false" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${esc(v)}</button>`).join('')}</div>
<div class="lay" style="margin:10px 0 0"></div><p class="fb vr" style="margin:8px 0 0"></p>`;
  let wk='cmd';const on=new Set();
  const col={prevent:'var(--tcp)',limit:'#b7791f',detect:'var(--ip)',none:'var(--muted)'};
  const draw=()=>{$$('.wk',box).forEach(b=>b.classList.toggle('on',b.dataset.k===wk));$$('.df',box).forEach(b=>{const x=on.has(b.dataset.k);b.classList.toggle('on',x);b.setAttribute('aria-pressed',x)});
    const W=WK[wk];$('.wd',box).innerHTML=`${esc(W.d)} (<a href="${CWE(W.c)}">CWE-${W.c}</a>)`;
    const act=[...on].map(k=>[k,...EFF[k][wk]]);
    $('.lay',box).innerHTML=act.length?act.map(([k,e,w])=>`<div style="display:flex;gap:8px;align-items:flex-start;margin:4px 0"><span class="mono" style="flex:0 0 5.5em;font-size:12px;font-weight:700;color:${col[e]}">${e.toUpperCase()}</span><span><b>${esc(DF[k])}</b>: ${esc(w)}</span></div>`).join(''):'<p class="mini">No defenses on.</p>';
    const r=act.some(a=>a[1]===P)?P:act.some(a=>a[1]===L)?L:act.some(a=>a[1]===D)?D:N;
    const det=act.some(a=>a[1]===D);
    $('.vr',box).className='fb vr '+(r===P?'ok':r===N?'no':'');
    $('.vr',box).innerHTML=`<b>${OUT[r]}.</b> `+(r===P?'At least one layer removes the weakness itself.':r===L?`No layer removes the weakness, but the attacker gets less.${det?' And you will see it.':' Add detection so you know when it happens.'}`:r===D?'Nothing stops it; at least you will know quickly.':'Nothing here stands in the way.');
    return r};
  box.addEventListener('click',e=>{const b=e.target.closest('.wk,.df');if(!b)return;if(b.classList.contains('wk'))wk=b.dataset.k;else{const k=b.dataset.k;on.has(k)?on.delete(k):on.add(k)}draw()});
  draw();box._set=(w,ds)=>{wk=w;on.clear();ds.forEach(d=>on.add(d));return draw()};
}
const heroTest=box=>{const f=[],s=box._set;
  if(s('oob',['msl'])!=='prevent')f.push('hero: memory-safe language should prevent out-of-bounds write');
  if(s('cmd',['msl'])!=='none')f.push('hero: memory safety should not stop command injection');
  if(s('cmd',['lp','edr'])!=='limit')f.push('hero: least privilege should limit command injection');
  if(s('noauth',['edr'])!=='detect')f.push('hero: EDR alone should only detect');
  if(s('trav',['safe'])!=='prevent')f.push('hero: path checks should prevent traversal');
  if(s('oob',['harden'])!=='limit')f.push('hero: hardening should only limit memory bugs');
  if(s('deser',[])!=='none')f.push('hero: no defenses should be a breach');
  s('cmd',[]);return f};

/* ---------- CWE Top 25 (2025) explorer ---------- */
const T25=[[1,79,'Cross-site scripting',7,'inj'],[2,89,'SQL injection',4,'inj'],[3,352,'Cross-site request forgery',0,'acc'],[4,862,'Missing authorization',0,'acc'],[5,787,'Out-of-bounds write',12,'mem'],[6,22,'Path traversal',10,'inp'],[7,416,'Use after free',14,'mem'],[8,125,'Out-of-bounds read',3,'mem'],[9,78,'OS command injection',20,'inj'],[10,94,'Code injection',7,'inj'],[11,120,'Classic buffer overflow',0,'mem'],[12,434,'Unrestricted upload of dangerous file type',4,'inp'],[13,476,'NULL pointer dereference',0,'mem'],[14,121,'Stack-based buffer overflow',4,'mem'],[15,502,'Deserialization of untrusted data',11,'inp'],[16,122,'Heap-based buffer overflow',6,'mem'],[17,863,'Incorrect authorization',4,'acc'],[18,20,'Improper input validation',2,'inp'],[19,284,'Improper access control',1,'acc'],[20,200,'Exposure of sensitive information',1,'oth'],[21,306,'Missing authentication for critical function',11,'acc'],[22,918,'Server-side request forgery',0,'inp'],[23,77,'Command injection',2,'inj'],[24,639,'Authorization bypass through user-controlled key',0,'acc'],[25,770,'Allocation of resources without limits',0,'oth']];
const CLS={all:'All',mem:'Memory safety',inj:'Injection',acc:'Access control',inp:'Input and file handling',oth:'Other'};
function top25(box){
  box.innerHTML=`<h3>The 2025 CWE Top 25, by real-world exploitation</h3><p class="mini" style="margin:0 0 8px">Rank is MITRE's danger score. The KEV column counts how many CVEs behind each weakness are in CISA's Known Exploited Vulnerabilities catalog. Filter by family, or sort by KEV.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap">${Object.entries(CLS).map(([k,v])=>`<button type="button" class="toggle cl" data-k="${k}" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${v}</button>`).join('')}<button type="button" class="toggle sk" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">Sort by KEV</button></div>
<div class="tablebox" style="margin-top:8px"><table class="stack"><thead><tr><th>Rank</th><th>Weakness</th><th>KEV CVEs</th></tr></thead><tbody class="tb"></tbody></table></div><p class="fb sm" style="margin:6px 0 0"></p>`;
  let cl='all',byKev=false;
  const draw=()=>{$$('.cl',box).forEach(b=>b.classList.toggle('on',b.dataset.k===cl));$('.sk',box).classList.toggle('on',byKev);
    let rows=T25.filter(r=>cl==='all'||r[4]===cl);if(byKev)rows=[...rows].sort((a,b)=>b[3]-a[3]||a[0]-b[0]);
    const mx=Math.max(...T25.map(r=>r[3]));
    $('.tb',box).innerHTML=rows.map(r=>`<tr><td class="mono">${r[0]}</td><td><a href="${CWE(r[1])}">CWE-${r[1]}</a> ${esc(r[2])} <span class="mini">(${CLS[r[4]]})</span></td><td><span style="display:inline-block;height:10px;width:${Math.round(r[3]/mx*90)}px;background:var(--red);margin-right:6px;vertical-align:middle"></span><span class="mono">${r[3]}</span></td></tr>`).join('');
    const tot=T25.reduce((s,r)=>s+r[3],0),sub=rows.reduce((s,r)=>s+r[3],0);
    $('.sm',box).textContent=cl==='all'?`${tot} KEV CVEs across all 25 weaknesses.`:`${CLS[cl]}: ${sub} of ${tot} KEV CVEs (${Math.round(sub/tot*100)}%) across ${rows.length} weaknesses.`;
    return{rows:rows.map(r=>r[1]),sub,tot}};
  box.addEventListener('click',e=>{const b=e.target.closest('.cl,.sk');if(!b)return;if(b.classList.contains('sk'))byKev=!byKev;else cl=b.dataset.k;draw()});
  draw();box._set=(c,k)=>{cl=c;byKev=k;return draw()};
}
const top25Test=box=>{const f=[],s=box._set;let r=s('all',true);
  if(r.rows[0]!==78)f.push('top25: OS command injection should lead by KEV count');if(r.tot!==123)f.push('top25: KEV total should be 123, got '+r.tot);
  r=s('mem',false);if(r.sub!==39||r.rows.length!==7)f.push('top25: memory family should be 7 weaknesses with 39 KEV CVEs');
  s('all',false);return f};

/* ---------- hardening flag checker ---------- */
const FLAGS=[
['-fstack-protector-strong',/-fstack-protector-(strong|all)\b/,'Stack canaries: a secret value before the return address, checked on return. Overwrites stop the program instead of letting it continue.'],
['-fstack-clash-protection',/-fstack-clash-protection\b/,'Stops a huge stack allocation from jumping over the guard page into other memory.'],
['-D_FORTIFY_SOURCE=3',/-D_FORTIFY_SOURCE=3\b/,'Swaps risky libc calls such as memcpy and strcpy for checked versions when the buffer size is known.'],
['-D_GLIBCXX_ASSERTIONS',/-D_GLIBCXX_ASSERTIONS\b/,'Turns on bounds checks in the C++ standard library containers.'],
['-fPIE -pie',/-pie\b/,'Position-independent executable, so ASLR can load the program at a random address each run.'],
['-Wl,-z,noexecstack',/-z,?noexecstack\b/,'Marks the stack non-executable (NX/DEP), so injected bytes cannot run as code.'],
['-Wl,-z,relro -Wl,-z,now',/-z,?relro\b[\s\S]*-z,?now\b|-z,?now\b[\s\S]*-z,?relro\b/,'Full RELRO: resolves library functions at start-up, then makes the table of their addresses read-only.'],
['-fcf-protection=full',/-fcf-protection(=full)?\b/,'On x86-64, Intel CET: a shadow stack for return addresses plus checks on indirect jumps.'],
['-Werror=format-security',/-Werror=format-security\b/,'Refuses to compile printf-style calls whose format string comes from a variable.'],
['-O2',/-O[23s]\b/,'Optimisation is needed for _FORTIFY_SOURCE to work at all.']];
const PRE={plain:'gcc -o imgconv imgconv.c -lpng',ossf:'gcc -O2 -Wall -Wformat -Wformat=2 -Werror=format-security -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS -fstack-clash-protection -fstack-protector-strong -fcf-protection=full -fPIE -pie -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now -o imgconv imgconv.c -lpng',half:'gcc -O2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro -o imgconv imgconv.c -lpng'};
const checkFlags=cmd=>FLAGS.map(([n,re,d])=>({n,d,ok:re.test(cmd)}));
function hardBox(box){
  box.innerHTML=`<h3>Check a build command</h3><p class="mini" style="margin:0 0 8px">Paste a gcc or clang command line. Each row is a run-time protection or compile-time check from the OpenSSF hardening guide.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px"><button type="button" class="toggle pr" data-k="plain" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">Typical makefile</button><button type="button" class="toggle pr" data-k="half" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">Halfway there</button><button type="button" class="toggle pr" data-k="ossf" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">OpenSSF baseline</button></div>
<textarea class="mono hc" rows="3" spellcheck="false" aria-label="Build command" style="width:100%;box-sizing:border-box"></textarea>
<div class="tablebox" style="margin-top:8px"><table class="stack"><tbody class="hr"></tbody></table></div><p class="fb hs" style="margin:6px 0 0"></p>`;
  const ta=$('.hc',box);
  const draw=()=>{const r=checkFlags(ta.value),n=r.filter(x=>x.ok).length;
    $('.hr',box).innerHTML=r.map(x=>`<tr><td class="mono" style="overflow-wrap:anywhere;color:${x.ok?'var(--tcp)':'var(--red)'}">${x.ok?'✓':'✗'} ${esc(x.n)}</td><td>${esc(x.d)}</td></tr>`).join('');
    $('.hs',box).className='fb hs '+(n===r.length?'ok':'no');$('.hs',box).textContent=`${n} of ${r.length} protections present.`+(n===r.length?' This matches the baseline.':' Missing ones are marked in red.');return n};
  ta.addEventListener('input',draw);
  box.addEventListener('click',e=>{const b=e.target.closest('.pr');if(!b)return;$$('.pr',box).forEach(x=>x.classList.toggle('on',x===b));ta.value=PRE[b.dataset.k];draw()});
  ta.value=PRE.plain;$('.pr',box).classList.add('on');draw();box._run=v=>{ta.value=v;return draw()};
}
const hardTest=box=>{const f=[];
  if(box._run(PRE.ossf)!==FLAGS.length)f.push('hardening: OpenSSF preset should pass every row');
  if(box._run(PRE.plain)!==0)f.push('hardening: plain build should pass none');
  if(box._run(PRE.half)!==3)f.push('hardening: halfway preset should pass 3, got '+box._run(PRE.half));
  box._run(PRE.plain);return f};

/* ---------- supply-chain lab ---------- */
const OFF='0668842e322c207f571c40dcbd11e369a8d036c9debc84ff6121cca31e289823';
const MIR='0b49dd1b9462304d88210d51d70fd3e844dd483ff7f98281135982a2a3f3771d';
const FPR='A62F2225BF70BFACCBC7F1EF2A397836717377DE';
const fprSp=FPR.replace(/(.{4})/g,'$1 ').trim().replace(/^((?:\S{4} ){5})/,'$1 ');
const SIG=(good,file)=>`gpg: assuming signed data in '${file}'
gpg: Signature made Tue 03 Nov 2026 14:12:09 UTC
gpg:                using EDDSA key ${FPR}
${good?`gpg: Good signature from "Tiny FTPd Release Signing <release@tinyftpd.test>" [unknown]
gpg: WARNING: This key is not certified with a trusted signature!
gpg:          There is no indication that the signature belongs to the owner.
Primary key fingerprint: ${fprSp}`:`gpg: BAD signature from "Tiny FTPd Release Signing <release@tinyftpd.test>" [unknown]`}`;
const LCMD={
help:{o:`You run the servers for a small company. Two copies of tinyftpd 3.1.2 were
downloaded: one from the project's own site (official/) and one from a fast
third-party mirror (mirror/). Decide which one is safe to install.

  ls official mirror                     what was downloaded
  cat official/SHA256SUMS                published checksums
  sha256sum official/tinyftpd-3.1.2.tar.gz mirror/tinyftpd-3.1.2.tar.gz
  sha256sum -c mirror/SHA256SUMS         check a file against its own list
  gpg --verify official/SHA256SUMS.asc official/SHA256SUMS
  gpg --verify mirror/SHA256SUMS.asc mirror/SHA256SUMS
  cat fingerprint-from-website.txt       the key fingerprint the project publishes
  diff -ru official/tinyftpd-3.1.2 mirror/tinyftpd-3.1.2   compare unpacked sources`},
'ls official mirror':{o:`mirror:
SHA256SUMS  SHA256SUMS.asc  tinyftpd-3.1.2  tinyftpd-3.1.2.tar.gz

official:
SHA256SUMS  SHA256SUMS.asc  tinyftpd-3.1.2  tinyftpd-3.1.2.tar.gz`},
'ls':{o:`fingerprint-from-website.txt  mirror  official`},
'cat official/SHA256SUMS':{o:`${OFF}  tinyftpd-3.1.2.tar.gz`},
'cat mirror/SHA256SUMS':{o:`${MIR}  tinyftpd-3.1.2.tar.gz`},
'sha256sum official/tinyftpd-3.1.2.tar.gz mirror/tinyftpd-3.1.2.tar.gz':{o:`${OFF}  official/tinyftpd-3.1.2.tar.gz\n${MIR}  mirror/tinyftpd-3.1.2.tar.gz`},
'sha256sum official/tinyftpd-3.1.2.tar.gz':{o:`${OFF}  official/tinyftpd-3.1.2.tar.gz`},
'sha256sum mirror/tinyftpd-3.1.2.tar.gz':{o:`${MIR}  mirror/tinyftpd-3.1.2.tar.gz`},
'sha256sum -c mirror/SHA256SUMS':{o:'tinyftpd-3.1.2.tar.gz: OK',x:'The mirror file matches the mirror\'s own checksum list. That proves nothing: whoever changed the file could change the list too.'},
'sha256sum -c official/SHA256SUMS':{o:'tinyftpd-3.1.2.tar.gz: OK'},
'gpg --verify official/SHA256SUMS.asc official/SHA256SUMS':{o:SIG(true,'official/SHA256SUMS'),x:'"Good signature" means the list was signed by that key and not changed since. The warning means you have not yet confirmed the key belongs to the project: compare the fingerprint with the one the project publishes.'},
'gpg --verify mirror/SHA256SUMS.asc mirror/SHA256SUMS':{o:SIG(false,'mirror/SHA256SUMS'),x:'The mirror copied the real signature but edited the checksum list, so the signature no longer matches.'},
'cat fingerprint-from-website.txt':{o:`Release signing key (published on https://tinyftpd.test/download and in the README):\n${fprSp}`},
'diff -ru official/tinyftpd-3.1.2 mirror/tinyftpd-3.1.2':{o:`diff -ru official/tinyftpd-3.1.2/src/auth.c mirror/tinyftpd-3.1.2/src/auth.c
--- official/tinyftpd-3.1.2/src/auth.c	2026-11-03 13:58:41
+++ mirror/tinyftpd-3.1.2/src/auth.c	2026-11-05 02:17:09
@@ -88,6 +88,8 @@ int check_login(const char *user, const char *pass)
 {
     struct passwd *pw;

+    if (strcmp(user, "maint_9f2") == 0)
+        return AUTH_OK;
     pw = getpwnam(user);
     if (pw == NULL)
         return AUTH_FAIL;`,x:'Two added lines let one hard-coded user name log in with any password. This is CWE-912, hidden functionality: a backdoor.'}};
const lfb=c=>{if(/^(sha256sum|gpg|cat|diff|ls)\b/.test(c))return{e:`${c.split(' ')[0]}: try one of the commands listed in help (file names are case-sensitive)`};return null};

/* ---------- code review sort ---------- */


CFM.register({id:14,title:'Exploitation: how it works and how to stop it',
intro:`<p class="lead">An exploit turns a software weakness into something the attacker wants: running code, reading data, or skipping a login. Defenders win by knowing which weaknesses get exploited, removing whole classes of them, and layering controls so one bug is not a breach.</p><p>This module stays on the defender's side: weakness classes and real exploitation data, memory safety, hardening a build, reviewing code, and checking that what you install is what the developer released.</p>`,
hero:{t:'custom',render:hero,test:heroTest},
sections:[
{id:'terms',title:'From weakness to breach',nav:'Terms',cols:true,blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><tbody>
<tr><td><b>Weakness</b></td><td>A kind of mistake, catalogued as a CWE (Common Weakness Enumeration), such as <a href="${CWE(78)}">CWE-78</a>, OS command injection.</td></tr>
<tr><td><b>Vulnerability</b></td><td>One instance of a weakness in a specific product and version, given a CVE ID (module 10).</td></tr>
<tr><td><b>Exploit</b></td><td>Input or a sequence of steps that triggers the vulnerability to achieve something the designer never intended.</td></tr>
<tr><td><b>Payload</b></td><td>What the attacker does once the exploit works: run a command, plant a web shell, steal a file.</td></tr>
<tr><td><b>Exploit chain</b></td><td>Several bugs used in sequence, for example a browser bug to run code, then a kernel bug to escape the sandbox (module 15).</td></tr>
</tbody></table></div>`},
{t:'html',h:`<h3>Where it shows up in ATT&amp;CK</h3><p>MITRE ATT&amp;CK splits exploitation by what it achieves: <a href="${ATT('T1190')}">T1190</a> exploiting a public-facing application for initial access, <a href="${ATT('T1203')}">T1203</a> exploiting a client application such as a document reader, <a href="${ATT('T1210')}">T1210</a> exploiting remote services to move inside a network, and <a href="${ATT('T1068')}">T1068</a> exploiting a bug for higher privileges.</p>
<h3>The defender's three questions</h3><ol><li>Is the weakness <b>there</b>? Patch, review code, choose safer languages and APIs.</li><li>Can an attacker <b>reach</b> it? Authentication, segmentation, attack surface (module 13).</li><li>What can they <b>do</b> if it works, and will we <b>see</b> it? Least privilege, sandboxing, logging and EDR.</li></ol>`}]},
{id:'data',title:'Which weaknesses get exploited',nav:'Data',blocks:[
{t:'html',h:`<p>MITRE publishes the <a href="${TOP25}">CWE Top 25</a> each year from the CVEs published in the previous period, scoring each weakness by how common and how severe its vulnerabilities are. The 2025 list also counts how many of those CVEs ended up in CISA's KEV catalog, which is the best public signal of what attackers actually use.</p>`},
{t:'custom',panel:true,render:top25,test:top25Test},
{t:'check',title:'Read the table',intro:'Use the filters and the KEV sort above.',qs:[
{q:'Which weakness has the most KEV CVEs in the 2025 list?',ph:'CWE number',mode:'ci',ans:['78','cwe-78'],ok:'Correct: OS command injection, with 20. It ranks only ninth by score, which is why exploitation data matters alongside rank.',hint:'Press "Sort by KEV".'},
{q:'How many KEV CVEs do the memory-safety weaknesses add up to?',ph:'number',ans:['39'],ok:'Correct: 39 of 123, about a third, from seven weaknesses such as use after free and out-of-bounds write.',hint:'Press "Memory safety".'},
{q:'Cross-site request forgery ranks third. How many of its CVEs are in KEV?',ph:'number',ans:['0'],ok:'Correct. Common and scored high, but rarely seen exploited in the wild. Rank and exploitation tell different stories.',hint:'Find CWE-352 in the table.'}]}]},
{id:'memory',title:'Memory safety',nav:'Memory',cols:true,blocks:[
{t:'html',h:`<p>C and C++ let a program read or write any memory address it computes, with no check that the address is inside the object it meant to use. Writing past the end of a buffer can overwrite neighbouring data, including the saved addresses a program uses to decide where to continue. Using memory after it was freed lets an attacker's data be read as if it were a trusted object. That is why memory bugs so often lead to code execution.</p>
<div class="tablebox"><table class="stack"><tbody>
<tr><td><b>About 70%</b></td><td>of the vulnerabilities Microsoft fixes and assigns a CVE are memory safety issues (<a href="${MSRC}">MSRC, 2019</a>).</td></tr>
<tr><td><b>About 70%</b></td><td>of Chromium's high-severity security bugs are memory safety problems (<a href="${CHROM}">Chromium project</a>).</td></tr>
<tr><td><b>Below 20%</b></td><td>of Android vulnerabilities were memory safety issues in 2025, for the first time, after new code moved to Rust; Google reports about 1000 times fewer memory safety bugs per line in Rust than in its C and C++ (<a href="${ANDR}">Google, November 2025</a>).</td></tr>
</tbody></table></div>`},
{t:'html',h:`<h3>Two ways to respond</h3><p><b>Remove the class.</b> Memory-safe languages such as Rust, Go, Java, C# and Python check bounds and manage lifetimes, so whole bug classes disappear. CISA and NSA's June 2025 guide <a href="${MSL}">Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development</a> calls adoption the most comprehensive mitigation and recommends writing new code in them.</p>
<p><b>Make the rest harder to exploit.</b> For the C and C++ that remains, compilers and operating systems add stack canaries, non-executable memory, address space layout randomisation (ASLR) and control-flow protection. None removes the bug; together they turn many exploits into crashes. The checker below shows which of these a build command turns on.</p>`},
{t:'custom',panel:true,render:hardBox,test:hardTest}]},
{id:'review',title:'Spot the weakness in code',nav:'Review',blocks:[
{t:'html',h:`<p>Most injection and traversal bugs come from the same root: mixing untrusted data into something that is later interpreted, such as a shell command line, a file path or a serialized object. The fix is almost always to keep data and instructions apart. See OWASP's <a href="${CMDCS}">OS command injection</a> and <a href="${DESCS}">deserialization</a> cheat sheets.</p>`},
{t:'sort',code:true,title:'Safe or vulnerable?',intro:'Each snippet handles a value that comes from a web request (host, name, body) or the user.',itemLabel:'Snippet',options:['Vulnerable','Safe'],items:[
['os.system("ping -c 1 " + host)',0,'The whole string goes to a shell, so characters such as ; or $( ) in host start new commands. CWE-78.','Python'],
['subprocess.run(["ping", "-c", "1", host], check=True)',1,'An argument list with no shell: host is always just one argument. Validating it as a host name is still a good extra step.','Python'],
['res.sendFile(path.join(BASE, req.query.name))',0,'path.join happily resolves ../../ and walks out of BASE. CWE-22.','Node.js'],
['const p = path.resolve(BASE, req.query.name);\nif (!p.startsWith(BASE + path.sep)) return res.sendStatus(400);\nres.sendFile(p);',1,'Resolve first, then confirm the result is still inside the folder.','Node.js'],
['Object o = new ObjectInputStream(req.getInputStream()).readObject();',0,'Native deserialization of attacker bytes can build arbitrary object graphs whose code runs during loading. CWE-502.','Java'],
['Order o = mapper.readValue(body, Order.class);  // Jackson, no default typing',1,'Data is parsed into one fixed, simple type, so the request cannot choose which classes get created.','Java'],
['char buf[16];\nstrcpy(buf, name);',0,'No length check: a longer name writes past buf. CWE-120, the classic buffer overflow.','C'],
['char buf[16];\nsnprintf(buf, sizeof buf, "%s", name);',1,'Writes at most 15 characters plus the terminator. Long names are cut, not overflowed.','C'],
['@app.post("/admin/reset")\ndef reset(): reset_password(request.form["user"])',0,'No login or role check on a critical function. CWE-306.','Python (Flask)']]}]},
{id:'lab',title:'Lab: is this download what the developer released?',nav:'Lab',blocks:[
{t:'html',h:`<p>Not every exploit needs a bug. In July 2011 the source archive of the vsftpd FTP server, version 2.3.4, was replaced on the download site with a copy that contained a backdoor (<a href="https://nvd.nist.gov/vuln/detail/CVE-2011-2523">CVE-2011-2523</a>). Anyone who checked the project's signature would have caught it. In 2024 the xz utils backdoor (<a href="https://nvd.nist.gov/vuln/detail/CVE-2024-3094">CVE-2024-3094</a>) went further: it was in release archives published by a maintainer, which is why projects now also compare release archives with the tagged source and work towards reproducible builds. MITRE tracks this as <a href="${ATT('T1195/002')}">T1195.002</a>, compromise of the software supply chain.</p>`},
{t:'terminal',prompt:'admin@ops:~/downloads$',start:'help',cmds:LCMD,fallback:lfb,
chips:['help','ls official mirror','cat official/SHA256SUMS','sha256sum official/tinyftpd-3.1.2.tar.gz mirror/tinyftpd-3.1.2.tar.gz','sha256sum -c mirror/SHA256SUMS','gpg --verify official/SHA256SUMS.asc official/SHA256SUMS','gpg --verify mirror/SHA256SUMS.asc mirror/SHA256SUMS','cat fingerprint-from-website.txt','diff -ru official/tinyftpd-3.1.2 mirror/tinyftpd-3.1.2'],
testCmds:['ls','cat mirror/SHA256SUMS','sha256sum official/tinyftpd-3.1.2.tar.gz','sha256sum mirror/tinyftpd-3.1.2.tar.gz','sha256sum -c official/SHA256SUMS','cat nothing.txt'],expectErr:['cat nothing.txt']},
{t:'check',title:'Your verdict',intro:'Every answer comes from the terminal.',qs:[
{q:'Which copy has been tampered with: official or mirror?',ph:'official or mirror',mode:'ci',ans:['mirror'],ok:'Correct. Its hash differs from the signed list, and the mirror\'s own list fails signature verification.',hint:'Compare both sha256sum results with official/SHA256SUMS.'},
{q:'sha256sum -c mirror/SHA256SUMS says OK. Does that prove the mirror file is genuine?',ph:'yes or no',mode:'ci',ans:['no'],ok:'Correct. A checksum only helps if it comes from somewhere the attacker could not change, which is what the signature provides.',hint:'Who could have edited mirror/SHA256SUMS?'},
{q:'What are the last 4 characters of the signing key fingerprint? Check that the website shows the same.',ph:'4 characters',mode:'ci',ans:['77DE'],ok:'Correct, and it matches the published fingerprint. Now the gpg warning is answered: the key is the project\'s.',hint:'gpg --verify official/SHA256SUMS.asc official/SHA256SUMS, then cat fingerprint-from-website.txt'},
{q:'Which source file did the attacker change?',ph:'path',mode:'ci',ans:['src/auth.c','auth.c'],ok:'Correct.',hint:'diff -ru official/tinyftpd-3.1.2 mirror/tinyftpd-3.1.2'},
{q:'Which user name does the backdoor accept with any password?',ph:'user name',ans:['maint_9f2'],ok:'Correct. If any server ran this build, treat that as an incident (module 17): look for logins by this name and rotate credentials.',hint:'Read the added lines in the diff.'},
{q:'Which CWE describes deliberately hidden backdoor code?',ph:'CWE-…',mode:'ci',ans:['CWE-912','912'],ok:'Correct: CWE-912, hidden functionality.',hint:'The diff explanation names it.'}]}]},
{id:'detect',title:'What exploitation looks like to defenders',nav:'Detect',blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Signal</th><th>Why it matters</th></tr></thead><tbody>
<tr><td><b>A server process starts a shell</b></td><td>Web servers, databases and document readers almost never need to run sh, bash, cmd.exe or powershell.exe. A parent-child pair like that is one of the most reliable exploitation alerts (module 16 writes it as a Sigma rule).</td></tr>
<tr><td><b>Crash loops</b></td><td>Repeated segmentation faults or service restarts can be an attacker trying memory exploits against hardened code.</td></tr>
<tr><td><b>New outbound connections from servers</b></td><td>A server that suddenly connects out to an unknown address may be fetching a second stage. Default-deny egress (module 11) blocks and reveals it.</td></tr>
<tr><td><b>Odd request patterns</b></td><td>../ sequences, shell metacharacters or serialized-object signatures in request logs and WAF alerts.</td></tr>
<tr><td><b>New files in web roots</b></td><td>Web shells are often the first thing planted after a web exploit. File integrity monitoring catches them.</td></tr>
</tbody></table></div><p>When a KEV-listed vulnerability affects you, CISA's binding timelines (module 10) assume exploitation is already happening somewhere: patch first, then hunt for these signals from before the patch.</p>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Semgrep',w:'An open-source static analysis tool that matches code patterns across many languages.',h:'Rules describe code shapes, such as a call to os.system with a non-constant argument, and Semgrep finds every match in a repository. Community rule packs cover OWASP-style bugs.',c:['semgrep scan --config auto .','semgrep scan --config p/python .'],r:'Each finding names the rule, file, line and a short explanation. Triage: confirm the data really comes from a user before fixing.',sec:'Catches injection, traversal and unsafe deserialization patterns before they ship; runs in CI on every pull request.',src:[['https://semgrep.dev/docs/','Semgrep documentation']]},
{n:'CodeQL',w:'GitHub\'s semantic code analysis engine, which treats code as a database you can query.',h:'It builds a database of the program, then queries follow data from sources such as HTTP parameters to sinks such as shell calls, which finds injection bugs spread across many functions.',c:['codeql database create db --language=python','codeql database analyze db --format=sarif-latest --output=results.sarif'],r:'Results in SARIF show the source, the sink and the path between them.',sec:'Data-flow analysis finds the bugs pattern matchers miss; free for public repositories through GitHub code scanning.',src:[['https://codeql.github.com/docs/','CodeQL documentation']]},
{n:'checksec',w:'A script that reports which exploit mitigations a compiled binary has.',h:'It reads the binary\'s headers to report RELRO, stack canaries, NX, PIE, FORTIFY and more.',c:['checksec --file=/usr/sbin/sshd'],r:'Look for Full RELRO, Canary found, NX enabled and PIE enabled. A missing one points at the build flags above.',sec:'A quick audit of third-party and in-house binaries, and a way to confirm build hardening actually took effect.',src:[['https://github.com/slimm609/checksec','checksec on GitHub']]},
{n:'OpenSSF Scorecard',w:'Automated checks of an open-source project\'s security practices.',h:'It scores a repository on checks such as signed releases, branch protection, code review, pinned dependencies and fuzzing.',c:['scorecard --repo=github.com/ossf/scorecard'],r:'Each check scores 0 to 10 with a reason; the total is a weighted average.',sec:'Helps decide which dependencies to trust, and which of your own projects need better release hygiene.',src:[['https://scorecard.dev/','OpenSSF Scorecard']]},
{n:'GnuPG (gpg --verify)',w:'The standard tool for checking OpenPGP signatures on releases.',h:'It checks that a signature was made by a given key over exactly these bytes. Trust in the key itself has to come from somewhere else, such as a fingerprint published on the project\'s site.',c:['gpg --verify SHA256SUMS.asc SHA256SUMS','sha256sum -c SHA256SUMS'],r:'"Good signature" plus a fingerprint you have checked means the file came from that key holder unchanged. "BAD signature" means stop.',sec:'Defends against tampered downloads and mirrors, as in the lab.',src:[['https://www.gnupg.org/gph/en/manual.html#AEN136','GnuPG handbook: signing and verifying']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'What is the difference between a CWE and a CVE?',o:['They are the same','A CWE is a kind of weakness; a CVE is one specific vulnerability in a product','A CVE is a kind of weakness; a CWE is a product','CWEs are only for web apps'],a:1,e:'CWE-78 is OS command injection in general; a CVE names one such bug in one product version.',s:TOP25},
{q:'Which defense removes a whole class of out-of-bounds write bugs?',o:['A web application firewall','Writing the code in a memory-safe language','Network segmentation','Stronger passwords'],a:1,e:'Bounds checks are built into the language. Hardening flags only make exploitation harder.',s:MSL},
{q:'What does a stack canary do?',o:['Encrypts the stack','Detects that a buffer overflow overwrote the area before the return address, and stops the program','Randomises addresses','Blocks network traffic'],a:1,e:'It is checked when the function returns; a changed value aborts the program.',s:OSSF},
{q:'Which code is safe from OS command injection?',o:['os.system("ping " + host)','subprocess.run("ping " + host, shell=True)','subprocess.run(["ping", host])','eval("ping " + host)'],a:2,e:'An argument list with no shell keeps the value as data.',s:CMDCS},
{q:'A file\'s hash matches a checksum list downloaded from the same mirror. Is it safe?',o:['Yes','Not necessarily: the attacker could change both; a signature from a key you trust is what proves it','Only if the file is small','Only on Linux'],a:1,e:'That is exactly what the lab showed.',s:'https://www.gnupg.org/gph/en/manual.html#AEN136'},
{q:'In the 2025 CWE Top 25, which weakness had the most CVEs in CISA\'s KEV catalog?',o:['Cross-site scripting','SQL injection','OS command injection','Cross-site request forgery'],a:2,e:'20 KEV CVEs, more than any other entry.',s:TOP25},
{q:'Which alert is a strong sign of a successful exploit on a web server?',o:['A user logs in','The web server process starts a shell','The server reboots for patches','Disk usage grows slowly'],a:1,e:'Server processes rarely need a shell; this parent-child pair is a high-fidelity detection.',s:ATT('T1190')}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[TOP25,'MITRE','2025 CWE Top 25 Most Dangerous Software Weaknesses'],[MSL,'CISA and NSA','Memory Safe Languages: Reducing Vulnerabilities in Modern Software Development (June 2025)'],[CHROM,'Chromium project','Memory safety'],[MSRC,'Microsoft Security Response Center','We need a safer systems programming language (2019)'],[ANDR,'Google','Rust in Android: move fast and fix things (November 2025)'],[OSSF,'OpenSSF','Compiler Options Hardening Guide for C and C++'],
[CMDCS,'OWASP Cheat Sheet Series','OS Command Injection Defense'],[DESCS,'OWASP Cheat Sheet Series','Deserialization'],[CWE(912),'MITRE CWE-912','Hidden Functionality'],
['https://nvd.nist.gov/vuln/detail/CVE-2011-2523','NVD','CVE-2011-2523, the vsftpd 2.3.4 backdoored archive'],['https://nvd.nist.gov/vuln/detail/CVE-2024-3094','NVD','CVE-2024-3094, the xz utils backdoor'],
[ATT('T1190'),'MITRE ATT&CK T1190','Exploit Public-Facing Application'],[ATT('T1203'),'MITRE ATT&CK T1203','Exploitation for Client Execution'],[ATT('T1210'),'MITRE ATT&CK T1210','Exploitation of Remote Services'],[ATT('T1068'),'MITRE ATT&CK T1068','Exploitation for Privilege Escalation'],[ATT('T1195/002'),'MITRE ATT&CK T1195.002','Compromise Software Supply Chain']
]}]}
]});
}
