/* Module 8: Identity, MFA and OAuth
   TOTP and PKCE values are computed live (Web Crypto and CFM.sha256) and checked against the RFC test vectors.
   The lab JWT is a real HS256 token; signatures are computed and verified live with CFM.hmac256. */
{
const {esc,h,$,$$}=CFM;
const RFC=n=>`https://www.rfc-editor.org/rfc/rfc${n}`;
const B63='https://pages.nist.gov/800-63-4/sp800-63b.html';
const B63PDF='https://csrc.nist.gov/pubs/sp/800/63/b/4/final';
const ATT=(t,s)=>`https://attack.mitre.org/techniques/${t}/${s?s+'/':''}`;
const OIDC='https://openid.net/specs/openid-connect-core-1_0.html';
const subtle=globalThis.crypto&&crypto.subtle;
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');

/* ---------- base32 (RFC 4648) for TOTP secrets ---------- */
const A32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32dec=s=>{s=s.toUpperCase().replace(/[^A-Z2-7]/g,'');let bits=0,v=0;const o=[];for(const c of s){v=(v<<5)|A32.indexOf(c);bits+=5;if(bits>=8){o.push((v>>>(bits-8))&255);bits-=8}}return new Uint8Array(o)};
const b32enc=b=>{let bits=0,v=0,o='';for(const x of b){v=(v<<8)|x;bits+=8;while(bits>=5){o+=A32[(v>>>(bits-5))&31];bits-=5}}if(bits)o+=A32[(v<<(5-bits))&31];return o};

/* TOTP (RFC 6238) on top of HOTP (RFC 4226), HMAC-SHA-1 through Web Crypto */
async function totp(key,unix,digits=6){
  const T=Math.floor(unix/30),c=new Uint8Array(8);let x=T;for(let i=7;i>=0;i--){c[i]=x%256;x=Math.floor(x/256)}
  const k=await subtle.importKey('raw',key,{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const mac=new Uint8Array(await subtle.sign('HMAC',k,c)),off=mac[19]&15;
  const bin=((mac[off]&0x7f)<<24)|(mac[off+1]<<16)|(mac[off+2]<<8)|mac[off+3];
  return{T,mac:hex(mac),off,bin,code:String(bin%10**digits).padStart(digits,'0')};
}

/* ---------- hero: authenticator lab ---------- */
function auth(box){
  box.className='panel';
  box.innerHTML=`<h3>Authenticator lab</h3><div class="btns" role="tablist" style="margin:0 0 10px"><button type="button" class="toggle on" data-tab="t">TOTP code</button><button type="button" class="toggle" data-tab="p">PKCE</button></div>
<div data-p="t"><p class="mini" style="margin:0 0 8px">This is exactly what an authenticator app does every 30 seconds (<a href="${RFC(6238)}">RFC 6238</a>). The secret is what the QR code carries when you enroll.</p>
<div class="q"><label class="mini">Shared secret (base32) <input type="text" class="sec mono" value="JBSWY3DPEHPK3PXP"></label></div><div class="btns"><button type="button" class="nsec">New random secret</button></div>
<div class="big mono code" aria-live="polite" style="margin:10px 0 4px;letter-spacing:.08em">------</div><div class="mini left"></div><pre class="hex work" style="white-space:pre-wrap;word-break:break-all"></pre></div>
<div data-p="p" hidden><p class="mini" style="margin:0 0 8px">PKCE (<a href="${RFC(7636)}">RFC 7636</a>) stops a stolen authorization code from being redeemed: only the app that made the secret verifier can finish the login.</p>
<div class="btns"><button type="button" class="go nv">New code_verifier</button></div><pre class="hex po" style="white-space:pre-wrap;word-break:break-all"></pre><div class="fb pv"></div></div>`;
  $$('[data-tab]',box).forEach(b=>b.onclick=()=>{$$('[data-tab]',box).forEach(x=>x.classList.toggle('on',x===b));$$('[data-p]',box).forEach(p=>p.hidden=p.dataset.p!==b.dataset.tab)});
  const tick=async()=>{
    if(!box.isConnected){clearInterval(iv);return}
    if(!subtle){$('.work',box).textContent='Web Crypto is not available on this page.';return}
    const key=b32dec($('.sec',box).value);if(!key.length){$('.code',box).textContent='------';$('.work',box).textContent='Enter a base32 secret (letters A to Z and digits 2 to 7).';return}
    const now=Date.now()/1000,r=await totp(key,now);
    $('.code',box).textContent=r.code;$('.left',box).textContent=`Valid for ${30-Math.floor(now%30)} more seconds`;
    $('.work',box).textContent=`1. Counter T = floor(${Math.floor(now)} / 30) = ${r.T}\n2. HMAC-SHA-1(secret, T as 8 bytes) =\n   ${r.mac}\n3. Last nibble is ${r.mac.slice(-1)}, so offset = ${r.off}. Take 4 bytes there: ${r.mac.slice(r.off*2,r.off*2+8)}\n4. Clear the top bit: ${r.bin}\n5. ${r.bin} mod 1,000,000 = ${r.code}\nThe server does the same sum with its copy of the secret. A phishing page can ask you for this code and use it within the 30 seconds.`;
  };
  const iv=setInterval(tick,1000);
  $('.sec',box).addEventListener('input',tick);
  $('.nsec',box).onclick=()=>{$('.sec',box).value=b32enc(crypto.getRandomValues(new Uint8Array(20)));tick()};
  const pkce=(verifier)=>{const ch=CFM.b64u.hexToB64u(CFM.sha256(verifier));$('.po',box).textContent=`code_verifier (kept secret by the app)\n${verifier}\n\ncode_challenge = BASE64URL(SHA-256(code_verifier))\n${ch}\n\nGET /authorize?response_type=code&client_id=shop-web\n  &redirect_uri=https://shop.test/callback&scope=openid profile\n  &state=…&code_challenge=${ch}\n  &code_challenge_method=S256`;$('.pv',box).textContent='Later the app sends the verifier with the code to /token. The server hashes it and compares with the challenge it stored. An attacker who intercepted the code has no verifier.';return ch};
  $('.nv',box).onclick=()=>pkce(CFM.b64u.enc(crypto.getRandomValues(new Uint8Array(32))));
  box._api={totp,pkce};
  tick();pkce('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk');
}
const authTest=async box=>{const f=[],A=box._api;if(!subtle)return['auth: Web Crypto unavailable'];
  const k=new TextEncoder().encode('12345678901234567890');
  if((await A.totp(k,59,8)).code!=='94287082')f.push('auth: TOTP does not match RFC 6238 vector at T=59');
  if((await A.totp(k,1111111109,8)).code!=='07081804')f.push('auth: TOTP does not match RFC 6238 vector at T=1111111109');
  if(A.pkce('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')!=='E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')f.push('auth: PKCE does not match RFC 7636 appendix B');
  if(b32enc(b32dec('JBSWY3DPEHPK3PXP'))!=='JBSWY3DPEHPK3PXP')f.push('auth: base32 round trip failed');
  await new Promise(r=>setTimeout(r,50));if(!/^\d{6}$/.test($('.code',box).textContent))f.push('auth: live code not shown');return f};

/* ---------- password policy checker (SP 800-63B-4) ---------- */
const BLOCK=['password','password1','password123','123456','12345678','123456789','1234567890','qwerty','qwerty123','qwertyuiop','letmein','welcome','welcome1','iloveyou','admin','admin123','monkey','dragon','football','baseball','sunshine','princess','trustno1','p@ssw0rd','p@ssw0rd1','p@ssw0rd1!','passw0rd','summer2026!','winter2026!','spring2026!','autumn2026!','changeme','abc123','111111','000000','shop2026','shop.test','shoptest','mia','mia2026','correct horse battery staple','passwordpassword'];
function pwcheck(box){
  box.innerHTML=`<h3>Test a password against NIST's rules</h3><p class="mini">Typed text stays in this page. Try <code>P@ssw0rd1!</code>, then <code>Tr0ub4dor&amp;3</code>, then a long phrase of random words.</p><div class="q"><label>Password <input type="text" class="pw" autocomplete="off" spellcheck="false" value="P@ssw0rd1!"></label></div><label class="mini"><input type="checkbox" class="mfa"> Used only together with a second factor</label><ul class="rules" style="list-style:none;padding:0;margin:10px 0"></ul><div class="fb verdict"></div><p class="src">Rules from <a href="${B63}">NIST SP 800-63B-4</a> section 3.1.1.2. This checker's blocklist is a tiny sample; real services check millions of breached passwords. It ignores letter case when comparing, which is stricter than NIST requires.</p>`;
  const run=()=>{const pw=$('.pw',box).value,mfa=$('.mfa',box).checked,len=[...pw].length,min=mfa?8:15;
    const blocked=BLOCK.includes(pw.toLowerCase()),rep=/^(.)\1+$/.test(pw)||/^(0123456789|1234567890|abcdefghijklmnopqrstuvwxyz)/i.test(pw);
    const rules=[[len>=min,`At least ${min} characters (${len} now)`+(mfa?', allowed because a second factor is required':'')],[len<=64,'64 characters or fewer must always be accepted (NIST says allow at least 64)'],[!blocked,'Not on the blocklist of common, expected or breached passwords'],[!rep,'Not a repetitive or sequential string'],[true,'No rule about upper case, digits or symbols: NIST forbids composition rules'],[true,'No forced change every 90 days: only after a compromise']];
    $('.rules',box).innerHTML=rules.map(([ok,t])=>`<li class="${ok?'ok':'no'}">${ok?'✓':'✗'} ${esc(t)}</li>`).join('');
    const pass=rules.every(r=>r[0]);const v=$('.verdict',box);v.className='fb verdict '+(pass?'ok':'no');
    v.textContent=pass?'Acceptable under SP 800-63B-4.':(blocked?'Rejected: attackers try this early. Complexity tricks like @ for a and 0 for o are in every cracking word list.':'Rejected: '+rules.find(r=>!r[0])[1]+'.');return pass};
  box.addEventListener('input',run);box.addEventListener('change',run);box._run=run;run();
}
const pwTest=box=>{const f=[],set=(v,m)=>{$('.pw',box).value=v;$('.mfa',box).checked=m;return box._run()};
  if(set('P@ssw0rd1!',false))f.push('pw: P@ssw0rd1! should fail');if(set('P@ssw0rd1!',true))f.push('pw: blocklisted password should fail even with MFA');
  if(!set('velvet canyon orbit tulip',false))f.push('pw: long passphrase should pass');if(set('Tr0ub4dor&3',false))f.push('pw: 11 characters should fail single-factor');
  if(!set('Tr0ub4dor&3',true))f.push('pw: 11 characters should pass with MFA');if(set('aaaaaaaaaaaaaaaaaaa',false))f.push('pw: repetitive string should fail');set('P@ssw0rd1!',false);return f};

/* ---------- lab: account takeover and a weak JWT secret ---------- */
const LAB_NOW=1796893200; /* 2026-12-10T09:00:00Z */
const SECRET='shop2026';
const TOKEN0='eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2F1dGguc2hvcC50ZXN0Iiwic3ViIjoibWlhIiwiYXVkIjoiYXBpLnNob3AudGVzdCIsInJvbGUiOiJ1c2VyIiwiaWF0IjoxNzk2ODkyMzAwLCJleHAiOjE3OTY4OTU5MDB9.PMMkzBWQ9tvBKsiLh5ExZxWLTUyuj4jHRHNSZ9CzTQw';
const SIGNIN=(()=>{const L=[];const row=(t,u,ip,ev)=>L.push(`${t}  ${u.padEnd(15)} ${ip.padEnd(15)} ${ev}`);
  row('2026-12-08T08:02:13Z','mia@shop.test','203.0.113.10','password ok; MFA push approved; sign-in success');
  row('2026-12-08T08:40:55Z','raj@shop.test','203.0.113.10','password ok; MFA push approved; sign-in success');
  row('2026-12-09T01:52:07Z','raj@shop.test','198.51.100.200','password incorrect');
  row('2026-12-09T01:52:09Z','kim@shop.test','198.51.100.200','password incorrect');
  row('2026-12-09T01:52:11Z','sam@shop.test','198.51.100.200','password incorrect');
  let m=58,s=40;for(let i=0;i<12;i++){const t=`2026-12-09T0${m>=60?2:1}:${String(m%60).padStart(2,'0')}:${String(s).padStart(2,'0')}Z`;row(t,'mia@shop.test','198.51.100.200','password ok; MFA push sent');row(t.replace(/:(\d\d)Z$/,(x,y)=>':'+String(+y+9).padStart(2,'0')+'Z'),'mia@shop.test','198.51.100.200','MFA push denied by user');m+=1;s=(s+7)%50}
  row('2026-12-09T02:13:02Z','mia@shop.test','198.51.100.200','password ok; MFA push sent');
  row('2026-12-09T02:13:31Z','mia@shop.test','198.51.100.200','MFA push approved; sign-in success');
  row('2026-12-09T08:05:40Z','mia@shop.test','203.0.113.10','password ok; MFA push approved; sign-in success');
  return L.join('\n')})();
const CONSENT=`2026-12-02T10:14:22Z  raj@shop.test  app="Shop Analytics"   client_id=4f1c2a90  publisher_verified=yes  scopes="openid profile"
2026-12-09T02:16:48Z  mia@shop.test  app="Mail Backup Pro"  client_id=9b7e51d3  publisher_verified=no   scopes="openid Mail.Read Mail.Send offline_access"  redirect_uri=https://mailbackup-pro.test/callback  ip=198.51.100.200`;
const WL=['secret','changeme','password','123456','admin','jwt','jwtsecret','supersecret','secretkey','key','your-256-bit-secret','shop','shop123','shop2025','shop2026','letmein','qwerty','default','test','s3cr3t'];
const FILES={'signin.log':SIGNIN,'consent.log':CONSENT,'token.txt':TOKEN0,'wordlist.txt':WL.join('\n'),'README.txt':'Incident 2026-12-09: mia@shop.test reports she "kept getting sign-in prompts in the night" and later approved one to make them stop.\nAlso in scope: the shop API (api.shop.test) issues HS256 JWTs. token.txt is mia\'s token from her browser.'};
let TOKEN=TOKEN0;
const jwtParts=t=>{const p=String(t).split('.');if(p.length!==3)throw new Error('not a JWT: expected header.payload.signature');return{h:JSON.parse(CFM.b64u.dec(p[0])),p:JSON.parse(CFM.b64u.dec(p[1])),s:p[2],si:p[0]+'.'+p[1]}};
const sigOk=(t,sec)=>{const j=jwtParts(t);return CFM.b64u.hexToB64u(CFM.hmac256(sec,j.si))===j.s};
const mk=(hd,pl,sec)=>{const si=CFM.b64u.enc(JSON.stringify(hd))+'.'+CFM.b64u.enc(JSON.stringify(pl));return si+'.'+(sec==null?'':CFM.b64u.hexToB64u(CFM.hmac256(sec,si)))};
const tok=a=>a==='$TOKEN'||a==='"$TOKEN"'?TOKEN:a==='token.txt'||a==='$(cat token.txt)'?TOKEN0:a;
const fmtT=s=>new Date(s*1000).toISOString().replace('.000','');
function decode(a){try{const j=jwtParts(tok(a));return{o:`Header\n${JSON.stringify(j.h,null,2)}\n\nPayload\n${JSON.stringify(j.p,null,2)}\n  iat = ${fmtT(j.p.iat)}\n  exp = ${fmtT(j.p.exp)}${j.p.exp<LAB_NOW?'  (EXPIRED on the lab clock)':''}\n\nSignature (base64url) ${j.s||'(empty)'}`,x:'Anyone can read a JWT: the payload is only base64url-encoded, not encrypted. The signature is what stops changes, if the server checks it with a strong key.'}}catch(e){return{e:'jwt: '+e.message}}}
function sets(c){const o={};for(const m of c.matchAll(/--set (\w+)=(\S+)/g))o[m[1]]=/^\d+$/.test(m[2])?+m[2]:m[2];return o}
function api(t,path){
  const res=(code,body)=>({o:`HTTP/1.1 ${code}\ncontent-type: application/json\n\n${JSON.stringify(body,null,2)}`});
  if(!['/me','/admin'].includes(path))return res('404 Not Found',{error:'not found'});
  let j;try{j=jwtParts(t)}catch(e){return res('401 Unauthorized',{error:'malformed token'})}
  if(j.h.alg!=='HS256')return Object.assign(res('401 Unauthorized',{error:`alg ${j.h.alg} not accepted`}),{x:'Good: the server only accepts the algorithm it expects. Libraries that trusted the header\'s alg used to accept unsigned "none" tokens.'});
  if(!sigOk(t,SECRET))return res('401 Unauthorized',{error:'invalid signature'});
  if(j.p.aud!=='api.shop.test')return res('401 Unauthorized',{error:'wrong audience'});
  if(!(j.p.exp>LAB_NOW))return res('401 Unauthorized',{error:'token expired'});
  if(path==='/me')return res('200 OK',{user:j.p.sub,role:j.p.role});
  if(j.p.role!=='admin')return res('403 Forbidden',{error:'admin role required',your_role:j.p.role});
  return Object.assign(res('200 OK',{admin:true,user:j.p.sub,flag:'FLAG{weak-hmac-secret-forged-admin}'}),{x:'You forged a valid admin token because the HMAC secret was a guessable word. The fix: a random key of at least 256 bits from a secrets manager, or asymmetric signing (RS256 or ES256) so the API holds only a public key.'});
}
const CMDS={
help:{o:`Lab: investigate mia@shop.test's account takeover, then test the shop API's tokens.
Lab clock: 2026-12-10T09:00:00Z.  $TOKEN starts as the contents of token.txt.

Files
  ls | cat FILE | grep [-c] [-i] 'TEXT' FILE

Tokens (a small lab helper in the style of jwt_tool)
  jwt decode $TOKEN
  jwt crack token.txt wordlist.txt
  jwt sign --secret KEY --set role=admin     (signs a copy of $TOKEN, saves it as $TOKEN)
  jwt none --set role=admin                   (makes an unsigned alg "none" token)
  echo $TOKEN

API
  curl -H "Authorization: Bearer $TOKEN" https://api.shop.test/me
  curl -H "Authorization: Bearer $TOKEN" https://api.shop.test/admin`},
ls:{o:'README.txt  consent.log  signin.log  token.txt  wordlist.txt'},
'echo $TOKEN':()=>({o:TOKEN}),
'jwt crack token.txt wordlist.txt':()=>{const j=jwtParts(TOKEN0);const t0=performance.now();let n=0,hit=null;for(const w of WL){n++;if(CFM.b64u.hexToB64u(CFM.hmac256(w,j.si))===j.s){hit=w;break}}
  return hit?{o:`Trying ${WL.length} keys against HS256 signature…\n[+] ${n} tried in ${(performance.now()-t0).toFixed(1)} ms\n[+] KEY FOUND: "${hit}"`,x:'Each guess is one HMAC computation, done offline. Nothing touched the server, so no lockout or alert could stop it.'}:{o:'No key found'}},
'jwt none --set role=admin':()=>{const j=jwtParts(TOKEN);TOKEN=mk({alg:'none',typ:'JWT'},Object.assign({},j.p,{role:'admin'}),null);return{o:TOKEN+'\n(saved as $TOKEN)',x:'A token with alg "none" and an empty signature. Now send it to /admin and see whether the API falls for it.'}}
};
function grep(c){const m=/^grep((?: -[ci])*) (['"])(.+?)\2 (\S+)$/.exec(c)||/^grep((?: -[ci])*) ()(\S+) (\S+)$/.exec(c);if(!m)return null;const f=FILES[m[4]];if(f==null)return{e:`grep: ${m[4]}: No such file or directory`};
  const ci=/-i/.test(m[1]),needle=ci?m[3].toLowerCase():m[3],lines=f.split('\n').filter(l=>(ci?l.toLowerCase():l).includes(needle));return{o:/-c/.test(m[1])?String(lines.length):(lines.join('\n')||'(no matching lines)')}}
function fallback(c){
  let m;
  if((m=/^cat (\S+)$/.exec(c)))return FILES[m[1]]!=null?{o:FILES[m[1]]}:{e:`cat: ${m[1]}: No such file or directory`};
  if(/^grep /.test(c))return grep(c)||{e:"Usage: grep [-c] [-i] 'TEXT' FILE"};
  if((m=/^jwt decode (\S+)$/.exec(c)))return decode(m[1]);
  if((m=/^jwt sign --secret (\S+)((?: --set \w+=\S+)*)$/.exec(c))){const j=jwtParts(TOKEN);TOKEN=mk({alg:'HS256',typ:'JWT'},Object.assign({},j.p,sets(c)),m[1].replace(/^['"]|['"]$/g,''));return{o:TOKEN+'\n(saved as $TOKEN)',x:'Signed with the key you gave. If that key is the server\'s real secret, the server cannot tell this token from one it issued.'}}
  if((m=/^jwt verify (\S+) --secret (\S+)$/.exec(c))){try{return{o:sigOk(tok(m[1]),m[2].replace(/^['"]|['"]$/g,''))?'Signature VALID':'Signature INVALID'}}catch(e){return{e:'jwt: '+e.message}}}
  if(/^jwt /.test(c))return{e:'Try: jwt decode $TOKEN, jwt crack token.txt wordlist.txt, jwt sign --secret KEY --set role=admin, jwt none --set role=admin'};
  if((m=/^curl (?:-s )?(?:-H (['"])Authorization: Bearer (\S+)\1 (https:\/\/api\.shop\.test(\/\S*))|(https:\/\/api\.shop\.test(\/\S*)) -H (['"])Authorization: Bearer (\S+)\7)$/.exec(c)))return api(tok(m[2]||m[8]),m[4]||m[6]);
  if((m=/^curl (?:-s )?(https:\/\/api\.shop\.test\/\S*)$/.exec(c)))return{o:'HTTP/1.1 401 Unauthorized\ncontent-type: application/json\n\n{\n  "error": "missing bearer token"\n}'};
  if(/^curl/.test(c))return{e:'Try: curl -H "Authorization: Bearer $TOKEN" https://api.shop.test/me'};
  return null;
}
const labTest=()=>{const f=[];if(!sigOk(TOKEN0,SECRET))f.push('lab: token.txt is not signed with the lab secret');
  if(CFM.hmac256('key','The quick brown fox jumps over the lazy dog')!=='f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8')f.push('lab: HMAC-SHA-256 test vector failed');
  const denied=SIGNIN.split('\n').filter(l=>l.includes('mia@shop.test')&&l.includes('denied')).length;if(denied!==12)f.push('lab: expected 12 denied pushes, found '+denied);
  const save=TOKEN;TOKEN=TOKEN0;const forged=(fallback('jwt sign --secret shop2026 --set role=admin'),TOKEN);if(!/FLAG\{/.test(api(forged,'/admin').o))f.push('lab: forged admin token not accepted');
  TOKEN=TOKEN0;fallback('jwt sign --secret wrong --set role=admin');if(!/invalid signature/.test(api(TOKEN,'/admin').o))f.push('lab: wrong-key token accepted');
  TOKEN=TOKEN0;CMDS['jwt none --set role=admin']();if(!/alg none not accepted/.test(api(TOKEN,'/admin').o))f.push('lab: alg none accepted');
  if(!/403/.test(api(TOKEN0,'/admin').o))f.push('lab: user token should get 403 on /admin');
  TOKEN=save;return f};

CFM.register({id:8,title:'Identity, MFA and OAuth',
intro:`<p class="lead">Most breaches today start with an identity, not an exploit: a guessed password, a phished code, an approved push, or a token stolen from a browser. Attackers log in rather than break in.</p><p>Start with the authenticator lab: it computes the same six-digit codes your phone does, step by step. Then learn what NIST now says about passwords, which MFA actually stops phishing, how OAuth and Kerberos hand out tokens, and investigate a real-world style account takeover.</p>`,
hero:{t:'custom',render:auth,test:authTest},
sections:[
{id:'basics',title:'Who are you, and what may you do?',nav:'Basics',cols:true,blocks:[
{t:'html',h:`<p>Three separate questions, often confused:</p><ul><li><b>Identification</b>: who you claim to be (a user name, an email).</li><li><b>Authentication</b>: proving that claim. Proof comes from factors: something you <b>know</b> (password, PIN), something you <b>have</b> (phone, security key), something you <b>are</b> (fingerprint, face).</li><li><b>Authorization</b>: what the proven identity is allowed to do. OAuth is about this question, not the first two.</li></ul><p>MFA means two or more factors of <i>different</i> kinds. A password plus a security question is still one factor: two things you know.</p>`},
{t:'html',h:`<h3>NIST's assurance levels</h3><p><a href="${B63}">SP 800-63B-4</a> ranks authentication strength in three Authenticator Assurance Levels:</p><div class="tablebox"><table><thead><tr><th>Level</th><th>Requires</th><th>Example</th></tr></thead><tbody><tr><td>AAL1</td><td>One factor</td><td>A 15-character password</td></tr><tr><td>AAL2</td><td>Two factors; a phishing-resistant option must be offered</td><td>Password plus an authenticator app, or a synced passkey</td></tr><tr><td>AAL3</td><td>Phishing-resistant, hardware-protected key</td><td>A FIDO2 security key or a PIV smart card</td></tr></tbody></table></div>`}
]},
{id:'passwords',title:'Passwords, the 2025 rules',nav:'Passwords',cols:true,blocks:[
{t:'custom',panel:true,render:pwcheck,test:pwTest},
{t:'html',h:`<p>NIST's 2025 guidance (<a href="${B63}">SP 800-63B-4</a>) overturned rules many companies still enforce:</p><ul><li><b>Length beats complexity.</b> At least 15 characters when the password is the only factor, at least 8 when it is part of MFA, and accept at least 64.</li><li><b>No composition rules.</b> "One upper case, one digit, one symbol" produces <code>Password1!</code>, which every cracker tries early.</li><li><b>No scheduled changes.</b> Forced rotation leads to <code>Winter2026!</code> becoming <code>Spring2026!</code>. Change only after a compromise.</li><li><b>Check a blocklist.</b> Reject common, expected and breached passwords, comparing the whole password.</li><li><b>Allow password managers</b> and pasting. No hints, no security questions.</li></ul><div class="callout">Storing passwords is module 7's job: salted, slow hashes such as Argon2id. Choosing them is this module's.</div>`}
]},
{id:'mfa',title:'MFA, and the attacks that get around it',nav:'MFA',blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Method</th><th>How it works</th><th>How attackers beat it</th><th>Phishing-resistant?</th></tr></thead><tbody>
<tr><td><b>SMS or voice code</b></td><td>A code sent to your phone number</td><td>SIM swapping and number porting; phishing pages that relay the code</td><td>No. NIST lists phone delivery as a restricted authenticator.</td></tr>
<tr><td><b>Authenticator app (TOTP)</b></td><td>A code from a shared secret and the clock (the lab above)</td><td>Adversary-in-the-middle phishing sites relay the code within 30 seconds (<a href="${ATT('T1557')}">T1557</a>)</td><td>No</td></tr>
<tr><td><b>Push notification</b></td><td>Tap Approve in an app</td><td>Push bombing: send prompts until the tired user approves (<a href="${ATT('T1621')}">T1621</a>). Number matching, where you type a number shown on the login screen, makes this much harder.</td><td>No</td></tr>
<tr><td><b>Passkey or FIDO2 security key</b></td><td>The device signs a challenge with a private key tied to the real site's domain</td><td>The signature is bound to the site's name, so a look-alike domain gets nothing usable. Attackers turn to stealing session cookies after login instead.</td><td>Yes (<a href="https://www.w3.org/TR/webauthn-3/">WebAuthn</a>)</td></tr>
<tr><td><b>Smart card (PIV, CAC)</b></td><td>Certificate-based login, often with client-authenticated TLS</td><td>Card theft plus PIN</td><td>Yes</td></tr></tbody></table></div>
<p>NIST counts something as phishing-resistant only if the authenticator's output is cryptographically bound to the site or the connection. Typed codes never are. Email is not allowed as an out-of-band factor at all (<a href="${B63}">SP 800-63B-4</a>). CISA urges organizations to move to phishing-resistant MFA first for administrators and other high-value accounts (<a href="https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf">CISA fact sheet</a>).</p>`},
{t:'sort',title:'Phishing-resistant or not?',intro:'Classify each sign-in method using NIST\'s definition.',itemLabel:'Method',options:['Phishing-resistant','Not phishing-resistant','Not allowed as a factor'],items:[
['A six-digit code sent by SMS',1,'Typed codes can be relayed. NIST also marks phone delivery as restricted.'],
['A passkey stored in a phone\'s password manager',0,'Passkeys use WebAuthn, which binds the signature to the site\'s domain.'],
['A code from an authenticator app',1,'TOTP codes work on whatever page you type them into.'],
['A FIDO2 USB security key',0,'Verifier name binding: a fake domain cannot get a valid assertion.'],
['A login link sent by email as the second factor',2,'SP 800-63B-4: email SHALL NOT be used for out-of-band authentication.'],
['A push prompt with number matching',1,'Number matching defeats blind approvals, but a real-time phishing proxy can still show the victim the right number.'],
['A government PIV smart card',0,'Client-certificate TLS binds the login to the channel.']]}
]},
{id:'oauth',title:'OAuth 2.0 and OpenID Connect',nav:'OAuth',cols:true,blocks:[
{t:'steps',title:'"Sign in with…": authorization code flow with PKCE',next:'Next step',steps:[
{m:'1. App redirects you to the login server',who:'Browser',d:'The app makes a secret code_verifier and a random state, then sends you to /authorize with client_id, redirect_uri, scope (for example openid profile), state and code_challenge.'},
{m:'2. You sign in and consent',who:'Authorization server',d:'You authenticate there, not at the app; the app never sees your password. The consent screen lists the scopes the app wants. Read it: this is where consent phishing works.'},
{m:'3. Redirect back with a code',who:'Browser',d:'The server sends your browser to the exact registered redirect_uri with ?code=…&state=…. The app checks that state matches what it sent, which blocks cross-site request forgery.'},
{m:'4. App swaps the code for tokens',who:'App → server',d:'A back-channel POST to /token with the code and the code_verifier. The server checks SHA-256(verifier) against the challenge from step 1.'},
{m:'5. Tokens issued',who:'Server → app',d:'An access token (for the API), an ID token (a signed JWT saying who you are, from OpenID Connect) and often a refresh token (to get new access tokens without you, which offline_access asks for).'},
{m:'6. App calls the API',who:'App → API',d:'Authorization: Bearer <access token>. The API checks the signature, issuer, audience and expiry on every request.'}],
src:`Flow from <a href="${RFC(6749)}">RFC 6749</a>, <a href="${RFC(7636)}">RFC 7636</a> and <a href="${OIDC}">OpenID Connect Core</a>.`},
{t:'html',h:`<p><b>OAuth answers "may this app act for you?" OpenID Connect adds "who are you?"</b> on top, with the ID token. Mixing them up causes real bugs, such as accepting any valid access token as proof of login.</p><h3>What the current rules require</h3><p><a href="${RFC(9700)}">RFC 9700</a>, the OAuth 2.0 Security Best Current Practice (2025), says:</p><ul><li>Use the authorization code flow with PKCE. Avoid the implicit flow, which returned tokens in the URL.</li><li>Never use the password grant, where the app collects your password.</li><li>Match redirect URIs exactly. Loose matching lets attackers steal codes through open redirects.</li><li>Rotate or sender-constrain refresh tokens for browser and mobile apps.</li><li>Never put access tokens in URL query strings.</li></ul><p>OAuth 2.1, which folds these rules into one spec, is still an IETF draft.</p><h3>Consent phishing</h3><p>Instead of stealing a password, the attacker gets you to approve their app. Its tokens keep working after you change your password, and MFA never triggers again, until an admin revokes the grant (<a href="${ATT('T1528')}">T1528</a>).</p>`}
]},
{id:'jwt',title:'JSON Web Tokens',nav:'JWT',cols:true,blocks:[
{t:'html',h:`<p>A JWT (<a href="${RFC(7519)}">RFC 7519</a>) is three base64url parts joined by dots: <code class="mono">header.payload.signature</code>. The header names the algorithm, the payload carries claims such as <code>sub</code> (subject), <code>aud</code> (audience), <code>exp</code> (expiry), and the signature covers the first two parts.</p><ul><li><b>HS256</b>: HMAC with a shared secret. Whoever can verify can also sign, so the secret must be long and random.</li><li><b>RS256 / ES256</b>: signed with a private key, verified with a public key. APIs can verify without being able to forge.</li></ul><p>The JWT best-practice RFC (<a href="${RFC(8725)}">RFC 8725</a>) tells verifiers to pin the algorithm instead of trusting the header, to reject <code>alg: none</code>, to use keys with enough entropy, and to validate issuer and audience. Payloads are readable by anyone: never put secrets in them.</p>`},
{t:'html',h:`<h3>Three classic JWT bugs</h3><div class="tablebox"><table><thead><tr><th>Bug</th><th>Attack</th><th>Fix</th></tr></thead><tbody><tr><td>Weak HS256 secret</td><td>Crack it offline from one token, then sign anything</td><td>256-bit random key, or asymmetric keys</td></tr><tr><td>Trusting the alg header</td><td>Send <code>alg: none</code> with no signature, or switch RS256 to HS256 using the public key as the secret</td><td>Allow-list the one expected algorithm</td></tr><tr><td>Skipping claim checks</td><td>Replay an expired token, or a token issued for another service</td><td>Check exp, nbf, iss and aud every time</td></tr></tbody></table></div><p>You will try the first two against the shop API in the lab.</p>`}
]},
{id:'kerberos',title:'Kerberos: tickets inside Windows networks',nav:'Kerberos',cols:true,blocks:[
{t:'steps',title:'Logging on and opening a file share',next:'Next message',steps:[
{m:'AS-REQ',who:'Client → KDC',d:'The client asks the domain controller\'s Key Distribution Center for a ticket-granting ticket (TGT), proving it knows the password by encrypting a timestamp with a key derived from it (pre-authentication). Event 4768 is logged.'},
{m:'AS-REP',who:'KDC → client',d:'The TGT, encrypted with the krbtgt account\'s key so only the KDC can read it, plus a session key for the client. Accounts with pre-authentication turned off can be AS-REP roasted: anyone can request this and crack the reply offline.'},
{m:'TGS-REQ',who:'Client → KDC',d:'The client presents the TGT and asks for a service ticket for a service principal name such as cifs/files01.shop.test. Event 4769 is logged.'},
{m:'TGS-REP',who:'KDC → client',d:'A service ticket encrypted with the service account\'s password-derived key. Any domain user can request one for any SPN, which is what Kerberoasting abuses: crack the ticket offline to get the service account\'s password.'},
{m:'AP-REQ',who:'Client → service',d:'The client hands the service ticket to the file server, which decrypts it with its own key and learns who the user is and which groups they belong to.'},
{m:'AP-REP',who:'Service → client',d:'Optional mutual authentication: the server proves it could decrypt the ticket. The user\'s password was never sent over the network.'}],
src:`Message flow from <a href="${RFC(4120)}">RFC 4120</a>; Windows event IDs from <a href="https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769">Microsoft Learn</a>.`},
{t:'html',h:`<h3>Attacks on Kerberos</h3><div class="tablebox"><table class="stack"><thead><tr><th>Attack</th><th>What happens</th><th>What defenders see</th></tr></thead><tbody>
<tr><td><a href="${ATT('T1558','003')}">Kerberoasting</a></td><td>Request service tickets, crack service account passwords offline</td><td>Bursts of 4769 events, especially with RC4 encryption (type 0x17)</td></tr>
<tr><td><a href="${ATT('T1558','004')}">AS-REP roasting</a></td><td>Request TGTs for accounts without pre-authentication and crack them</td><td>4768 events with pre-authentication type 0</td></tr>
<tr><td><a href="${ATT('T1558','001')}">Golden ticket</a></td><td>With the krbtgt key, forge TGTs for anyone, valid for years</td><td>Tickets with odd lifetimes or for accounts that do not exist</td></tr>
<tr><td><a href="${ATT('T1550','003')}">Pass the ticket</a></td><td>Steal a ticket from memory and reuse it on another machine</td><td>One account's tickets used from unexpected hosts</td></tr></tbody></table></div><p><b>Defenses:</b> long random passwords or group managed service accounts for anything with an SPN, AES-only Kerberos, and pre-authentication on every account. Microsoft began removing RC4 from Kerberos ticket issuing with 2026 Windows updates (<a href="https://support.microsoft.com/help/5073381">KB5073381</a>). Module 22 goes deep on Active Directory attacks.</p>`}
]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'oathtool',w:'A command-line tool that computes HOTP and TOTP codes, the same as an authenticator app.',h:'Give it the shared secret and it runs the RFC 4226 and RFC 6238 calculation for the current time or a given counter.',c:['oathtool --totp -b JBSWY3DPEHPK3PXP','oathtool --totp -b -w 2 JBSWY3DPEHPK3PXP','oathtool --totp -d 8 --now "2026-12-10 09:00:00 UTC" -b JBSWY3DPEHPK3PXP'],r:'It prints the code (and with -w, the next codes). If its code differs from your app\'s, one of the clocks is wrong.',sec:'Test a TOTP implementation, check for clock drift, and show why an exposed TOTP seed is as good as the phone itself.',src:[['https://oath-toolkit.codeberg.page/oathtool.1.html','oathtool manual']]},
{n:'jwt_tool',w:'An open-source toolkit for testing JSON Web Tokens: decode, tamper, sign and crack.',h:'It parses the token, lets you change claims, and runs known attacks such as alg none, key confusion and dictionary attacks on HMAC secrets. The lab\'s jwt helper is modeled on it.',c:['python3 jwt_tool.py <token>','python3 jwt_tool.py <token> -C -d wordlist.txt','python3 jwt_tool.py <token> -X a','python3 jwt_tool.py <token> -T'],r:'Decoded header and payload come first. In crack mode, "[+] … is the CORRECT key!" means the secret is broken. -T opens an interactive editor for claims.',sec:'Authorized API tests: check that a service rejects tampered, unsigned and expired tokens, and that its secret is not guessable.',src:[['https://github.com/ticarpi/jwt_tool','jwt_tool on GitHub']]},
{n:'Burp Suite',w:'An intercepting web proxy: it sits between your browser and a site so you can see and change every request.',h:'Your browser sends traffic through Burp. You can pause requests, edit them (Proxy), replay them (Repeater) and automate variations (Intruder). The Community Edition is free.',c:['Proxy > Intercept on, then sign in with OAuth and watch /authorize, the redirect, and /token','Repeater: resend an API call with an edited Authorization header'],r:'Look for tokens in URLs, missing state parameters, redirect_uri values the server accepts when changed, and APIs that still answer after you alter a JWT.',sec:'The standard tool for testing login, OAuth and session handling in authorized web assessments. Module 9 uses it heavily.',src:[['https://portswigger.net/burp/documentation','Burp Suite documentation'],['https://portswigger.net/web-security/oauth','PortSwigger Academy: OAuth']]},
{n:'Impacket (GetUserSPNs)',w:'A Python collection for Windows network protocols. GetUserSPNs.py lists Kerberoastable accounts and requests their tickets.',h:'Using any domain account, it queries LDAP for users with service principal names, requests a TGS for each, and outputs the encrypted part in a crackable format.',c:['GetUserSPNs.py shop.test/mia -dc-ip 10.0.0.5','GetUserSPNs.py shop.test/mia -dc-ip 10.0.0.5 -request -outputfile tgs.txt','hashcat -m 13100 tgs.txt wordlist.txt'],r:'Each listed SPN is an account whose password can be attacked offline. Hashcat mode 13100 cracks RC4 tickets; 19700 cracks AES-256 ones, far more slowly.',sec:'Red teams use it to find weak service accounts; defenders run it on their own domain to find SPNs that need long random passwords or gMSAs.',src:[['https://github.com/fortra/impacket','Impacket on GitHub'],[ATT('T1558','003'),'ATT&CK T1558.003']]}
]}]},
{id:'lab',title:'Lab: the 2 a.m. push prompts',nav:'Lab',cols:true,blocks:[
{t:'terminal',prompt:'analyst@lab:~$',start:'cat README.txt',cmds:CMDS,fallback,intro:`<p>Mia approved a sign-in prompt at night "to make them stop". Work out what happened, what the attacker set up for later, and then test whether the shop API's tokens can be forged. All tokens are real HS256 JWTs, signed and checked live.</p>`,chips:['help','ls','cat signin.log',"grep -c 'denied' signin.log","grep '198.51.100.200' signin.log",'cat consent.log','jwt decode $TOKEN','curl -H "Authorization: Bearer $TOKEN" https://api.shop.test/me','curl -H "Authorization: Bearer $TOKEN" https://api.shop.test/admin','jwt none --set role=admin','jwt crack token.txt wordlist.txt'],testCmds:['jwt sign --secret shop2026 --set role=admin','curl -H "Authorization: Bearer $TOKEN" https://api.shop.test/admin','echo $TOKEN','jwt decode token.txt','jwt verify token.txt --secret shop2026',"grep -i 'MAIL' consent.log",'curl https://api.shop.test/admin','cat wordlist.txt']},
{t:'check',title:'Your findings',intro:'The terminal keeps your forged token in $TOKEN between commands.',qs:[
{q:'How many push prompts did Mia deny before approving one?',ph:'number',ans:['12'],ok:'Correct: 12 denials, then an approval at 02:13. Classic push bombing (ATT&CK T1621). Number matching or phishing-resistant MFA would have stopped it.',hint:"Count the denied lines for mia: grep -c 'denied' signin.log"},
{q:'Which IP address did the attacker use?',ph:'IPv4 address',ans:['198.51.100.200'],ok:'Correct. It also tried three other accounts with wrong passwords first: a small password spray.',hint:'Look at the IP on the night-time lines.'},
{q:'Which app did the attacker consent to as Mia?',ph:'app name',mode:'ci',ans:['Mail Backup Pro','"Mail Backup Pro"'],ok:'Correct. An unverified publisher, granted minutes after the takeover, from the attacker\'s IP.',hint:'cat consent.log'},
{q:'Which scope lets that app keep access after Mia\'s password is reset?',ph:'scope',mode:'ci',ans:['offline_access'],ok:'Correct. offline_access issues a refresh token. Resetting the password and signing Mia out is not enough: revoke the app\'s grant and its refresh tokens too.',hint:'The scope that asks for long-lived refresh tokens.'},
{q:'What is the API\'s JWT signing secret?',ph:'secret',ans:['shop2026'],ok:'Correct. A dictionary word cracked offline in milliseconds.',hint:'jwt crack token.txt wordlist.txt'},
{q:'What flag does /admin return to your forged token?',ph:'FLAG{...}',ans:['FLAG{weak-hmac-secret-forged-admin}'],ok:'Correct. You forged an admin session without any password.',hint:'jwt sign --secret <the secret> --set role=admin, then call /admin with $TOKEN.'},
{q:'Does the API accept an alg "none" token? (yes or no)',mode:'ci',ans:['no'],ok:'Correct. It pins HS256, as RFC 8725 recommends. Its only weakness was the key.',hint:'jwt none --set role=admin, then call /admin.'}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'custom',render:()=>{},test:labTest},{t:'quiz',qs:[
{q:'Under SP 800-63B-4, what is the minimum length for a password that is the only factor?',o:['8 characters','12 characters','15 characters','20 characters'],a:2,e:'15 for single-factor use; 8 is allowed only when the password is part of MFA.',s:B63PDF},
{q:'Your company forces a password change every 90 days. What does NIST say?',o:['Required for AAL2','Recommended','Verifiers shall not require periodic changes','Only for administrators'],a:2,e:'Change passwords when there is evidence of compromise, not on a schedule.',s:B63PDF},
{q:'Why can an authenticator app code be phished, but a passkey cannot?',o:['Codes are shorter','The passkey\'s signature is bound to the real site\'s domain','Passkeys use SMS','Codes are not encrypted'],a:1,e:'WebAuthn includes the site\'s origin in what is signed. A code is just digits that work wherever they are typed.',s:'https://www.w3.org/TR/webauthn-3/'},
{q:'What does PKCE protect against?',o:['Password guessing','An intercepted authorization code being redeemed by someone else','XSS','Expired tokens'],a:1,e:'Only the app holding the code_verifier can exchange the code for tokens.',s:RFC(7636)},
{q:'Which OAuth grant does RFC 9700 say must not be used?',o:['Authorization code','Client credentials','Resource owner password credentials','Device authorization'],a:2,e:'The password grant gives the client your password, defeating the point of OAuth.',s:RFC(9700)},
{q:'A JWT payload contains "role":"user". Can a user read it without the key?',o:['No, it is encrypted','Yes, it is only base64url-encoded','Only with the public key','Only the server can'],a:1,e:'Signed JWTs are readable by anyone. The signature prevents changes, not reading.',s:RFC(7519)},
{q:'In Kerberoasting, what does the attacker crack offline?',o:['The krbtgt hash','A service ticket encrypted with a service account\'s key','The user\'s TGT','NTLM challenge responses'],a:1,e:'Any domain user can request service tickets; weak service account passwords then fall offline.',s:ATT('T1558','003')},
{q:'After a consent-phishing attack, the victim resets their password. Is the attacker locked out?',o:['Yes, always','Not necessarily: the app\'s refresh token keeps working until the grant is revoked','Only if MFA is on','Only after 90 days'],a:1,e:'OAuth grants are separate from the password. Revoke the app\'s consent and tokens.',s:ATT('T1528')}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[B63PDF,'NIST SP 800-63B-4','authentication and authenticator management (July 2025)'],[B63,'SP 800-63B-4 online edition'],[RFC(4226),'RFC 4226','HOTP'],[RFC(6238),'RFC 6238','TOTP'],[RFC(4648),'RFC 4648','base32 and base64url'],['https://www.w3.org/TR/webauthn-3/','W3C Web Authentication Level 3'],['https://fidoalliance.org/passkeys/','FIDO Alliance','passkeys'],['https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf','CISA','implementing phishing-resistant MFA'],
[RFC(6749),'RFC 6749','OAuth 2.0'],[RFC(7636),'RFC 7636','PKCE'],[RFC(9700),'RFC 9700','OAuth 2.0 Security Best Current Practice'],[RFC(6750),'RFC 6750','bearer tokens'],[OIDC,'OpenID Connect Core 1.0'],[RFC(7519),'RFC 7519','JSON Web Token'],[RFC(8725),'RFC 8725','JWT best current practices'],[RFC(2104),'RFC 2104','HMAC'],
[RFC(4120),'RFC 4120','Kerberos V5'],['https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769','Microsoft Learn','event 4769'],['https://support.microsoft.com/help/5073381','Microsoft KB5073381','RC4 changes in Kerberos'],
[ATT('T1621'),'ATT&CK T1621','MFA request generation'],[ATT('T1528'),'ATT&CK T1528','steal application access token'],[ATT('T1557'),'ATT&CK T1557','adversary-in-the-middle'],[ATT('T1558','003'),'ATT&CK T1558.003','Kerberoasting'],
['https://oath-toolkit.codeberg.page/oathtool.1.html','oathtool manual'],['https://github.com/ticarpi/jwt_tool','jwt_tool'],['https://portswigger.net/web-security/oauth','PortSwigger Web Security Academy','OAuth'],['https://github.com/fortra/impacket','Impacket']
]}]}
]});
}
