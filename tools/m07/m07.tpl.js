/* Module 7: Cryptography and TLS
   Lab data below was produced with real tools: certificates made with OpenSSL 3.0 and served by openssl s_server,
   outputs captured from openssl s_client, x509 and verify, and every hash computed with SHA-256. */
{
const {esc,h,$,$$}=CFM;
const D=__DATA__;
const RFC=n=>`https://www.rfc-editor.org/rfc/rfc${n}`;
const FIPS=(n,v='')=>`https://csrc.nist.gov/pubs/fips/${n}${v?'/'+v:''}/final`;
const SP=p=>`https://csrc.nist.gov/pubs/sp/800/${p}/final`;
const IR8547='https://csrc.nist.gov/pubs/ir/8547/final';
const PQNEWS='https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography';
const OWASP_PW='https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html';
const MDN_WC='https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API';
const SC081='https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/';
const OSSL=c=>`https://docs.openssl.org/3.0/man1/openssl-${c}/`;
const HC='https://hashcat.net/wiki/doku.php?id=example_hashes';
const sha=CFM.sha256;
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const te=new TextEncoder();
const subtle=globalThis.crypto&&crypto.subtle;
const bitsDiff=(a,b)=>{let n=0;for(let i=0;i<a.length;i+=2){let x=parseInt(a.substr(i,2),16)^parseInt(b.substr(i,2),16);while(x){n+=x&1;x>>=1}}return n};
const ITER=600000;

/* ---------- hero: crypto bench (real Web Crypto) ---------- */
function bench(box){
  box.className='panel';
  if(!subtle){box.innerHTML='<h3>Crypto bench</h3><p>This browser does not offer the Web Crypto API on this page (it needs HTTPS). Open the live site to use the bench.</p>';return}
  box.innerHTML=`<h3>Crypto bench</h3><p class="mini" style="margin:0 0 8px">Everything here runs real cryptography in your browser through the <a href="${MDN_WC}">Web Crypto API</a>. Nothing leaves your device.</p>
<div class="btns" role="tablist" style="margin:0 0 10px"><button type="button" class="toggle on" data-tab="h" role="tab">Hash</button><button type="button" class="toggle" data-tab="e" role="tab">Encrypt</button><button type="button" class="toggle" data-tab="s" role="tab">Sign</button></div>
<div data-p="h"><label class="mini">Algorithm <select class="alg"><option>SHA-256</option><option>SHA-384</option><option>SHA-512</option><option>SHA-1</option></select></label>
<div class="q"><label class="mini">Message A <input type="text" class="ha" value="Transfer $100 to Alex"></label></div><pre class="hex ho1" style="white-space:pre-wrap;word-break:break-all"></pre>
<div class="q"><label class="mini">Message B (change one character) <input type="text" class="hb" value="Transfer $900 to Alex"></label></div><pre class="hex ho2" style="white-space:pre-wrap;word-break:break-all"></pre><div class="fb hd"></div></div>
<div data-p="e" hidden><div class="q"><label class="mini">Passphrase <input type="text" class="ep" value="correct horse"></label></div><div class="q"><label class="mini">Message <input type="text" class="em" value="Meet at the north gate at 9"></label></div>
<div class="btns"><button type="button" class="go ee">Encrypt</button><button type="button" class="ed">Decrypt</button><button type="button" class="ef">Flip one bit</button></div><pre class="hex eo" style="white-space:pre-wrap;word-break:break-all">Press Encrypt.</pre><div class="fb er"></div></div>
<div data-p="s" hidden><div class="btns"><button type="button" class="go sk">New key pair</button><button type="button" class="ss">Sign</button><button type="button" class="sv">Verify</button></div><div class="q"><label class="mini">Message <input type="text" class="sm" value="Release v2.4.1 is genuine"></label></div><pre class="hex so" style="white-space:pre-wrap;word-break:break-all">Press New key pair.</pre><div class="fb sr"></div></div>`;
  $$('[data-tab]',box).forEach(b=>b.onclick=()=>{$$('[data-tab]',box).forEach(x=>x.classList.toggle('on',x===b));$$('[data-p]',box).forEach(p=>p.hidden=p.dataset.p!==b.dataset.tab)});
  /* hash */
  const hashOne=async(alg,s)=>hex(await subtle.digest(alg,te.encode(s)));
  const doHash=async()=>{const alg=$('.alg',box).value,a=await hashOne(alg,$('.ha',box).value),b=await hashOne(alg,$('.hb',box).value);
    $('.ho1',box).textContent=a;$('.ho2',box).textContent=b;const n=bitsDiff(a,b),t=a.length*4;
    $('.hd',box).textContent=n?`${n} of ${t} bits differ (${Math.round(n/t*100)}%). A small change to the input scrambles about half the output: the avalanche effect.`:'Identical inputs give identical hashes, every time, on every computer.';
    if(alg==='SHA-1')$('.hd',box).textContent+=' SHA-1 is shown for comparison only: practical collisions exist and NIST is retiring it.';return a};
  box.addEventListener('input',e=>{if(e.target.matches('.ha,.hb'))doHash()});$('.alg',box).onchange=doHash;
  /* encrypt: PBKDF2 -> AES-256-GCM */
  let ct=null,iv=null,salt=null;
  const key=async(pass,s)=>subtle.deriveKey({name:'PBKDF2',salt:s,iterations:ITER,hash:'SHA-256'},await subtle.importKey('raw',te.encode(pass),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  const showCt=()=>{const c=hex(ct);$('.eo',box).textContent=`salt        ${hex(salt)}\nnonce (IV)  ${hex(iv)}\nciphertext  ${c.slice(0,-32)}\nauth tag    ${c.slice(-32)}`};
  const encrypt=async()=>{const er=$('.er',box);er.className='fb er';er.textContent='Deriving a key with PBKDF2 ('+ITER.toLocaleString('en-US')+' rounds of HMAC-SHA-256)…';
    salt=crypto.getRandomValues(new Uint8Array(16));iv=crypto.getRandomValues(new Uint8Array(12));
    const t0=performance.now(),k=await key($('.ep',box).value,salt),t1=performance.now();
    ct=new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv},k,te.encode($('.em',box).value)));showCt();
    er.textContent=`Encrypted with AES-256-GCM. Key derivation took ${Math.round(t1-t0)} ms on purpose: that slowness is what makes guessing the passphrase expensive. Encrypt again and every byte changes, because the salt and nonce are new.`};
  const decrypt=async()=>{const er=$('.er',box);if(!ct){er.textContent='Encrypt something first.';return null}
    try{const k=await key($('.ep',box).value,salt);const pt=new TextDecoder().decode(await subtle.decrypt({name:'AES-GCM',iv},k,ct));er.className='fb er ok';er.textContent='Decrypted: '+pt;return pt}
    catch(e){er.className='fb er no';er.textContent='Decryption refused: the authentication tag did not match. Either the passphrase is wrong or the ciphertext was changed. GCM detects tampering instead of returning garbage.';return null}};
  const flip=()=>{if(!ct)return;ct[0]^=1;showCt();$('.er',box).className='fb er';$('.er',box).textContent='Flipped the lowest bit of the first ciphertext byte. Now press Decrypt.'};
  $('.ee',box).onclick=encrypt;$('.ed',box).onclick=decrypt;$('.ef',box).onclick=flip;
  /* sign: ECDSA P-256 */
  let kp=null,sig=null;
  const newKey=async()=>{kp=await subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);sig=null;const pub=hex(await subtle.exportKey('raw',kp.publicKey));$('.so',box).textContent='public key (P-256, uncompressed)\n'+pub;$('.sr',box).className='fb sr';$('.sr',box).textContent='New key pair made. The private key never leaves this page; anyone may have the public key.'};
  const sign=async()=>{if(!kp)await newKey();sig=new Uint8Array(await subtle.sign({name:'ECDSA',hash:'SHA-256'},kp.privateKey,te.encode($('.sm',box).value)));$('.so',box).textContent+=`\n\nsignature (r || s)\n${hex(sig)}`;$('.sr',box).className='fb sr';$('.sr',box).textContent='Signed. Now press Verify, then change one character of the message and verify again.'};
  const verify=async()=>{const sr=$('.sr',box);if(!sig){sr.textContent='Sign something first.';return null}const ok=await subtle.verify({name:'ECDSA',hash:'SHA-256'},kp.publicKey,sig,te.encode($('.sm',box).value));sr.className='fb sr '+(ok?'ok':'no');sr.textContent=ok?'Valid: this exact message was signed by the holder of the private key.':'Invalid: the message is not the one that was signed (or the signature was made with another key).';return ok};
  $('.sk',box).onclick=newKey;$('.ss',box).onclick=sign;$('.sv',box).onclick=verify;
  box._api={doHash,encrypt,decrypt,flip,newKey,sign,verify};
  doHash();
}
const benchTest=async box=>{const f=[],A=box._api;if(!A)return['bench: Web Crypto unavailable in test browser'];
  $('.ha',box).value='abc';$('.hb',box).value='abc';$('.alg',box).value='SHA-256';const d=await A.doHash();
  if(d!=='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')f.push('bench: SHA-256("abc") does not match the FIPS 180-4 example');
  if(CFM.sha256('abc')!==d)f.push('bench: CFM.sha256 disagrees with Web Crypto');
  if(!/^Identical/.test($('.hd',box).textContent))f.push('bench: identical inputs should show identical hashes');
  $('.hb',box).value='abd';await A.doHash();if(!/bits differ/.test($('.hd',box).textContent))f.push('bench: avalanche message missing');
  $('.ep',box).value='pw1';$('.em',box).value='attack at dawn';await A.encrypt();if(await A.decrypt()!=='attack at dawn')f.push('bench: AES-GCM round trip failed');
  A.flip();if(await A.decrypt()!==null)f.push('bench: tampered ciphertext was accepted');A.flip();
  $('.ep',box).value='pw2';if(await A.decrypt()!==null)f.push('bench: wrong passphrase was accepted');
  await A.newKey();$('.sm',box).value='hello';await A.sign();if(await A.verify()!==true)f.push('bench: valid signature rejected');
  $('.sm',box).value='hellp';if(await A.verify()!==false)f.push('bench: altered message accepted');
  $('.ha',box).value='Transfer $100 to Alex';$('.hb',box).value='Transfer $900 to Alex';await A.doHash();return f};

/* ---------- TLS 1.3 handshake walk-through ---------- */
const TLS=[
{who:'Client → Server',m:'ClientHello',vis:'Visible',d:'Supported versions (TLS 1.3), cipher suites, a random nonce, and a key_share: the client\'s half of a fresh key exchange (for example X25519MLKEM768, then X25519 as a fallback). The server name (SNI) shop.test is still readable here unless Encrypted Client Hello is used.'},
{who:'Server → Client',m:'ServerHello',vis:'Visible',d:'The server picks one suite (TLS_AES_256_GCM_SHA384 in the lab) and sends its own key_share. Both sides now compute the same shared secret and derive handshake keys with HKDF. Everything after this message is encrypted.'},
{who:'Server → Client',m:'{EncryptedExtensions}',vis:'Encrypted',d:'Extra settings such as ALPN (h2 for HTTP/2). In TLS 1.2 these were sent in the clear.'},
{who:'Server → Client',m:'{Certificate}',vis:'Encrypted',d:'The certificate chain: shop.test, then the issuing CA. Encrypting it hides which site certificate you received from anyone watching the network.'},
{who:'Server → Client',m:'{CertificateVerify}',vis:'Encrypted',d:'A signature over the whole handshake so far, made with the certificate\'s private key. This is the proof that the server owns the certificate, not just a copy of it.'},
{who:'Server → Client',m:'{Finished}',vis:'Encrypted',d:'A MAC over the transcript. If an attacker changed any earlier message (say, to force a weaker cipher), this check fails.'},
{who:'Client → Server',m:'{Finished}, then [HTTP request]',vis:'Encrypted',d:'The client checks the chain, the signature and the Finished MAC, sends its own Finished, and can send the request in the same flight. One round trip in total, against two in TLS 1.2.'}
];
function tls(box){
  box.innerHTML=`<div class="chain">${TLS.map((x,i)=>`<div class="hop" data-i="${i}"><div class="num">${i+1}</div><div><b class="mono">${esc(x.m)}</b> <span class="tag">${esc(x.who)}</span> <span class="tag" style="${x.vis==='Visible'?'':'background:var(--ink);color:var(--bg)'}">${x.vis==='Visible'?'Readable on the wire':'Encrypted'}</span><div class="mini ans" hidden>${esc(x.d)}</div></div></div>`).join('')}</div><div class="btns"><button type="button" class="go nx">Next message</button><button type="button" class="rs">Start over</button></div><p class="src">Message flow from <a href="${RFC(9846)}">RFC 9846</a> section 2; curly braces mark messages protected with handshake keys, square brackets application data, as in the RFC.</p>`;
  let k=0;const ui=()=>{$$('.hop',box).forEach((x,i)=>{x.classList.toggle('on',i<k);x.classList.toggle('cur',i===k-1);$('.ans',x).hidden=i>=k});$('.nx',box).disabled=k>=TLS.length};
  $('.nx',box).onclick=()=>{k++;ui()};$('.rs',box).onclick=()=>{k=0;ui()};ui();
}
const tlsTest=box=>{const f=[];$('.rs',box).click();for(let i=0;i<TLS.length;i++)$('.nx',box).click();if($$('.hop.on',box).length!==TLS.length)f.push('tls: not every message shown');if(!$('.nx',box).disabled)f.push('tls: Next should stop at the end');$('.rs',box).click();return f};

/* ---------- password cracking lab ---------- */
const LEAK=D.files['leak.txt'].trim().split('\n').map(l=>l.split(':'));
const WORDS=D.files['wordlist.txt'].trim().split('\n');
function crack(box){
  box.innerHTML=`<h3>Crack a leaked password table</h3><p>A shop's user table leaked. The passwords were stored as plain SHA-256 hashes. Edit the word list if you like, then attack it with your own browser.</p>
<div class="two"><div><div class="tablebox"><table class="stack lk"><thead><tr><th>User</th><th>Stored hash</th><th>Recovered</th></tr></thead><tbody></tbody></table></div></div>
<div><label class="mini">Word list (one guess per line)<textarea class="wl" rows="8" style="width:100%">${esc(WORDS.join('\n'))}</textarea></label>
<div class="btns"><button type="button" class="go c1">1. Dictionary attack</button><button type="button" class="c2">2. Same leak, salted</button><button type="button" class="c3">3. Time a slow hash</button></div></div></div><div class="fb cr" style="white-space:pre-wrap"></div>`;
  const tb=$('tbody',box);
  const draw=(rows,found)=>{tb.innerHTML=rows.map(r=>`<tr><td>${esc(r[0])}</td><td class="mono" style="word-break:break-all">${esc(r[r.length-1].slice(0,16))}…</td><td class="mono">${found[r[0]]?esc(found[r[0]]):'<span class="mini">not found</span>'}</td></tr>`).join('')};
  draw(LEAK,{});
  const words=()=>$('.wl',box).value.split('\n').map(w=>w.replace(/\r$/,'')).filter(Boolean);
  let rate=0;
  const measure=()=>{const t0=performance.now();let n=0;while(performance.now()-t0<150){CFM.sha256('guess'+n);n++}rate=Math.round(n/((performance.now()-t0)/1000));return rate};
  const unsalted=()=>{const t0=performance.now(),table={};words().forEach(w=>table[CFM.sha256(w)]=w);const found={};LEAK.forEach(([u,hh])=>{if(table[hh])found[u]=table[hh]});const ms=performance.now()-t0;draw(LEAK,found);
    const n=Object.keys(found).length;measure();
    $('.cr',box).className='fb cr '+(n?'no':'ok');$('.cr',box).textContent=`${n} of ${LEAK.length} passwords recovered in ${ms.toFixed(1)} ms. Hashing each guess once built a lookup table that cracks every user at the same time. This tab manages about ${rate.toLocaleString('en-US')} SHA-256 guesses per second; a password-cracking GPU running hashcat manages billions.`;return found};
  const salted=()=>{const table={};words().forEach(w=>table[CFM.sha256(w)]=w);const pre=D.salted.filter(([,,hh])=>table[hh]).length;
    const found={};let tries=0;D.salted.forEach(([u,s,hh])=>{for(const w of words()){tries++;if(CFM.sha256(s+w)===hh){found[u]=w;break}}});draw(D.salted,found);const n=Object.keys(found).length;
    $('.cr',box).className='fb cr';$('.cr',box).textContent=`Now each user has a random salt, and the stored value is SHA-256(salt + password).\nThe lookup table from step 1 matches ${pre} hashes. It is useless, because every user's hash is different even for the same password.\nAttacking one user at a time still recovered ${n} of ${D.salted.length}, after ${tries} hash computations instead of ${words().length}.\nSalt stops precomputed tables and hides users who share a password. It does not save a weak password, because SHA-256 is still fast. That needs a slow hash.`;return{pre,n}};
  const slow=async()=>{const cr=$('.cr',box);if(!subtle){cr.textContent='Web Crypto is not available here.';return 0}if(!rate)measure();cr.className='fb cr';cr.textContent='Computing one PBKDF2 guess…';
    const base=await subtle.importKey('raw',te.encode('letmein'),'PBKDF2',false,['deriveBits']);const t0=performance.now();await subtle.deriveBits({name:'PBKDF2',salt:te.encode('5e1c0a9b7d2f4e61'),iterations:ITER,hash:'SHA-256'},base,256);const ms=performance.now()-t0;
    const ratio=Math.round(ms/1000*rate);
    cr.textContent=`One guess with PBKDF2-HMAC-SHA-256 at ${ITER.toLocaleString('en-US')} iterations took ${Math.round(ms)} ms in this tab, roughly ${ratio.toLocaleString('en-US')} times the cost of one plain SHA-256 guess.\nA 14-million-word list against one user would take about ${Math.round(14e6*ms/1000/86400).toLocaleString('en-US')} days here, compared with about ${Math.max(1,Math.round(14e6/rate))} seconds unsalted and fast.\nOWASP recommends Argon2id first (at least 19 MiB of memory, 2 iterations), because memory-hard hashing also blunts GPUs. PBKDF2 at ${ITER.toLocaleString('en-US')} iterations is the choice where FIPS validation is required.`;return ms};
  $('.c1',box).onclick=unsalted;$('.c2',box).onclick=salted;$('.c3',box).onclick=slow;
  box._api={unsalted,salted,slow};
}
const crackTest=async box=>{const f=[],A=box._api;const u=A.unsalted();if(Object.keys(u).length!==4)f.push('crack: expected 4 cracked, got '+Object.keys(u).length);if(u.kim||u.sam)f.push('crack: strong passwords should survive');
  const s=A.salted();if(s.pre!==0)f.push('crack: salted hashes matched the unsalted table');if(s.n!==4)f.push('crack: per-user salted attack should still find 4');
  return f};

/* ---------- lab terminal ---------- */
const F=D.files;
const PEM={'shop.pem':D.pem_shop,'int.pem':D.pem_int,'root.pem':D.pem_root,'legacy.pem':D.pem_legacy};
const DEPTH_OK='depth=2 C = US, O = Field Manual Lab, CN = Field Manual Lab Root CA\nverify return:1\ndepth=1 C = US, O = Field Manual Lab, CN = Field Manual Lab Issuing CA 1\nverify return:1\ndepth=0 CN = shop.test\nverify return:1\n';
const DEPTH_NOCA='depth=1 C = US, O = Field Manual Lab, CN = Field Manual Lab Issuing CA 1\nverify error:num=20:unable to get local issuer certificate\nverify return:1\ndepth=0 CN = shop.test\nverify return:1\n';
const DEPTH_LEG='depth=0 C = US, O = Shop Test, CN = legacy.shop.test\nverify error:num=18:self-signed certificate\nverify return:1\ndepth=0 C = US, O = Shop Test, CN = legacy.shop.test\nverify error:num=10:certificate has expired\nnotAfter=Mar  3 00:00:00 2025 GMT\nverify return:1\ndepth=0 C = US, O = Shop Test, CN = legacy.shop.test\nnotAfter=Mar  3 00:00:00 2025 GMT\nverify return:1\n';
const NOHS=(err,r,w)=>`${err}\nCONNECTED(00000003)\n---\nno peer certificate available\n---\nNo client certificate CA names sent\n---\nSSL handshake has read ${r} bytes and written ${w} bytes\nVerification: OK\n---\nNew, (NONE), Cipher is (NONE)`;
const ALERT70='error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:../ssl/record/rec_layer_s3.c:1599:SSL alert number 70';
const NOPROTO='error:0A0000BF:SSL routines:tls_setup_handshake:no protocols available:../ssl/statem/statem_lib.c:104:\nCONNECTED(00000003)\n---\nno peer certificate available\n---\nNo client certificate CA names sent\n---\nSSL handshake has read 0 bytes and written 7 bytes\nVerification: OK\n---';
const der=p=>Uint8Array.from(atob(p.replace(/-----[^-]+-----/g,'').replace(/\s+/g,'')),c=>c.charCodeAt(0));
const fp=p=>CFM.sha256(der(p)).toUpperCase().match(/../g).join(':');
function sclient(c){
  const t=c.split(' ').slice(2);let host='',ca=false,tls1=false,sec0=false,bad='';
  for(let i=0;i<t.length;i++){const a=t[i];
    if(a==='-connect')host=t[++i]||'';else if(a==='-servername')i++;else if(a==='-CAfile'){ca=t[++i]==='root.pem';if(!ca)bad='Use -CAfile root.pem, the lab\'s trusted root.'}
    else if(a==='-tls1')tls1=true;else if(a==='-cipher'){const v=(t[++i]||'').replace(/^['"]|['"]$/g,'');if(/@SECLEVEL=0/.test(v))sec0=true;else bad='This lab only knows -cipher \'DEFAULT:@SECLEVEL=0\'.'}
    else if(a==='-brief'||a==='-showcerts'){}else bad='Option '+a+' is not simulated here. Try -connect, -servername, -CAfile, -tls1 or -cipher.'}
  if(bad)return{e:bad};
  const m=/^([a-z.]+):(\d+)$/.exec(host);if(!m)return{e:'Usage: openssl s_client -connect host:443'};
  if(m[2]!=='443')return{e:`connect to ${host}: Connection refused (only port 443 is open in this lab)`};
  if(m[1]==='shop.test'||m[1]==='www.shop.test'){
    if(tls1&&!sec0)return{o:NOPROTO,x:'Your own OpenSSL refused before sending anything: TLS 1.0 needs SHA-1 and MD5 internally, which the default security level bans. Add -cipher \'DEFAULT:@SECLEVEL=0\' to test old protocols.'};
    if(tls1)return{o:NOHS(ALERT70,7,122),x:'Alert 70, protocol_version: shop.test refuses TLS 1.0. That is the result you want.'};
    if(ca)return{o:DEPTH_OK+D.sc_shop,x:'TLS 1.3, AES-256-GCM, X25519 key exchange, and a chain that verifies to the root you trusted with -CAfile.'};
    return{o:DEPTH_NOCA+D.sc_shop.replace('Verification: OK','Verification error: unable to get local issuer certificate').replace('Verify return code: 0 (ok)','Verify return code: 20 (unable to get local issuer certificate)'),x:'Same connection, but error 20: your system does not trust the lab\'s private root. Add -CAfile root.pem, the way a company pushes its internal root to staff devices.'};
  }
  if(m[1]==='legacy.shop.test'){
    if(tls1&&!sec0)return{o:NOPROTO,x:'Your own OpenSSL refused to try TLS 1.0 at its default security level. Add -cipher \'DEFAULT:@SECLEVEL=0\'.'};
    if(tls1)return{o:DEPTH_LEG+D.sc_leg,x:'The handshake completed over TLSv1.0. This server still speaks a protocol RFC 8996 deprecated in 2021, with a self-signed, expired, SHA-1 certificate.'};
    return{o:NOHS(ALERT70,7,318),x:'A modern client offered TLS 1.2 and 1.3 and the server answered with a protocol_version alert. It only speaks something older. Try -tls1.'};
  }
  return{e:`BIO_lookup_ex: ${m[1]}: Name or service not known`};
}
function x509(c){
  const m=/-in (\S+)/.exec(c),f=m&&m[1];if(!f||!PEM[f])return{e:'Could not open file or uri for loading certificate from '+(f||'?')};
  const txt={'shop.pem':D.x_shop,'legacy.pem':D.x_leg}[f];
  const line=(re)=>{const r=re.exec(txt||'');return r?r[1]:''};
  if(!txt)return{e:'This lab inspects shop.pem and legacy.pem. For the CA files, look at the s_client chain.'};
  if(/-text/.test(c))return{o:txt};
  const out=[];
  if(/-subject/.test(c))out.push('subject='+line(/Subject: (.*)/));
  if(/-issuer/.test(c))out.push('issuer='+line(/Issuer: (.*)/));
  if(/-dates/.test(c))out.push('notBefore='+line(/Not Before: (.*)/),'notAfter='+line(/Not After : (.*)/));
  if(/-ext subjectAltName/.test(c))out.push('X509v3 Subject Alternative Name: \n    '+line(/Subject Alternative Name: \n\s+(.*)/));
  if(/-fingerprint/.test(c))out.push('sha256 Fingerprint='+fp(PEM[f]));
  if(!out.length)return{e:'Add what to print, for example -noout -text, -noout -dates or -noout -fingerprint -sha256'};
  return{o:out.join('\n')};
}
const HC_RUN=()=>{const table={};WORDS.forEach(w=>table[CFM.sha256(w)]=w);const hit=LEAK.filter(([,hh])=>table[hh]);
  return{o:`hashcat (simulated output, real hashes)\n\nHashes: ${LEAK.length} digests; ${LEAK.length} unique digests, 1 unique salts\n\nDictionary cache built:\n* Filename..: wordlist.txt\n* Passwords.: ${WORDS.length}\n\n${hit.map(([,hh])=>hh+':'+table[hh]).join('\n')}\n\nSession..........: hashcat\nStatus...........: Exhausted\nHash.Mode........: 1400 (SHA2-256)\nHash.Target......: leak.txt\nGuess.Base.......: File (wordlist.txt)\nRecovered........: ${hit.length}/${LEAK.length} (${(hit.length/LEAK.length*100).toFixed(2)}%) Digests (total), ${hit.length}/${LEAK.length} (${(hit.length/LEAK.length*100).toFixed(2)}%) Digests (new)\nProgress.........: ${WORDS.length}/${WORDS.length} (100.00%)`,x:'Mode 1400 is raw, unsalted SHA-256. Status Exhausted means every word was tried. Run it again with --show to match passwords to users.'}};
const dataTest=()=>{const f=[];if(fp(PEM['shop.pem'])!==D.fp_shop)f.push('data: shop.pem fingerprint differs from OpenSSL');if(fp(PEM['legacy.pem'])!==D.fp_leg)f.push('data: legacy.pem fingerprint differs from OpenSSL');
  if(CMDS['sha256sum -c SHA256SUMS']().o!=='install.sh: FAILED\nagent.conf: OK\nREADME.txt: OK\nsha256sum: WARNING: 1 computed checksum did NOT match')f.push('data: checksum lab output wrong');
  if(CFM.sha256('')!=='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')f.push('data: SHA-256 of empty string wrong');
  if(!/Not After : Dec 30 00:00:00 2026 GMT/.test(D.x_shop))f.push('data: shop.pem expiry changed');return f};
const HC_SHOW=()=>{const table={};WORDS.forEach(w=>table[CFM.sha256(w)]=w);return{o:LEAK.filter(([,hh])=>table[hh]).map(([u,hh])=>`${u}:${hh}:${table[hh]}`).join('\n')}};
function shaFile(name){if(F[name]!=null)return CFM.sha256(F[name]);if(PEM[name])return CFM.sha256(PEM[name]+'\n');return null}
const LS='README.txt  SHA256SUMS  agent.conf  install.sh  int.pem  leak.txt  legacy.pem  root.pem  shop.pem  wordlist.txt';
const CMDS={
help:{o:`Lab: audit shop.test's cryptography. Lab clock: Thu Dec 10 2026.
Hosts: shop.test (203.0.113.80), legacy.shop.test (203.0.113.81)

Files and hashes
  ls | cat FILE | date
  sha256sum FILE ...
  sha256sum -c SHA256SUMS
  openssl dgst -sha256 FILE
  echo -n 'text' | sha256sum
  echo -n 'text' | base64
  echo 'aGk=' | base64 -d
  openssl rand -hex 16

TLS and certificates
  openssl s_client -connect HOST:443
    add -CAfile root.pem to trust the lab root
    add -tls1 -cipher 'DEFAULT:@SECLEVEL=0' to test TLS 1.0
  openssl x509 -in FILE -noout -text
    or -dates, -subject -issuer, -fingerprint -sha256
  openssl verify -CAfile root.pem -untrusted int.pem shop.pem
  openssl verify legacy.pem

Passwords
  hashcat -m 1400 -a 0 --username leak.txt wordlist.txt
  hashcat -m 1400 --username --show leak.txt`},
ls:{o:LS},
date:{o:'Thu Dec 10 09:14:02 UTC 2026'},
'sha256sum -c SHA256SUMS':()=>{let bad=0;const o=F['SHA256SUMS'].trim().split('\n').map(l=>{const [hh,n]=l.split(/\s+/);const ok=shaFile(n)===hh;if(!ok)bad++;return`${n}: ${ok?'OK':'FAILED'}`});if(bad)o.push(`sha256sum: WARNING: ${bad} computed checksum${bad>1?'s':''} did NOT match`);return{o:o.join('\n'),x:bad?'A file on disk does not match the checksum the vendor published. Do not run it; find out what changed.':''}},
'openssl verify -CAfile root.pem -untrusted int.pem shop.pem':{o:'shop.pem: OK',x:'The leaf chains through the intermediate (untrusted, just a helper) to a root you chose to trust, the signatures check out and the dates are valid on the lab clock.'},
'openssl verify legacy.pem':{o:'C = US, O = Shop Test, CN = legacy.shop.test\nerror 18 at 0 depth lookup: self-signed certificate\nerror legacy.pem: verification failed',x:'Self-signed: nobody but the server vouches for this key, so a visitor cannot tell it from an attacker\'s certificate.'},
'openssl verify -CAfile legacy.pem legacy.pem':{o:'C = US, O = Shop Test, CN = legacy.shop.test\nerror 10 at 0 depth lookup: certificate has expired\nerror legacy.pem: verification failed',x:'Even if you trust it explicitly, it expired on Mar 3 2025.'},
'hashcat -m 1400 -a 0 --username leak.txt wordlist.txt':HC_RUN,
'hashcat -m 1400 --username --show leak.txt':HC_SHOW,
'hashcat -m 1400 -a 0 leak.txt wordlist.txt':{e:'Token length exception: leak.txt lines start with a user name. Add --username.'}
};
function fallback(c){
  let m;
  if((m=/^cat (\S+)$/.exec(c)))return F[m[1]]!=null?{o:F[m[1]].replace(/\n$/,'')}:PEM[m[1]]?{o:PEM[m[1]]}:{e:`cat: ${m[1]}: No such file or directory`};
  if((m=/^sha256sum ((?:\S+ ?)+)$/.exec(c))&&!/^-/.test(m[1])){const o=m[1].split(' ').map(n=>{const hh=shaFile(n);return hh?`${hh}  ${n}`:`sha256sum: ${n}: No such file or directory`});return{o:o.join('\n')}}
  if((m=/^openssl dgst -sha256 (\S+)$/.exec(c))){const hh=shaFile(m[1]);return hh?{o:`SHA2-256(${m[1]})= ${hh}`}:{e:`dgst: Can't open "${m[1]}" for reading, No such file or directory`}}
  if((m=/^echo (-n )?(['"])(.*)\2 \| (sha256sum|base64|base64 -d)$/.exec(c))||(m=/^echo (-n )?()(\S+) \| (sha256sum|base64|base64 -d)$/.exec(c))){
    const s=m[3]+(m[1]?'':'\n'),tool=m[4];
    if(tool==='sha256sum')return{o:CFM.sha256(s)+'  -',x:m[1]?'':'Without -n, echo adds a newline, and the newline is hashed too. That is why this differs from an online SHA-256 of the same text.'};
    if(tool==='base64'){const b=te.encode(s);return{o:btoa(String.fromCharCode(...b)),x:'Base64 is an encoding, not encryption: no key, and anyone can reverse it.'}}
    try{return{o:new TextDecoder().decode(Uint8Array.from(atob(m[3]),ch=>ch.charCodeAt(0)))}}catch(e){return{e:'base64: invalid input'}}
  }
  if((m=/^openssl rand -hex (\d{1,3})$/.exec(c)))return{o:hex(crypto.getRandomValues(new Uint8Array(Math.min(+m[1],256)))),x:'Fresh output from a cryptographically secure random generator. Keys, salts and nonces come from here.'};
  if(/^openssl s_client /.test(c))return sclient(c);
  if(/^openssl x509 /.test(c))return x509(c);
  if(/^openssl verify/.test(c))return{e:'Try: openssl verify -CAfile root.pem -untrusted int.pem shop.pem, or openssl verify legacy.pem'};
  if(/^hashcat/.test(c))return{e:'Try: hashcat -m 1400 -a 0 --username leak.txt wordlist.txt'};
  return null;
}

CFM.register({id:7,title:'Cryptography and TLS',
intro:`<p class="lead">Cryptography gives you three guarantees: nobody else can read it, nobody changed it, and it really came from who it says. TLS combines all three to protect almost every connection on the internet.</p><p>Start with the crypto bench: hash, encrypt and sign real data with the same algorithms your browser uses for HTTPS. Then crack a password table, walk through a TLS 1.3 handshake, and audit a server with OpenSSL.</p>`,
hero:{t:'custom',render:bench,test:benchTest},
sections:[
{id:'blocks',title:'The building blocks',nav:'Building blocks',blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Primitive</th><th>What it does</th><th>Current choices</th><th>Avoid</th><th>Standard</th></tr></thead><tbody>
<tr><td><b>Hash</b></td><td>Turns any input into a fixed-size fingerprint. One-way: you cannot get the input back. Any change gives a different hash.</td><td>SHA-256, SHA-384, SHA-3</td><td>MD5, SHA-1 (collisions found)</td><td><span><a href="${FIPS('180-4','upd1')}">FIPS 180-4</a>, <a href="${FIPS(202)}">FIPS 202</a></span></td></tr>
<tr><td><b>Symmetric encryption</b></td><td>One shared key encrypts and decrypts. Fast enough for gigabytes. Modern modes also detect tampering (authenticated encryption).</td><td>AES-GCM, ChaCha20-Poly1305</td><td>DES, 3DES, RC4, AES-ECB</td><td><span><a href="${FIPS(197)}">FIPS 197</a>, <a href="${SP('38/d')}">SP 800-38D</a>, <a href="${RFC(8439)}">RFC 8439</a></span></td></tr>
<tr><td><b>Key exchange</b></td><td>Two strangers agree on a shared secret over an open network, without ever sending it.</td><td>X25519, ECDH P-256, ML-KEM (post-quantum)</td><td>Static RSA key transport, small Diffie-Hellman groups</td><td><span><a href="${FIPS(203)}">FIPS 203</a>, <a href="${RFC(7748)}">RFC 7748</a></span></td></tr>
<tr><td><b>Digital signature</b></td><td>The private key signs; anyone with the public key can verify. Proves origin and integrity.</td><td>ECDSA, Ed25519, RSA-PSS, ML-DSA</td><td>RSA under 2048 bits, anything signed with SHA-1</td><td><span><a href="${FIPS('186-5')}">FIPS 186-5</a>, <a href="${FIPS(204)}">FIPS 204</a></span></td></tr>
<tr><td><b>MAC</b></td><td>A keyed checksum. Proves the message is unchanged and came from someone holding the shared key.</td><td>HMAC-SHA-256, GCM's built-in tag</td><td>Home-made hash(key + message)</td><td><span><a href="${RFC(2104)}">RFC 2104</a></span></td></tr>
<tr><td><b>Key derivation and password hashing</b></td><td>Stretch a password or secret into keys. Password hashes are deliberately slow and salted.</td><td>Argon2id, scrypt, bcrypt, PBKDF2; HKDF for keys</td><td>Plain or unsalted SHA-256 or MD5 for passwords</td><td><span><a href="${SP('63/b/4')}">SP 800-63B-4</a>, <a href="${OWASP_PW}">OWASP</a></span></td></tr></tbody></table></div>
<div class="callout"><b>Encoding is not encryption.</b> Base64, hex and URL encoding only change how bytes are written down. They use no key, and anyone can reverse them. If you find <code>cGFzc3dvcmQ=</code> in a config file, the password is <code>password</code>. Try <code>echo 'cGFzc3dvcmQ=' | base64 -d</code> in the lab below.</div>
<p><b>Symmetric and asymmetric work together.</b> Public-key operations are slow, so real protocols use them only to agree on a key and to prove identity, then switch to fast symmetric encryption for the data. TLS, SSH, Signal and WireGuard all follow that pattern.</p>`},
{t:'sort',title:'Pick the right tool',intro:'For each job, choose the primitive that fits best.',itemLabel:'Job',options:['Hash','Symmetric encryption','Key exchange','Digital signature','Password hashing','Encoding (no security)'],items:[
['Prove a software update really came from the vendor',3,'The vendor signs with a private key; your device checks with the public key it already has.'],
['Store user passwords in a database',4,'A salted, slow hash such as Argon2id. Never encryption, which can be reversed by anyone holding the key.'],
['Encrypt a 4 GB backup quickly',1,'AES-GCM or ChaCha20-Poly1305. Public-key encryption is far too slow for bulk data.'],
['Set up a shared secret with a website you have never visited',2,'TLS uses an ephemeral key exchange such as X25519 or a hybrid with ML-KEM.'],
['Check that a downloaded ISO file was not corrupted',0,'Compare its SHA-256 with the published value. To also prove who published it, the checksum file should be signed.'],
['Put binary data inside a URL or JSON field',5,'Base64 makes bytes safe to carry as text. It hides nothing.']]}
]},
{id:'passwords',title:'Passwords, salts and slow hashes',nav:'Passwords',blocks:[
{t:'custom',panel:true,render:crack,test:crackTest},
{t:'html',h:`<div class="grid3" style="margin-top:16px"><div class="panel"><h3>Why plain hashes fail</h3><p>A fast hash lets an attacker try billions of guesses per second on a GPU. Without a salt, one computation per guess tests every user at once, and identical passwords show up as identical hashes.</p></div><div class="panel"><h3>What NIST requires</h3><p><a href="${SP('63/b/4')}">SP 800-63B-4</a> says stored passwords must be salted and hashed with a function designed to be costly to compute, and that services must check new passwords against lists of known breached ones.</p></div><div class="panel"><h3>What OWASP recommends</h3><p>Argon2id with at least 19 MiB of memory, 2 iterations and 1 lane. Otherwise scrypt, bcrypt (cost 10 or more) or PBKDF2-HMAC-SHA-256 at 600,000 iterations (<a href="${OWASP_PW}">cheat sheet</a>).</p></div></div>`}
]},
{id:'tls',title:'Inside a TLS 1.3 handshake',nav:'TLS 1.3',cols:true,blocks:[
{t:'custom',panel:true,render:tls,test:tlsTest},
{t:'html',h:`<p>TLS 1.3 is now <a href="${RFC(9846)}">RFC 9846</a>, which replaced RFC 8446 in 2026 without changing the protocol's shape. What changed from TLS 1.2 matters to defenders:</p><ul>
<li><b>Forward secrecy always.</b> Every connection uses a fresh key exchange. Stealing the server's private key later does not decrypt traffic recorded earlier. TLS 1.2 still allowed RSA key transport, which did not have this property.</li>
<li><b>Only AEAD ciphers.</b> A handful of cipher suites remain, all authenticated encryption (AES-GCM, ChaCha20-Poly1305, AES-CCM). CBC modes, RC4, compression and renegotiation are gone, and with them attacks such as POODLE, BEAST, CRIME and Lucky 13.</li>
<li><b>More is hidden.</b> The certificate is encrypted. The server name in ClientHello is still visible unless both sides use Encrypted Client Hello.</li>
<li><b>Faster.</b> One round trip instead of two, or zero with session resumption (0-RTT early data, which can be replayed, so servers must only accept it for safe requests).</li></ul>
<p>TLS 1.0 and 1.1 were formally deprecated by <a href="${RFC(8996)}">RFC 8996</a> in 2021. US federal servers have had to support TLS 1.3 since January 2024 under <a href="${SP('52/r2')}">NIST SP 800-52 Rev. 2</a>. Anything still offering TLS 1.0 is a finding in an audit.</p>`}
]},
{id:'certs',title:'Certificates and the chain of trust',nav:'Certificates',cols:true,blocks:[
{t:'html',h:`<div class="fig"><svg viewBox="0 0 360 250" role="img" aria-label="Chain of trust from a root CA to a website certificate"><g font-size="13"><rect x="70" y="8" width="220" height="54" rx="8" fill="var(--soft)" stroke="var(--ink)" stroke-width="2"/><text x="180" y="30" text-anchor="middle" font-weight="700">Root CA</text><text x="180" y="50" text-anchor="middle" style="fill:var(--muted)">self-signed, in your trust store</text>
<rect x="70" y="98" width="220" height="54" rx="8" fill="var(--panel)" stroke="var(--ip)" stroke-width="2"/><text x="180" y="120" text-anchor="middle" font-weight="700">Issuing (intermediate) CA</text><text x="180" y="140" text-anchor="middle" style="fill:var(--muted)">signed by the root</text>
<rect x="70" y="188" width="220" height="54" rx="8" fill="var(--panel)" stroke="var(--red)" stroke-width="2"/><text x="180" y="210" text-anchor="middle" font-weight="700">shop.test</text><text x="180" y="230" text-anchor="middle" style="fill:var(--muted)">signed by the issuing CA</text>
<line x1="180" y1="62" x2="180" y2="88" stroke="var(--ink)" stroke-width="2"/><polygon points="180,97 174,86 186,86" style="fill:var(--ink)"/><line x1="180" y1="152" x2="180" y2="178" stroke="var(--ink)" stroke-width="2"/><polygon points="180,187 174,176 186,176" style="fill:var(--ink)"/></g></svg></div>
<p>A certificate binds a public key to a name, and a certificate authority (CA) signs it to vouch that the requester controls that name. Your browser accepts shop.test's certificate only if all of these hold (<a href="${RFC(5280)}">RFC 5280</a>):</p><ol><li>The name you typed is in the Subject Alternative Name list.</li><li>Today is between Not Before and Not After.</li><li>Each signature checks out up to a root in your trust store.</li><li>The server proves it holds the private key (CertificateVerify).</li><li>The certificate has not been revoked, and for public sites it appears in <a href="https://certificate.transparency.dev/">Certificate Transparency</a> logs.</li></ol>`},
{t:'html',h:`<h3>Shorter lives for certificates</h3><p>The CA/Browser Forum, where CAs and browser makers set the rules for public certificates, passed <a href="${SC081}">ballot SC-081v3</a> in 2025. It cuts the maximum lifetime in steps:</p><div class="tablebox"><table><thead><tr><th>Issued on or after</th><th>Maximum validity</th></tr></thead><tbody><tr><td>Before 15 Mar 2026</td><td>398 days</td></tr><tr><td>15 Mar 2026</td><td>200 days</td></tr><tr><td>15 Mar 2027</td><td>100 days</td></tr><tr><td>15 Mar 2029</td><td>47 days</td></tr></tbody></table></div><p>Short lifetimes limit how long a stolen key or a mis-issued certificate stays useful, and they force automated renewal (usually with the ACME protocol, <a href="${RFC(8555)}">RFC 8555</a>). Expired certificates are one of the most common causes of outages, which is why the lab asks you to read the expiry date.</p>
<h3>What attackers do with certificates</h3><ul><li>Phishing sites get free, valid certificates too. The padlock means the connection is encrypted, not that the site is honest.</li><li>Malware and corporate proxies install their own root CA to read HTTPS traffic. An unexpected root in a trust store is a strong sign of compromise.</li><li>Defenders watch Certificate Transparency logs for certificates issued for their domains that they did not request.</li></ul>`}
]},
{id:'pq',title:'Post-quantum cryptography',nav:'Post-quantum',blocks:[{t:'html',h:`<div class="grid3">
<div class="panel"><h3>The threat</h3><p>A large enough quantum computer running Shor's algorithm would break RSA and elliptic-curve cryptography, which protect nearly all key exchanges and signatures today. Nobody has built one yet, but attackers can record encrypted traffic now and decrypt it later ("harvest now, decrypt later"). Data that must stay secret for years is already at risk.</p></div>
<div class="panel"><h3>The new standards</h3><p>NIST published three post-quantum standards in August 2024: <a href="${FIPS(203)}">FIPS 203</a> ML-KEM for key exchange, <a href="${FIPS(204)}">FIPS 204</a> ML-DSA and <a href="${FIPS(205)}">FIPS 205</a> SLH-DSA for signatures. A fourth, FN-DSA (FIPS 206), is not final yet. Symmetric algorithms such as AES-256 and SHA-256 remain safe at their current sizes.</p></div>
<div class="panel"><h3>The migration</h3><p><a href="${IR8547}">NIST IR 8547</a> (final, October 2026) lists which algorithms, such as RSA and ECDSA, must be replaced and how they will be phased out. US policy sets 2035 as the target for finishing the move, and Executive Order 14412 requires the most sensitive federal systems to switch key exchange by 2030 and signatures by 2031 (<a href="${PQNEWS}">NIST</a>). For TLS, <a href="${RFC(10024)}">RFC 10024</a> (2026) standardizes hybrid key exchange such as X25519MLKEM768, which combines X25519 with ML-KEM so the connection stays safe if either one is broken. Major browsers and CDNs already negotiate it by default (<a href="https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/">Cloudflare's support table</a>).</p></div></div>
<p class="mini">In the lab, the server runs OpenSSL 3.0, which predates ML-KEM, so it negotiates plain X25519. OpenSSL 3.5 and later offer X25519MLKEM768.</p>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'openssl',w:'The Swiss Army knife of cryptography: connect to TLS servers, inspect and create certificates, hash, encrypt and generate random data.',h:'A command-line front end to the OpenSSL library, which many Linux servers use for TLS. Each subcommand (s_client, x509, verify, dgst, rand, req) is a separate tool with its own man page.',c:['openssl s_client -connect example.com:443 -servername example.com','openssl x509 -in cert.pem -noout -subject -issuer -dates -ext subjectAltName','openssl verify -CAfile root.pem -untrusted intermediate.pem cert.pem','openssl rand -hex 32'],r:'In s_client output, check the "New, TLSv1.3, Cipher is ..." line for protocol and cipher, "Verify return code: 0 (ok)" for trust, and the chain\'s NotAfter dates. Non-zero verify codes name the exact problem (10 expired, 18 self-signed, 20 unknown issuer).',sec:'Audit a server\'s TLS setup, debug certificate errors, confirm which certificate a host really serves, and generate keys and test certificates.',src:[[OSSL('s_client'),'openssl-s_client'],[OSSL('x509'),'openssl-x509'],[OSSL('verify'),'openssl-verify']]},
{n:'sha256sum / Get-FileHash',w:'Compute and check file hashes on Linux (sha256sum) and Windows PowerShell (Get-FileHash).',h:'Both read the file and print its SHA-256 digest. sha256sum -c reads a list of "hash  filename" lines and reports OK or FAILED for each.',c:['sha256sum file.iso','sha256sum -c SHA256SUMS','Get-FileHash .\\file.iso -Algorithm SHA256'],r:'Compare the full digest, not just the first few characters. A FAILED line means the file on disk is not the file that was published.',sec:'Verify downloads, spot tampered files, and look up malware samples by hash on threat-intelligence services.',src:[['https://man7.org/linux/man-pages/man1/sha256sum.1.html','sha256sum(1)'],['https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash','Microsoft Learn: Get-FileHash']]},
{n:'hashcat',w:'A GPU password-recovery tool used by penetration testers and attackers to crack password hashes.',h:'You give it a hash mode (-m: 0 is MD5, 1400 is SHA-256, 1000 is Windows NTLM, 3200 is bcrypt), an attack mode (-a 0 is a word list, -a 3 is a mask such as ?u?l?l?l?d?d) and the hashes. It hashes guesses on the GPU and compares them to the targets.',c:['hashcat -m 1400 -a 0 hashes.txt wordlist.txt','hashcat -m 1000 -a 0 ntlm.txt wordlist.txt -r rules/best64.rule','hashcat -m 1400 --show hashes.txt','hashcat -b -m 1400'],r:'Cracked hashes print as hash:password. The status block shows Recovered (how many fell) and Speed per device. -b benchmarks how fast your hardware is against a given mode.',sec:'Defenders use it in authorized audits to measure how many staff passwords fall to common word lists, and to show why slow hashes matter. Never run it on hashes you are not authorized to test.',src:[[HC,'hashcat example hashes and modes'],['https://hashcat.net/wiki/doku.php?id=hashcat','hashcat wiki']]},
{n:'testssl.sh',w:'A free script that tests a server\'s TLS configuration: protocols, ciphers, certificate, and known vulnerabilities.',h:'It opens many TLS handshakes with different settings and reports which ones the server accepts, then checks for issues such as Heartbleed, ROBOT and weak Diffie-Hellman groups.',c:['./testssl.sh https://example.com','./testssl.sh --protocols --server-defaults example.com'],r:'Each finding is graded (OK, LOW, MEDIUM, HIGH, CRITICAL). Look first for offered SSLv3, TLS 1.0 or 1.1, weak ciphers, and certificate problems.',sec:'A quick audit of your own servers, or of a target within an authorized test, without installing a scanner.',src:[['https://testssl.sh/','testssl.sh']]}
]}]},
{id:'lab',title:'Lab: audit shop.test',nav:'Lab',cols:true,blocks:[
{t:'terminal',prompt:'analyst@lab:~$',start:'help',cmds:CMDS,fallback,intro:`<p>The shop runs two HTTPS hosts and ships an agent installer. Find out which host has weak TLS, when the good certificate expires, whether the installer was tampered with, and how bad the leaked password table is. The certificates and handshake outputs are real OpenSSL results from lab servers; the hashes are computed live.</p>`,chips:['help','ls','openssl s_client -connect shop.test:443 -servername shop.test','openssl s_client -connect shop.test:443 -servername shop.test -CAfile root.pem','openssl s_client -connect legacy.shop.test:443',"openssl s_client -connect legacy.shop.test:443 -tls1 -cipher 'DEFAULT:@SECLEVEL=0'",'openssl x509 -in shop.pem -noout -text','openssl x509 -in legacy.pem -noout -text','openssl verify legacy.pem','cat SHA256SUMS','sha256sum -c SHA256SUMS','cat leak.txt','hashcat -m 1400 -a 0 --username leak.txt wordlist.txt'],testCmds:["openssl s_client -connect shop.test:443 -tls1 -cipher 'DEFAULT:@SECLEVEL=0'",'openssl s_client -connect shop.test:443 -tls1','openssl x509 -in shop.pem -noout -dates','openssl x509 -in shop.pem -noout -fingerprint -sha256','openssl verify -CAfile root.pem -untrusted int.pem shop.pem','cat install.sh','sha256sum install.sh agent.conf','openssl dgst -sha256 README.txt',"echo -n 'abc' | sha256sum","echo 'cGFzc3dvcmQ=' | base64 -d","echo -n 'hello' | base64",'openssl rand -hex 16','hashcat -m 1400 --username --show leak.txt','date','hashcat -m 1400 -a 0 leak.txt wordlist.txt'],expectErr:['hashcat -m 1400 -a 0 leak.txt wordlist.txt']},
{t:'check',title:'Your findings',intro:'Some answers need commands that are not on the buttons.',qs:[
{q:'Which host still accepts TLS 1.0?',ph:'host name',mode:'ci',ans:['legacy.shop.test'],ok:'Correct. Disable TLS 1.0 and 1.1 there, or retire the host.',hint:'Connect to each host with -tls1 and the SECLEVEL cipher string. Which one completes a handshake?'},
{q:'Which hash algorithm signs the legacy certificate?',ph:'algorithm',mode:'ci',ans:['SHA-1','sha1','sha1WithRSAEncryption','RSA-SHA1','sha1 with rsa'],ok:'Correct: sha1WithRSAEncryption. Browsers stopped trusting SHA-1 certificates in 2017 after practical collisions.',hint:'Read the Signature Algorithm line of openssl x509 -in legacy.pem -noout -text.'},
{q:'On what date does the shop.test certificate expire? (YYYY-MM-DD)',ph:'2026-01-31',mode:'ci',ans:['2026-12-30','dec 30 2026','30 dec 2026'],ok:'Correct: Dec 30 2026, 20 days after the lab clock. Set renewal alerts well before that.',hint:'openssl x509 -in shop.pem -noout -dates, then read notAfter.'},
{q:'Which file fails its checksum?',ph:'file name',mode:'ci',ans:['install.sh'],ok:'Correct. Never run a file whose hash does not match the published list.',hint:'sha256sum -c SHA256SUMS'},
{q:'What IP address does the tampered file contact?',ph:'IPv4 address',ans:['198.51.100.66'],ok:'Correct. The added line downloads and runs a script from 198.51.100.66: a supply chain attack.',hint:'cat the file that failed and look for a line that is not about installing the agent.'},
{q:'How many of the 6 leaked passwords did the word list crack?',ph:'number',ans:['4'],ok:'Correct: 4 of 6, in a fraction of a second.',hint:'Run hashcat, then read the Recovered line.'},
{q:'Which two users\' passwords survived? (comma separated)',ph:'user, user',mode:'set',ans:['kim,sam'],ok:'Correct. Long or random passwords were not in the list. The other four would not have survived even with a salt, only with a slow hash and a breached-password check.',hint:'hashcat -m 1400 --username --show leak.txt lists the ones that fell. Compare with cat leak.txt.'}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'custom',render:()=>{},test:()=>dataTest()},{t:'quiz',qs:[
{q:'Why does TLS 1.3 use a fresh key exchange for every connection?',o:['It is faster than reusing keys','So stealing the server\'s private key later cannot decrypt recorded traffic','Certificates require it','To avoid needing a CA'],a:1,e:'That property is forward secrecy. The server\'s long-term key only signs the handshake; it never encrypts the session key.',s:RFC(9846)},
{q:'A config file contains api_key=c2VjcmV0LXZhbHVl. How protected is that key?',o:['Encrypted with AES','Hashed, so it cannot be recovered','Not at all: it is Base64 and decodes instantly','Protected by TLS'],a:2,e:'Base64 is an encoding with no key. It decodes to secret-value.',s:RFC(4648)},
{q:'What does adding a unique salt to each password hash defeat?',o:['Weak passwords','Precomputed tables and spotting users who share a password','Phishing','Keyloggers'],a:1,e:'Salts force attackers to attack each user separately. Only a slow hash and blocking breached passwords help with weak ones.',s:SP('63/b/4')},
{q:'You flip one bit of AES-GCM ciphertext. What happens on decryption?',o:['One character of the output changes','The output is random garbage','Decryption fails because the authentication tag does not match','Nothing'],a:2,e:'GCM is authenticated encryption: any change to the ciphertext, nonce or tag makes decryption fail.',s:SP('38/d')},
{q:'Which TLS 1.3 message proves the server holds the certificate\'s private key?',o:['ServerHello','Certificate','CertificateVerify','EncryptedExtensions'],a:2,e:'Anyone can send a copy of a public certificate. CertificateVerify is a signature over the handshake that only the private key holder can make.',s:RFC(9846)},
{q:'Two files have the same SHA-256 hash. What can you conclude?',o:['They are almost certainly identical','They have the same name','They were encrypted with the same key','Nothing at all'],a:0,e:'No SHA-256 collision has ever been found. For MD5 and SHA-1, attackers can deliberately make different files with the same hash.',s:FIPS('180-4','upd1')},
{q:'Why are browsers deploying hybrid X25519MLKEM768 key exchange now, before quantum computers exist?',o:['It is faster than X25519','Attackers can record traffic today and decrypt it once a quantum computer exists','Certificates require it from 2026','It replaces AES'],a:1,e:'Harvest now, decrypt later. The hybrid stays secure as long as either X25519 or ML-KEM holds.',s:RFC(10024)},
{q:'A certificate\'s Not After date has passed. What does a browser do?',o:['Connects silently','Shows a full-page warning and blocks by default','Downgrades to HTTP','Renews it automatically'],a:1,e:'Validity dates are part of path validation. Only the site owner can fix it, by renewing.',s:RFC(5280)}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[RFC(9846),'RFC 9846','TLS 1.3 (obsoletes RFC 8446)'],[RFC(8996),'RFC 8996','deprecating TLS 1.0 and 1.1'],[RFC(10024),'RFC 10024','post-quantum hybrid key agreement for TLS 1.3'],[RFC(5280),'RFC 5280','X.509 certificates and path validation'],[RFC(8555),'RFC 8555','ACME automated certificates'],['https://certificate.transparency.dev/','Certificate Transparency'],[SC081,'CA/Browser Forum ballot SC-081v3','certificate lifetime schedule'],
[FIPS('180-4','upd1'),'NIST FIPS 180-4','SHA-2 hash functions'],[FIPS(202),'NIST FIPS 202','SHA-3'],[FIPS(197),'NIST FIPS 197','AES'],[SP('38/d'),'NIST SP 800-38D','GCM mode'],[FIPS('186-5'),'NIST FIPS 186-5','digital signatures'],[FIPS(203),'NIST FIPS 203','ML-KEM'],[FIPS(204),'NIST FIPS 204','ML-DSA'],[FIPS(205),'NIST FIPS 205','SLH-DSA'],[IR8547,'NIST IR 8547','transition to post-quantum cryptography'],[PQNEWS,'NIST news','post-quantum transition dates'],[SP('52/r2'),'NIST SP 800-52 Rev. 2','TLS guidelines'],[SP('63/b/4'),'NIST SP 800-63B-4','authentication and password storage'],['https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm','NIST','retiring SHA-1'],
[RFC(7748),'RFC 7748','X25519'],[RFC(8439),'RFC 8439','ChaCha20-Poly1305'],[RFC(2104),'RFC 2104','HMAC'],[RFC(4648),'RFC 4648','Base64'],[OWASP_PW,'OWASP Password Storage Cheat Sheet'],[MDN_WC,'MDN','Web Crypto API used by the bench'],[OSSL('s_client'),'OpenSSL s_client manual'],[HC,'hashcat example hashes'],['https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/','Cloudflare','post-quantum support by client']
]}]}
]});
}
