/* Module 12: Social engineering (phishing, pretexting, reading email headers)
   The header X-ray, DMARC explainer and domain X-ray run entirely in the browser; nothing pasted is sent anywhere.
   Punycode follows RFC 3492 and was checked against Node's url.domainToASCII. DMARC tags follow RFC 9989 (May 2026). */
{
const {esc,h,$,$$}=CFM;
const RFC=n=>`https://www.rfc-editor.org/rfc/rfc${n}`;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const IC3PR='https://www.fbi.gov/news/press-releases/cryptocurrency-and-ai-scams-bilk-americans-of-billions';
const IC3='https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf';
const CISAPH='https://www.cisa.gov/resources-tools/resources/phishing-guidance-stopping-attack-cycle-phase-one';
const CISASE='https://www.cisa.gov/news-events/news/avoiding-social-engineering-and-phishing-attacks';
const SPIDER='https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a';
const SP177='https://csrc.nist.gov/pubs/sp/800/177/r1/final';
const GSEND='https://support.google.com/mail/answer/81126';
const UTS39='https://www.unicode.org/reports/tr39/';

/* ---------- helpers: domains ---------- */
const addrOf=a=>{a=String(a||'');const m=/<([^<>]*)>\s*$/.exec(a);return(m?m[1]:a).trim()};
const domOf=a=>{const m=/@([^>\s"]+)/.exec(addrOf(a));return m?m[1].toLowerCase().replace(/[>.]+$/,''):''};
const atDom=t=>{const m=/@([\w.-]+)/.exec(t||'');return m?m[1].toLowerCase():''};
const orgOf=d=>String(d||'').split('.').slice(-2).join('.');
function puny(label){const base=36,tmin=1,tmax=26,skew=38,damp=700;const cps=[...label].map(c=>c.codePointAt(0));
  let out=cps.filter(c=>c<128).map(c=>String.fromCharCode(c)).join('');const b=out.length;let hh=b;if(b)out+='-';
  let n=128,delta=0,bias=72;
  const adapt=(d,num,first)=>{d=first?Math.floor(d/damp):d>>1;d+=Math.floor(d/num);let k=0;while(d>((base-tmin)*tmax)>>1){d=Math.floor(d/(base-tmin));k+=base}return k+Math.floor((base-tmin+1)*d/(d+skew))};
  const dig=d=>String.fromCharCode(d+22+75*(d<26));
  while(hh<cps.length){const m=Math.min(...cps.filter(c=>c>=n));delta+=(m-n)*(hh+1);n=m;
    for(const c of cps){if(c<n)delta++;if(c===n){let q=delta;for(let k=base;;k+=base){const t=k<=bias?tmin:k>=bias+tmax?tmax:k-bias;if(q<t)break;out+=dig(t+(q-t)%(base-t));q=Math.floor((q-t)/(base-t))}out+=dig(q);bias=adapt(delta,hh+1,hh===b);delta=0;hh++}}
    delta++;n++}
  return out}
const toAscii=d=>String(d).normalize('NFC').toLowerCase().split('.').map(l=>/^[\x00-\x7f]*$/.test(l)?l:'xn--'+puny(l)).join('.');
const CONF={'а':'a','е':'e','о':'o','р':'p','с':'c','у':'y','х':'x','і':'i','ј':'j','ѕ':'s','ԁ':'d','ӏ':'l','һ':'h','ο':'o','α':'a','ν':'v','ι':'i','κ':'k','τ':'t','0':'o','1':'l'};
const skel=d=>[...String(d).normalize('NFKC').toLowerCase()].map(c=>CONF[c]||c).join('').replace(/rn/g,'m').replace(/vv/g,'w');
const lev=(a,b)=>{const d=Array.from({length:a.length+1},(_,i)=>[i]);for(let j=1;j<=b.length;j++)d[0][j]=j;for(let i=1;i<=a.length;i++)for(let j=1;j<=b.length;j++)d[i][j]=Math.min(d[i-1][j]+1,d[i][j-1]+1,d[i-1][j-1]+(a[i-1]===b[j-1]?0:1));return d[a.length][b.length]};
const BRANDS=['shop.test','northbank.test'];
const scriptOf=c=>/[\x00-\x7f]/.test(c)?'Latin (ASCII)':/\p{Script=Latin}/u.test(c)?'Latin':/\p{Script=Cyrillic}/u.test(c)?'Cyrillic':/\p{Script=Greek}/u.test(c)?'Greek':/\p{Script=Han}/u.test(c)?'Han':'other';
function lookalike(d){d=String(d).toLowerCase();const out=[];if(!d)return out;
  for(const b of BRANDS){if(d===b)continue;const s=skel(d),bl=b.split('.')[0];
    if(s===b)out.push({b,why:`uses look-alike characters to imitate ${b}`});
    else if(lev(s,b)<=1)out.push({b,why:`is one character away from ${b} (typosquatting)`});
    else if(s.split('.')[0].includes(bl)&&s!==b)out.push({b,why:`contains the brand "${bl}" plus extra words (combosquatting)`})}
  return out}

/* ---------- header parsing ---------- */
function parseHeaders(raw){
  const text=String(raw).replace(/\r\n/g,'\n'),cut=text.search(/\n\s*\n/),head=cut>=0?text.slice(0,cut):text;
  const list=[];head.split('\n').forEach(l=>{if(/^[ \t]/.test(l)&&list.length)list[list.length-1][1]+=' '+l.trim();else{const m=/^([!-9;-~]+):\s*(.*)$/.exec(l);if(m)list.push([m[1],m[2]])}});
  const get=n=>{const x=list.find(([k])=>k.toLowerCase()===n);return x?x[1]:''};
  const all=n=>list.filter(([k])=>k.toLowerCase()===n).map(x=>x[1]);
  const hops=all('received').map(r=>{const from=(/from\s+(\S+)/i.exec(r)||[])[1]||'?',ip=(/\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)\]/i.exec(r)||[])[1]||'',by=(/\bby\s+(\S+)/i.exec(r)||[])[1]||'?',ds=r.includes(';')?r.slice(r.lastIndexOf(';')+1).trim():'',t=Date.parse(ds);return{from,ip,by,ds,t:isNaN(t)?null:t}}).reverse();
  const ar=all('authentication-results').join(' ');
  const res=k=>{const m=new RegExp('\\b'+k+'=(\\w+)','i').exec(ar);return m?m[1].toLowerCase():''};
  const dkimd=(/header\.d=([\w.-]+)/i.exec(ar)||[])[1]||(/\bd=([\w.-]+)/i.exec(get('dkim-signature'))||[])[1]||'';
  const mailfrom=(/smtp\.mailfrom=(?:[^@\s;]*@)?([\w.-]+)/i.exec(ar)||[])[1]||domOf(get('return-path'));
  const pol=(/dmarc=\w+\s*\(([^)]*)\)/i.exec(ar)||[])[1]||'';
  const from=get('from'),disp=from.replace(/<[^<>]*>\s*$/,'').trim().replace(/^"|"$/g,'');
  return{list,get,from,disp,fromD:domOf(from),reply:get('reply-to'),replyD:domOf(get('reply-to')),rp:get('return-path'),subject:get('subject'),date:get('date'),hops,spf:res('spf'),dkim:res('dkim'),dmarc:res('dmarc'),dkimd:dkimd.toLowerCase(),mailfrom:mailfrom.toLowerCase(),pol}}
function flagsOf(p){const f=[];
  if(!p.fromD)f.push('No From address could be read. Paste the full header block, from the top down to the first empty line.');
  if(p.dmarc==='fail')f.push(`DMARC failed: nothing proves that ${p.fromD} sent this.${/none/i.test(p.pol)?' The domain\'s policy is p=none, so the receiver delivered it anyway.':''}`);
  if(!p.dmarc)f.push('No DMARC result was recorded, so the From address is unverified.');
  if(/fail/.test(p.spf))f.push(`SPF ${p.spf}: the sending server is not authorized for ${p.mailfrom||'the envelope domain'}.`);
  if(p.dkim&&p.dkim!=='pass')f.push(`DKIM ${p.dkim}: no valid signature.`);
  if(p.replyD&&orgOf(p.replyD)!==orgOf(p.fromD))f.push(`Replies go to ${p.replyD}, not ${p.fromD}. Answering would reach someone else.`);
  if(atDom(p.disp)&&atDom(p.disp)!==p.fromD)f.push('The display name contains a different email address, to fool readers who only see the name.');
  lookalike(p.fromD).forEach(x=>f.push(`The sender domain ${p.fromD} ${x.why}.`));
  if(/xn--/.test(p.fromD))f.push(`The sender domain contains punycode (${p.fromD}), which can hide look-alike Unicode letters.`);
  return f}

/* ---------- hero: header X-ray ---------- */
const SAMPLES={
'Normal newsletter':`Return-Path: <bounce+n7731@mail.northbank.test>
Received: from mx.recipient.test (mx.recipient.test [192.0.2.25])
	by inbox.recipient.test with LMTP; Wed, 09 Dec 2026 09:14:07 +0000
Received: from out1.mail.northbank.test (out1.mail.northbank.test [192.0.2.80])
	by mx.recipient.test with ESMTPS (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384)
	for <kim@recipient.test>; Wed, 09 Dec 2026 09:14:06 +0000
Authentication-Results: mx.recipient.test;
	spf=pass (192.0.2.80 is permitted) smtp.mailfrom=mail.northbank.test;
	dkim=pass header.d=northbank.test header.s=s2026;
	dmarc=pass (p=reject) header.from=northbank.test
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=northbank.test; s=s2026;
	h=from:to:subject:date:message-id; bh=(body hash); b=(signature)
From: Northbank <news@northbank.test>
To: kim@recipient.test
Subject: Your December statement is ready
Date: Wed, 09 Dec 2026 09:14:02 +0000
Message-ID: <20261209091402.7731@mail.northbank.test>`,
'Spoofed parcel notice':`Return-Path: <noreply@parcelpost.test>
Received: from mx.recipient.test (mx.recipient.test [192.0.2.25])
	by inbox.recipient.test with LMTP; Wed, 09 Dec 2026 07:41:19 +0000
Received: from dsl-203-0-113-45.example.net (dsl-203-0-113-45.example.net [203.0.113.45])
	by mx.recipient.test with ESMTP
	for <kim@recipient.test>; Wed, 09 Dec 2026 07:41:18 +0000
Authentication-Results: mx.recipient.test;
	spf=fail (203.0.113.45 is not permitted) smtp.mailfrom=parcelpost.test;
	dkim=none;
	dmarc=fail (p=none) header.from=parcelpost.test
From: "Parcel Delivery" <noreply@parcelpost.test>
Reply-To: claims@quick-mail.test
To: kim@recipient.test
Subject: Your parcel is on hold: pay 1.99 redelivery fee
Date: Wed, 09 Dec 2026 07:41:02 +0000
Message-ID: <a81c3f.9921@dsl-203-0-113-45.example.net>`,
'Look-alike domain':`Return-Path: <security@northbank-alerts.test>
Received: from mx.recipient.test (mx.recipient.test [192.0.2.25])
	by inbox.recipient.test with LMTP; Wed, 09 Dec 2026 11:02:44 +0000
Received: from mail.northbank-alerts.test (vps-140.example.org [198.51.100.140])
	by mx.recipient.test with ESMTPS (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384)
	for <kim@recipient.test>; Wed, 09 Dec 2026 11:02:43 +0000
Authentication-Results: mx.recipient.test;
	spf=pass smtp.mailfrom=northbank-alerts.test;
	dkim=pass header.d=northbank-alerts.test header.s=m1;
	dmarc=pass (p=reject) header.from=northbank-alerts.test
From: "Northbank Security <security@northbank.test>" <security@northbank-alerts.test>
To: kim@recipient.test
Subject: Unusual sign-in blocked: verify within 24 hours
Date: Wed, 09 Dec 2026 11:02:39 +0000
Message-ID: <0b17e2@northbank-alerts.test>`};
const stat=v=>v?`<b class="${v==='pass'?'ok':'no'}">${esc(v)}</b>`:'<b class="no">none</b>';
function xray(box){
  box.className='panel';
  box.innerHTML=`<h3>Email header X-ray</h3><p class="mini" style="margin:0 0 8px">Pick a sample, or paste the headers of a real email (in Gmail: More, Show original; in Outlook: View, View message source). Everything runs in your browser; nothing you paste is sent anywhere.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px">${Object.keys(SAMPLES).map((k,i)=>`<button type="button" class="toggle smp${i?'':' on'}" data-k="${esc(k)}" style="min-width:0;padding:4px 10px">${esc(k)}</button>`).join('')}</div>
<textarea class="mono hx short" rows="7" spellcheck="false" aria-label="Raw email headers"></textarea>
<div style="margin:8px 0"><button type="button" class="go xr">X-ray it</button></div><div class="xo" aria-live="polite"></div>`;
  const ta=$('.hx',box),out=$('.xo',box);
  const run=()=>{const p=parseHeaders(ta.value),fl=flagsOf(p);
    const al=(d)=>d?(orgOf(d)===orgOf(p.fromD)?'<span class="ok">aligned</span>':'<span class="no">not aligned</span>'):'';
    out.innerHTML=`<div class="tablebox"><table class="stack"><tbody>
<tr><td>From</td><td><span style="overflow-wrap:anywhere">${esc(p.from||'(missing)')}</span></td></tr>
${p.reply?`<tr><td>Reply-To</td><td style="overflow-wrap:anywhere">${esc(p.reply)}</td></tr>`:''}
<tr><td>Subject</td><td>${esc(p.subject)}</td></tr>
<tr><td>SPF</td><td>${stat(p.spf)} for envelope domain ${esc(p.mailfrom||'?')} ${al(p.mailfrom)}</td></tr>
<tr><td>DKIM</td><td>${stat(p.dkim)}${p.dkimd?` signed by d=${esc(p.dkimd)} ${al(p.dkimd)}`:''}</td></tr>
<tr><td>DMARC</td><td>${stat(p.dmarc)}${p.pol?` <span class="mini">(${esc(p.pol)})</span>`:''} for ${esc(p.fromD||'?')}</td></tr></tbody></table></div>
<p class="mini" style="margin:6px 0 2px">Route, read from the bottom Received header up (the bottom one is added first, closest to the sender):</p>
<ol class="mini" style="margin:0 0 8px;padding-left:1.4em">${p.hops.map((x,i)=>`<li><span class="mono" style="overflow-wrap:anywhere">${esc(x.from)}${x.ip?` [${esc(x.ip)}]`:''} → ${esc(x.by)}</span>${i&&x.t&&p.hops[i-1].t!==null?` <span>(+${Math.round((x.t-p.hops[i-1].t)/1000)} s)</span>`:''}</li>`).join('')||'<li>No Received headers found</li>'}</ol>
${fl.length?`<p class="no" style="margin:0">Red flags</p><ul style="margin:4px 0 0">${fl.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`:`<p class="ok" style="margin:0">No technical red flags.</p><p class="mini" style="margin:2px 0 0">That proves which domain sent it, not that the content is honest. Read the message too.</p>`}`;
    return fl};
  box.addEventListener('click',e=>{const b=e.target.closest('.smp');if(!b)return;$$('.smp',box).forEach(x=>x.classList.toggle('on',x===b));ta.value=SAMPLES[b.dataset.k];run()});
  $('.xr',box).onclick=run;ta.value=SAMPLES['Normal newsletter'];run();box._run=run;box._ta=ta;
}
const xrayTest=box=>{const f=[];const t=(k,re,not)=>{box._ta.value=SAMPLES[k];const fl=box._run().join(' | ');if(re&&!re.test(fl))f.push(`x-ray "${k}": expected ${re} in "${fl}"`);if(not&&not.test(fl))f.push(`x-ray "${k}": did not expect ${not}`)};
  t('Normal newsletter',null,/./);t('Spoofed parcel notice',/DMARC failed.*p=none/);t('Spoofed parcel notice',/quick-mail\.test/);t('Look-alike domain',/combosquatting/);t('Look-alike domain',/display name contains/);
  const p=parseHeaders(SAMPLES['Spoofed parcel notice']);if(p.hops.length!==2||p.hops[0].ip!=='203.0.113.45')f.push('x-ray: hop order or IP wrong');if(p.spf!=='fail'||p.dmarc!=='fail'||p.dkim!=='none')f.push('x-ray: auth results misread');
  box._ta.value='hello';box._run();if(!/No From address/.test($('.xo',box).textContent))f.push('x-ray: garbage input not flagged');
  box._ta.value=SAMPLES['Normal newsletter'];box._run();
  if(puny('bücher')!=='bcher-kva'||toAscii('shоp.test')!=='xn--shp-ted.test'||toAscii('аpple.test')!=='xn--pple-43d.test'||toAscii('сайт.test')!=='xn--80aswg.test'||toAscii('paypaӏ.test')!=='xn--paypa-iof.test')f.push('punycode: RFC 3492 vectors failed');
  return f};

/* ---------- spot the phish ---------- */
const SPOT=[
[1,'IT Service Desk &lt;it-support@shop-support.test&gt;','The sender\'s domain is shop-support.test, not shop.test. Anyone can register a domain that contains your company\'s name.'],
[1,'Action required: your password expires in 2 hours','Manufactured urgency. A short deadline is meant to stop you from checking.'],
[1,'📎 Password_Policy.htm','An HTML attachment opens a local web page, often a fake sign-in form that bypasses link scanning.'],
[1,'Dear user,','A generic greeting. Your own IT team knows your name.'],
[1,'confirm your current password','No legitimate process asks you to type your current password to "keep" it.'],
[1,'Keep my current password','The button\'s real target is https://shop-support.test.account-check.example/keep?u=you. Read the whole host name from the right: it belongs to account-check.example.'],
[0,'shop.test','Logos and company names are trivial to copy. Not a red flag, but not proof of anything either.'],
[0,'IT Service Desk, Building 2, ext. 4100','A plausible signature is easy to fake, so it is not evidence either way. Use it to call back on a number you already know, not one in the email.']];
function spot(box){
  const s=i=>`<button type="button" class="sf" data-i="${i}">${SPOT[i][1]}</button>`;
  box.innerHTML=`<h3>Spot the phish</h3><p class="mini" style="margin:0 0 8px">This email reached a shop.test employee. Click every part that is a warning sign. Six are real red flags; two parts are normal.</p>
<div style="border:1px solid var(--line);border-radius:8px;padding:12px;background:var(--panel);overflow-wrap:anywhere">
<div class="mini">From: ${s(0)}</div><div class="mini">To: you@shop.test</div><div class="mini">Subject: <b>${s(1)}</b></div><div class="mini">${s(2)}</div>
<hr style="border:0;border-top:1px solid var(--line);margin:8px 0"><p style="margin:0 0 6px"><b>${s(6)}</b> IT</p>
<p style="margin:0 0 6px">${s(3)}</p><p style="margin:0 0 6px">Our records show your password expires today. To avoid losing access to email and payroll, ${s(4)} below within 2 hours.</p>
<p style="margin:0 0 6px">${s(5).replace('class="sf"','class="sf btnlike"')}</p><p class="mini" style="margin:0">Thank you,<br>${s(7)}</p></div>
<p class="fb spf" aria-live="polite"></p><p class="mini spx" style="margin:0"></p>`;
  const found=new Set();
  box.addEventListener('click',e=>{const b=e.target.closest('.sf');if(!b)return;const i=+b.dataset.i,[flag,,why]=SPOT[i];
    b.classList.add(flag?'hit':'meh');if(flag)found.add(i);
    $('.spx',box).innerHTML=`${flag?'<b class="no">Red flag.</b>':'<b>Normal part.</b>'} ${esc(why)}`;
    const n=found.size,sc=$('.spf',box);sc.className='fb spf '+(n===6?'ok':'');sc.textContent=`${n} of 6 red flags found.${n===6?' Report it with your mail client\'s report button, then delete it.':''}`});
}
const spotTest=box=>{const f=[];$$('.sf',box).forEach(b=>b.click());if(!/6 of 6/.test($('.spf',box).textContent))f.push('spot: clicking every flag should give 6 of 6');if($$('.sf.hit',box).length!==6||$$('.sf.meh',box).length!==2)f.push('spot: flag classes wrong');
  $$('.sf',box).forEach(b=>b.classList.remove('hit','meh'));$('.spf',box).textContent='';$('.spx',box).textContent='';return f};

/* ---------- DMARC record explainer (RFC 9989) ---------- */
const TAGS={v:'Version. Must be DMARC1 and come first.',p:'Policy for mail that fails DMARC: none (just report), quarantine (spam folder) or reject (refuse it).',sp:'Policy for existing subdomains, if different from p.',np:'Policy for subdomains that do not exist, a favourite of spoofers (new in RFC 9989).',adkim:'DKIM alignment: r (relaxed, same organizational domain) or s (strict, exact domain). Default r.',aspf:'SPF alignment: r or s, as for adkim. Default r.',rua:'Where receivers send daily aggregate reports (RFC 9990).',ruf:'Where receivers send per-message failure reports (RFC 9991). Many receivers do not send these, for privacy reasons.',fo:'Which failures trigger failure reports: 0 (all mechanisms failed, default), 1 (any failed), d (DKIM), s (SPF).',t:'Test mode (new in RFC 9989): t=y asks receivers not to apply the policy fully while you test it.',psd:'Marks a public suffix domain (y), or says this domain is not one (n). Default u.'};
const GONE={pct:'pct was removed in RFC 9989 (2026). Receivers applied it inconsistently; use t=y to test instead.',rf:'rf was removed in RFC 9989 (2026).',ri:'ri was removed in RFC 9989 (2026); receivers send aggregate reports daily regardless.'};
function dmarcExplain(rec){const out={rows:[],warn:[],p:null};const parts=String(rec).trim().replace(/^"|"$/g,'').split(';').map(s=>s.trim()).filter(Boolean);
  if(!parts.length){out.warn.push('Paste a record such as: v=DMARC1; p=reject; rua=mailto:reports@shop.test');return out}
  parts.forEach((pt,i)=>{const m=/^([a-z]+)\s*=\s*(.*)$/i.exec(pt);if(!m){out.warn.push(`"${pt}" is not a tag=value pair.`);return}const k=m[1].toLowerCase(),v=m[2];
    if(i===0&&(k!=='v'||v!=='DMARC1'))out.warn.push('The record must start with v=DMARC1, or receivers ignore all of it.');
    if(GONE[k]){out.warn.push(GONE[k]);out.rows.push([k,v,'Obsolete.']);return}
    if(!TAGS[k]){out.warn.push(`Unknown tag "${k}" is ignored.`);return}
    if(/^(p|sp|np)$/.test(k)&&!/^(none|quarantine|reject)$/.test(v))out.warn.push(`${k}=${v} is not valid: use none, quarantine or reject.`);
    if(/^(adkim|aspf)$/.test(k)&&!/^[rs]$/.test(v))out.warn.push(`${k}=${v} is not valid: use r or s.`);
    if(k==='p')out.p=v;out.rows.push([k,v,TAGS[k]])});
  if(parts.length&&out.p===null&&!out.warn.some(w=>/v=DMARC1/.test(w)))out.warn.push('No p= tag, so receivers treat it as p=none.');
  out.verdict=out.p==='reject'?'Strongest setting: receivers should refuse mail that fails DMARC.':out.p==='quarantine'?'Failing mail goes to spam. Move to reject once your reports show all your real mail passes.':'Monitoring only: spoofed mail is still delivered. Use the rua reports to find all your real senders, then move to quarantine and reject.';
  return out}
function dmarcBox(box){
  const EX=['v=DMARC1; p=none; rua=mailto:dmarc-reports@shop.test; pct=50','v=DMARC1; p=reject; sp=reject; np=reject; adkim=s; rua=mailto:dmarc@northbank.test','v=DMARC1; p=quarantine; t=y; rua=mailto:dmarc@shop.test'];
  box.innerHTML=`<h3>Read a DMARC record</h3><p class="mini" style="margin:0 0 8px">A domain publishes its policy as a DNS TXT record at _dmarc.domain. Paste one, or try the examples. Check any real domain with <code>dig +short txt _dmarc.example.com</code>.</p>
<input type="text" class="dm mono" aria-label="DMARC record" spellcheck="false" style="width:100%"><div class="chips" style="margin-top:6px">${EX.map((x,i)=>`<button type="button" class="dx" data-i="${i}">Example ${i+1}</button>`).join('')}</div><div class="do" aria-live="polite"></div>`;
  const inp=$('.dm',box);const run=()=>{const r=dmarcExplain(inp.value);$('.do',box).innerHTML=`${r.rows.length?`<div class="tablebox"><table class="stack"><tbody>${r.rows.map(([k,v,d])=>`<tr><td class="mono">${esc(k)}=${esc(v)}</td><td>${esc(d)}</td></tr>`).join('')}</tbody></table></div>`:''}${r.warn.map(w=>`<p class="no" style="margin:4px 0">${esc(w)}</p>`).join('')}${r.rows.length?`<p class="fb" style="margin:6px 0 0">${esc(r.verdict)}</p>`:''}`;return r};
  inp.addEventListener('input',run);box.addEventListener('click',e=>{const b=e.target.closest('.dx');if(b){inp.value=EX[+b.dataset.i];run()}});inp.value=EX[0];run();box._set=v=>{inp.value=v;return run()};
}
const dmarcTest=box=>{const f=[];let r=box._set('v=DMARC1; p=none; rua=mailto:a@shop.test; pct=50');if(!r.warn.some(w=>/pct was removed/.test(w)))f.push('dmarc: pct not flagged');if(!/Monitoring only/.test(r.verdict))f.push('dmarc: p=none verdict wrong');
  r=box._set('v=DMARC1; p=reject; np=reject; adkim=s');if(r.warn.length||!/Strongest/.test(r.verdict))f.push('dmarc: good record flagged: '+r.warn.join(';'));
  r=box._set('p=reject; v=DMARC1');if(!r.warn.some(w=>/must start/.test(w)))f.push('dmarc: wrong order not flagged');
  r=box._set('v=DMARC1; p=maybe');if(!r.warn.some(w=>/not valid/.test(w)))f.push('dmarc: bad p not flagged');
  r=box._set('v=DMARC1; rua=mailto:x@y.test');if(!r.warn.some(w=>/treat it as p=none/.test(w)))f.push('dmarc: missing p not flagged');
  box._set('v=DMARC1; p=none; rua=mailto:dmarc-reports@shop.test; pct=50');return f};

/* ---------- domain X-ray ---------- */
function domBox(box){
  const EX=['shоp.test','sh0p.test','northbank-alerts.test','nortbank.test','bücher.test','shop.test'];
  box.innerHTML=`<h3>Domain X-ray</h3><p class="mini" style="margin:0 0 8px">Type or paste a domain. It shows every character's real identity and the ASCII (punycode) form that DNS actually uses, and compares it with two brands from this course, shop.test and northbank.test.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap"><input type="text" class="dd mono" aria-label="Domain name" spellcheck="false" style="flex:1;min-width:160px"><button type="button" class="go dgo">X-ray</button></div>
<div class="chips" style="margin-top:6px">${EX.map(x=>`<button type="button" class="de" data-d="${esc(x)}">${esc(x)}</button>`).join('')}</div><div class="dout" aria-live="polite"></div>`;
  const inp=$('.dd',box);
  const run=()=>{const d=inp.value.trim().toLowerCase(),o=$('.dout',box);if(!d||/\s|\/|@/.test(d)){o.innerHTML='<p class="no">Type a bare domain such as shop.test.</p>';return null}
    const asc=toAscii(d),chars=[...d.replace(/\./g,'')],scripts=[...new Set(chars.filter(c=>!/[0-9-]/.test(c)).map(scriptOf).map(s=>s.replace(' (ASCII)','')))],la=lookalike(d);
    const odd=chars.filter(c=>!/[a-z0-9-]/.test(c));
    o.innerHTML=`<p style="margin:8px 0 4px">DNS name: <b class="mono">${esc(asc)}</b>${asc!==d?' <span class="mini">(the browser may show either form)</span>':''}</p>
${odd.length?`<div class="tablebox"><table class="stack"><tbody>${odd.map(c=>`<tr><td class="mono">${esc(c)}</td><td>U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4,'0')}, ${esc(scriptOf(c))}${CONF[c]?`, looks like "${esc(CONF[c])}"`:''}</td></tr>`).join('')}</tbody></table></div>`:''}
${scripts.length>1?`<p class="no" style="margin:4px 0">Mixes scripts: ${esc(scripts.join(' and '))}. Browsers show such names as punycode because mixing is a classic spoofing trick (Unicode UTS #39).</p>`:''}
${la.length?la.map(x=>`<p class="no" style="margin:4px 0">This domain ${esc(x.why)}.</p>`).join(''):BRANDS.includes(d)?'<p class="ok" style="margin:4px 0">This is the real brand domain.</p>':`<p class="mini" style="margin:4px 0">No resemblance to the course brands found. Unicode in a domain is not suspicious by itself: ${esc(d)} may be a perfectly normal name in its language.</p>`}`;return{asc,la,scripts}};
  $('.dgo',box).onclick=run;inp.addEventListener('keydown',e=>{if(e.key==='Enter')run()});box.addEventListener('click',e=>{const b=e.target.closest('.de');if(b){inp.value=b.dataset.d;run()}});inp.value=EX[0];run();
  box._set=d=>{inp.value=d;return run()};
}
const domTest=box=>{const f=[];let r=box._set('shоp.test');if(r.asc!=='xn--shp-ted.test'||!r.la.length||r.scripts.length<2)f.push('domain x-ray: Cyrillic o not caught');
  r=box._set('sh0p.test');if(!r.la.some(x=>/look-alike/.test(x.why)))f.push('domain x-ray: digit zero not caught');r=box._set('nortbank.test');if(!r.la.some(x=>/typosquatting/.test(x.why)))f.push('domain x-ray: typo not caught');
  r=box._set('northbank-alerts.test');if(!r.la.some(x=>/combosquatting/.test(x.why)))f.push('domain x-ray: combosquat not caught');r=box._set('shop.test');if(r.la.length)f.push('domain x-ray: real domain flagged');
  r=box._set('bücher.test');if(r.la.length||r.asc!=='xn--bcher-kva.test')f.push('domain x-ray: normal IDN mishandled');box._set('shоp.test');return f};

/* ---------- lab: phishing triage ---------- */
const ATTACH=`<html><body><h2>Shop.test Payroll: 2026 bonus statement</h2>
<form action="https://login.shop-support.test/sso" method="post">
Email <input name="email"> Password <input name="password" type="password">
<button>View statement</button></form></body></html>`;
const B64=btoa(ATTACH).replace(/.{76}/g,'$&\n');
const EML=`Return-Path: <payroll@shop-support.test>
Received: from mx1.shop.test (mx1.shop.test [192.0.2.25])
	by mbox.shop.test with LMTP; Wed, 09 Dec 2026 08:12:41 +0000
Received: from mail.shop-support.test (vps-140.example.org [198.51.100.140])
	by mx1.shop.test with ESMTPS (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384)
	for <staff@shop.test>; Wed, 09 Dec 2026 08:12:40 +0000
Authentication-Results: mx1.shop.test;
	spf=pass (198.51.100.140 is permitted) smtp.mailfrom=shop-support.test;
	dkim=pass header.d=shop-support.test header.s=s1;
	dmarc=pass (p=reject) header.from=shop-support.test
From: "Shop.test Payroll" <payroll@shop-support.test>
To: staff@shop.test
Subject: 2026 year-end bonus statement: confirm by 5 PM today
Date: Wed, 09 Dec 2026 08:12:33 +0000
Message-ID: <7f3a91c0@shop-support.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

Dear colleague,

Your 2026 year-end bonus statement is ready. Review it and confirm your
bank details by 5 PM today, or the payment moves to the February run.

View statement: https://shop-support.test/bonus?id=8812

Shop.test Payroll

--b1
Content-Type: text/html; name="Bonus_Statement.htm"
Content-Disposition: attachment; filename="Bonus_Statement.htm"
Content-Transfer-Encoding: base64

(saved separately as Bonus_Statement.htm.b64)
--b1--`;
const PROXY=`2026-12-09T08:31:07Z akim    10.1.3.21 GET  https://shop-support.test/bonus?id=8812 302
2026-12-09T08:31:08Z akim    10.1.3.21 GET  https://login.shop-support.test/sso?id=8812 200
2026-12-09T08:44:52Z jlee    10.1.3.17 GET  https://shop-support.test/bonus?id=8812 302
2026-12-09T08:44:53Z jlee    10.1.3.17 GET  https://login.shop-support.test/sso?id=8812 200
2026-12-09T08:47:16Z jlee    10.1.3.17 POST https://login.shop-support.test/sso 302
2026-12-09T08:47:17Z jlee    10.1.3.17 GET  https://shop.test/ 200
2026-12-09T08:58:30Z mpatel  10.1.3.33 GET  https://shop-support.test/bonus?id=8812 302
2026-12-09T08:58:31Z mpatel  10.1.3.33 GET  https://login.shop-support.test/sso?id=8812 200
2026-12-09T09:20:02Z rgarcia 10.1.3.40 GET  https://shop-support.test/bonus?id=8812 403 BLOCKED (added to blocklist 09:15)
2026-12-09T09:22:45Z akim    10.1.3.21 GET  https://shop.test/intranet 200`;
const FILES={'reported.eml':EML,'proxy.log':PROXY,'Bonus_Statement.htm.b64':B64};
const DNS={'txt shop.test':'"v=spf1 ip4:192.0.2.0/24 include:_spf.mailhost.test -all"','txt _dmarc.shop.test':'"v=DMARC1; p=none; rua=mailto:dmarc-reports@shop.test"','txt shop-support.test':'"v=spf1 ip4:198.51.100.140 -all"','txt _dmarc.shop-support.test':'"v=DMARC1; p=reject; adkim=s; aspf=s"','txt s1._domainkey.shop-support.test':'"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv3l...IDAQAB"','mx shop-support.test':'10 mail.shop-support.test.','a shop-support.test':'198.51.100.140','a login.shop-support.test':'198.51.100.140','mx shop.test':'10 mx1.shop.test.'};
const CMDS={
help:{o:`Lab: a staff member reported this email at 09:10. Find out what it is,
who it reached, and who fell for it.

  ls                                  files in the case folder
  cat reported.eml                    the reported message, raw
  cat proxy.log                       web proxy log for the morning
  grep [-i] TEXT FILE                 lines of FILE containing TEXT
  base64 -d Bonus_Statement.htm.b64   decode the attachment safely as text
  dig +short txt|mx|a DOMAIN          DNS lookups (SPF, DMARC, DKIM keys)
  whois DOMAIN                        domain registration record
  curl -sI URL                        response headers only (redirects)`},
ls:{o:'Bonus_Statement.htm.b64  proxy.log  reported.eml'},
'whois shop-support.test':{o:`Domain Name: shop-support.test
Registry Domain ID: D481193-TEST
Registrar: Example Registrar, LLC
Creation Date: 2026-12-07T21:44:10Z
Registry Expiry Date: 2027-12-07T21:44:10Z
Registrant Organization: REDACTED FOR PRIVACY
Name Server: ns1.example-dns.test
Name Server: ns2.example-dns.test`,x:'Look at the creation date. Brand-new domains are a strong phishing signal; many mail filters and proxies treat them with suspicion.'},
'whois shop.test':{o:`Domain Name: shop.test
Registrar: Example Registrar, LLC
Creation Date: 2009-03-02T10:11:00Z
Registrant Organization: Shop.test Ltd`}
};
function fallback(c){let m;
  if((m=/^cat (\S+)$/.exec(c)))return FILES[m[1]]?{o:FILES[m[1]]}:{e:`cat: ${m[1]}: No such file or directory`};
  if((m=/^grep (-i )?(?:"([^"]+)"|'([^']+)'|(\S+)) (\S+)$/.exec(c))){const file=FILES[m[5]];if(!file)return{e:`grep: ${m[5]}: No such file or directory`};const q=m[2]||m[3]||m[4],ci=!!m[1];
    const r=file.split('\n').filter(l=>ci?l.toLowerCase().includes(q.toLowerCase()):l.includes(q));return r.length?{o:r.join('\n')}:{x:'No lines matched.'}}
  if(/^base64 (-d|--decode) Bonus_Statement\.htm\.b64$/.test(c))return{o:ATTACH,x:'Decoding as text is safe; opening it in a browser is not. It is a fake sign-in form: whatever is typed goes straight to the attacker.'};
  if((m=/^dig (?:\+short )?(txt|mx|a) (\S+?)\.?(?: \+short)?$/i.exec(c))){const k=m[1].toLowerCase()+' '+m[2].toLowerCase();return k in DNS?{o:DNS[k]}:{x:'(no answer)'}}
  if(/^dig /.test(c))return{e:'usage: dig +short txt|mx|a DOMAIN'};
  if((m=/^whois (\S+)$/.exec(c)))return{e:`whois: no record for ${m[1]} in this lab`};
  if((m=/^curl -s?I (\S+)$/.exec(c))){const u=m[1].replace(/^['"]|['"]$/g,'');
    if(/^https:\/\/shop-support\.test\/bonus/.test(u))return{o:'HTTP/2 302\nlocation: https://login.shop-support.test/sso?id=8812\nserver: nginx\ndate: Wed, 09 Dec 2026 09:31:02 GMT',x:'Only headers were fetched. In real work, open suspicious links only from an isolated analysis machine or a sandbox service.'};
    if(/^https:\/\/login\.shop-support\.test\/sso/.test(u))return{o:'HTTP/2 200\ncontent-type: text/html; charset=utf-8\nserver: nginx\ncache-control: no-store'};
    return{e:`curl: (6) Could not resolve host in this lab`}}
  return null}

CFM.register({id:12,title:'Social engineering',
intro:`<p class="lead">Most attacks start with a person being persuaded to do something: click a link, type a password, approve a prompt, or change a payment. Technology helps, but you need to be able to read the evidence yourself.</p><p>Start with the header X-ray: it reads an email's hidden headers the way an analyst does, and you can paste your own. Then spot a phish, learn how SPF, DKIM and DMARC really work (DMARC got a new standard in 2026), catch look-alike domains, and run a full phishing investigation.</p>`,
hero:{t:'custom',render:xray,test:xrayTest},
sections:[
{id:'how',title:'How social engineering works',nav:'Tactics',cols:true,blocks:[
{t:'html',h:`<p>Social engineering exploits normal human habits: helping, obeying authority, acting fast under pressure. Attackers combine a <b>pretext</b> (a believable story and role, such as "IT support" or "the CFO, travelling") with a <b>channel</b> and a <b>request</b>.</p>
<div class="tablebox"><table class="stack"><thead><tr><th>Lever</th><th>What it sounds like</th></tr></thead><tbody>
<tr><td><b>Authority</b></td><td>"This is the CEO. I need this done now."</td></tr><tr><td><b>Urgency</b></td><td>"Your account will be closed in 2 hours."</td></tr><tr><td><b>Fear</b></td><td>"Unusual sign-in detected. Verify or lose access."</td></tr><tr><td><b>Helpfulness</b></td><td>"I'm locked out before a client demo, can you reset my MFA?"</td></tr><tr><td><b>Curiosity and greed</b></td><td>"Your bonus statement is attached."</td></tr><tr><td><b>Familiarity</b></td><td>A reply in an existing email thread, from a hacked partner mailbox.</td></tr></tbody></table></div>`},
{t:'html',h:`<h3>Channels</h3><ul><li><b>Phishing</b> by email, and <b>spearphishing</b> aimed at one person or team (<a href="${ATT('T1566')}">ATT&amp;CK T1566</a>).</li><li><b>Business email compromise (BEC)</b>: a real or spoofed executive or supplier mailbox asks for a payment or bank-detail change.</li><li><b>Vishing</b> (voice, <a href="${ATT('T1566/004')}">T1566.004</a>), now with AI-cloned voices, and <b>smishing</b> (SMS).</li><li><b>Quishing</b>: QR codes that bypass email link scanning and move the victim to a phone.</li><li><b>Help desk pretexting</b>: calling IT as an employee to reset a password or MFA. CISA's advisory on Scattered Spider (<a href="${SPIDER}">AA23-320A</a>) describes this exact technique.</li><li><b>MFA fatigue</b>: flooding a user with approval prompts (<a href="${ATT('T1621')}">T1621</a>, module 8).</li></ul>
<div class="panel"><h3>By the numbers</h3><p style="margin:0">The FBI's Internet Crime Complaint Center received <b>1,008,597 complaints</b> in 2025, with nearly <b>$21 billion</b> in reported losses. Phishing and spoofing were among the most reported crime types, and 22,364 complaints involving AI cost nearly $893 million (<a href="${IC3PR}">FBI, April 2026</a>; <a href="${IC3}">full report</a>).</p></div>`}]},
{id:'spot',title:'Spot the phish',nav:'Spot it',cols:true,blocks:[
{t:'custom',panel:true,render:spot,test:spotTest},
{t:'sort',title:'Name the technique',intro:'Each scenario is a different kind of social engineering.',itemLabel:'Scenario',options:['Spearphishing','Business email compromise','Vishing','Smishing','Quishing','MFA fatigue'],items:[
['An email to one engineer mentions her conference talk and links to "your slides" on a file-sharing look-alike site.',0,'Tailored to one person using public information: spearphishing.'],
['Finance gets a message from the CEO\'s real mailbox asking to change a supplier\'s bank details before Friday\'s payment run.',1,'A payment-diversion request from a trusted mailbox, often one that was hacked earlier: BEC. Verify by calling a known number.'],
['A caller who sounds exactly like your manager asks you to read out the code that just arrived by SMS.',2,'Voice phishing, possibly with a cloned voice. A code someone asks you to read out is a code for their login.'],
['A text says your parcel is held and asks for a 1.99 fee at a link.',3,'SMS phishing. Small fees are used to collect card details.'],
['A sticker on a car-park payment machine has a QR code that opens a payment page.',4,'QR phishing. Check the address the camera shows before opening it, and pay through the official app.'],
['At 2 a.m. an employee\'s phone shows 30 sign-in approval prompts in a row.',5,'Push bombing. The password is already stolen. Deny, report, and move to number matching or passkeys.']]}]},
{id:'auth',title:'SPF, DKIM and DMARC',nav:'Email auth',cols:true,blocks:[
{t:'steps',title:'How a receiver decides whether mail is really from a domain',steps:[
{m:'Two different "from" addresses',d:'The sending server announces an <b>envelope</b> sender in the SMTP <code>MAIL FROM</code> command (<a href="'+RFC(5321)+'">RFC 5321</a>); it becomes the Return-Path. The <b>From:</b> header you see is just text inside the message (<a href="'+RFC(5322)+'">RFC 5322</a>). On its own, nothing stops anyone writing any From: address.'},
{m:'SPF checks the sending server',who:'RFC 7208',d:'The receiver looks up the TXT record of the envelope domain, for example <code>v=spf1 ip4:192.0.2.0/24 -all</code>, and checks whether the connecting IP is listed. Result: pass, fail, softfail or neutral. SPF says nothing about the visible From:, and it breaks when mail is forwarded.'},
{m:'DKIM checks a signature',who:'RFC 6376',d:'The sending domain signs selected headers and the body with a private key. The signature names the domain (d=) and a selector (s=); the receiver fetches the public key from <code>s._domainkey.d</code>. A pass proves that domain signed it and that the signed parts were not changed.'},
{m:'DMARC ties it to the From: domain',who:'RFC 9989',d:'DMARC passes only if SPF or DKIM passes <b>and</b> its domain is aligned with the From: domain (the same organizational domain, or exactly the same in strict mode). The From: domain\'s policy at <code>_dmarc.domain</code> says what to do with failures: none, quarantine or reject.'},
{m:'Reports go back to the owner',who:'RFC 9990',d:'Receivers send daily aggregate reports to the address in rua=, listing every server that sent mail using the domain and whether it passed. This is how an owner finds every legitimate sender before switching to reject.'},
{m:'The verdict is written down',who:'RFC 8601',d:'The receiver records its results in the Authentication-Results header, which is what the X-ray at the top reads.'}],
src:`<a href="${RFC(7208)}">RFC 7208</a>, <a href="${RFC(6376)}">RFC 6376</a>, <a href="${RFC(9989)}">RFC 9989</a>, <a href="${RFC(9990)}">RFC 9990</a>, <a href="${RFC(8601)}">RFC 8601</a>.`},
{t:'custom',panel:true,render:dmarcBox,test:dmarcTest},
{t:'html',h:`<h3>What changed in 2026</h3><p>In May 2026 the IETF published DMARC as a full standard: <a href="${RFC(9989)}">RFC 9989</a> (the protocol), <a href="${RFC(9990)}">RFC 9990</a> (aggregate reports) and <a href="${RFC(9991)}">RFC 9991</a> (failure reports). They replace the 2015 informational RFC 7489. The main changes:</p><ul><li><b>pct=</b> is gone; <b>t=y</b> now signals test mode.</li><li><b>np=</b> sets a policy for subdomains that do not exist, which attackers like to invent.</li><li>A DNS "tree walk" replaces the Public Suffix List for finding the organizational domain.</li><li>For DMARC, SPF counts only for the MAIL FROM domain, never the HELO name.</li></ul>
<h3>Why this matters to everyone</h3><p>Large mailbox providers now require authentication from bulk senders: Google, for example, requires SPF, DKIM and DMARC from anyone sending 5,000 or more messages a day to Gmail accounts (<a href="${GSEND}">Google sender guidelines</a>). NIST's <a href="${SP177}">SP 800-177 Rev. 1</a> covers the full set of trustworthy email technologies.</p><p><b>The limit:</b> DMARC proves which domain sent a message. It cannot tell you whether that domain is honest, as the look-alike sample shows.</p>`}]},
{id:'lookalike',title:'Look-alike domains',nav:'Look-alikes',cols:true,blocks:[
{t:'html',h:`<p>When spoofing a real domain is blocked by DMARC, attackers register a domain that only looks like it. Common tricks:</p>
<div class="tablebox"><table class="stack"><thead><tr><th>Trick</th><th>Example of shop.test</th></tr></thead><tbody>
<tr><td><b>Typosquatting</b>: one character off</td><td>shpo.test, shop.tset</td></tr><tr><td><b>Look-alike characters</b>: digits or letter pairs</td><td>sh0p.test, rn for m</td></tr><tr><td><b>Homographs</b>: letters from other alphabets</td><td>shоp.test with a Cyrillic о (U+043E)</td></tr><tr><td><b>Combosquatting</b>: brand plus a word</td><td>shop-support.test, shop-payroll.test</td></tr><tr><td><b>Subdomain tricks</b>: the brand on the left</td><td>shop.test.account-check.example</td></tr></tbody></table></div>
<p>Unicode domain names are stored in DNS as ASCII "punycode" starting with <code>xn--</code> (<a href="${RFC(3492)}">RFC 3492</a>). Browsers show the punycode form when a name mixes alphabets in risky ways, following the confusable-character data in Unicode's <a href="${UTS39}">UTS #39</a>.</p><p><b>Read a link from the right.</b> In <code>https://shop.test.account-check.example/login</code>, the domain that matters is account-check.example.</p>`},
{t:'custom',panel:true,render:domBox,test:domTest}]},
{id:'lab',title:'Lab: investigate a reported phish',nav:'Lab',blocks:[
{t:'terminal',prompt:'soc@triage:~$',start:'help',cmds:CMDS,fallback,intro:`<p>At 09:10 a staff member clicked "Report phishing" on an email about their bonus. You are on call. Work out what it is, who it reached, and who needs help right now.</p>`,
chips:['help','cat reported.eml','whois shop-support.test','dig +short txt _dmarc.shop-support.test','dig +short txt _dmarc.shop.test','cat proxy.log','grep POST proxy.log','base64 -d Bonus_Statement.htm.b64','curl -sI https://shop-support.test/bonus?id=8812'],testCmds:['ls','grep -i received reported.eml','dig +short txt shop-support.test','dig +short txt s1._domainkey.shop-support.test','dig +short mx shop-support.test','whois shop.test','cat nothing.txt'],expectErr:['cat nothing.txt']},
{t:'check',title:'Your findings',intro:'Everything you need is in the case folder.',qs:[
{q:'Which domain did the attacker register?',ph:'domain',mode:'ci',ans:['shop-support.test'],ok:'Correct. A combosquat of shop.test, ready to pass every authentication check for itself.',hint:'Look at the From address in reported.eml.'},
{q:'What IP address did the message come from?',ph:'IP address',ans:['198.51.100.140'],ok:'Correct. The bottom Received header is the first hop: vps-140.example.org [198.51.100.140], a rented server. Block it, and search mail logs for anything else from it.',hint:'Read the Received headers from the bottom up.'},
{q:'Did the message pass or fail DMARC?',ph:'pass or fail',mode:'ci',ans:['pass'],ok:'Correct: it passed, for shop-support.test. The attacker set up SPF, DKIM and even p=reject. Authentication proves the domain, not the intent.',hint:'Authentication-Results, dmarc=…'},
{q:'How many days old was the domain when the email arrived?',ph:'days',ans:['2','1'],ok:'Correct: created 2026-12-07 at 21:44, used 2026-12-09 at 08:12, so under two days. Newly registered domains deserve extra suspicion.',hint:'whois shop-support.test, then compare with the Date header.'},
{q:'How many different users opened the link?',ph:'number',ans:['4'],ok:'Correct: akim, jlee, mpatel and rgarcia. rgarcia was already protected by the blocklist; the others reached the fake page.',hint:'cat proxy.log and count the users with requests to shop-support.test.'},
{q:'Which user submitted their password?',ph:'username',mode:'ci',ans:['jlee'],ok:'Correct. jlee POSTed to the fake sign-in page at 08:47. Reset the password, revoke sessions and tokens, check MFA registrations and mailbox rules. The same laptop, 10.1.3.17, appears in module 11\'s firewall log calling out to port 4444: treat it as compromised too.',hint:'grep POST proxy.log'},
{q:'Where does the attachment send what is typed into it? (host name)',ph:'host',mode:'ci',ans:['login.shop-support.test'],ok:'Correct. The HTML attachment is a local copy of the fake sign-in page, a way around link scanning.',hint:'base64 -d Bonus_Statement.htm.b64 and look at the form action.'},
{q:'What DMARC policy does shop.test itself publish?',ph:'none, quarantine or reject',mode:'ci',ans:['none','p=none'],ok:'Correct, and it should change: with p=none, anyone can send mail as @shop.test and receivers will deliver it. Use the reports to find every real sender, then move to quarantine and reject.',hint:'dig +short txt _dmarc.shop.test'}]}]},
{id:'defend',title:'Defenses that work',nav:'Defenses',blocks:[{t:'html',h:`<div class="grid3">
<div class="panel"><h3>Make stolen passwords useless</h3><p>Phishing-resistant MFA (passkeys, security keys) will not sign in to a fake site, because the browser binds the login to the real domain (module 8). CISA's <a href="${CISAPH}">phishing guidance</a> puts this first.</p></div>
<div class="panel"><h3>Verify out of band</h3><p>Any request to change bank details, reset MFA or send codes gets confirmed through a second channel you already trust: a known phone number, never one in the message. Help desks need the same rule for callers.</p></div>
<div class="panel"><h3>Make reporting easy and fast</h3><p>One report button, a fast response, and no blame. The first report lets you pull the message from every inbox and block the domain, as in the lab.</p></div>
<div class="panel"><h3>Lock down your own domain</h3><p>SPF, DKIM, and DMARC at p=reject with np=reject stop exact-domain spoofing. Register obvious look-alikes of your brand, and watch certificate transparency logs for new ones.</p></div>
<div class="panel"><h3>Filter and isolate</h3><p>Mail filtering, link rewriting and attachment sandboxing catch much of the volume. Treat HTML attachments and newly registered domains as high-risk.</p></div>
<div class="panel"><h3>Train for real situations</h3><p>Short, realistic exercises beat annual slideshows. Run simulations only with written approval, measure reporting rates more than click rates, and adjust difficulty, as NIST's Phish Scale research suggests. CISA's <a href="${CISASE}">basics page</a> is a good start for everyone.</p></div></div>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'dig',w:'The standard DNS lookup tool, used here to read a domain\'s email authentication records.',h:'SPF, DMARC and DKIM keys are all DNS TXT records, so dig shows exactly what receivers see.',c:['dig +short txt shop.test','dig +short txt _dmarc.shop.test','dig +short txt s1._domainkey.shop.test','dig +short mx shop.test'],r:'An SPF record starts with v=spf1 and ends with -all (fail) or ~all (softfail). A DMARC record starts with v=DMARC1; p= is the policy. A DKIM record holds the public key in p=.',sec:'Check your own domain\'s posture, and investigate the domains behind suspicious mail.',src:[['https://bind9.readthedocs.io/en/latest/manpages.html#dig-dns-lookup-utility','BIND 9 manual pages (dig)']]},
{n:'Message header analyzers',w:'Web tools from Google and Microsoft that lay out an email\'s headers like the X-ray above.',h:'Paste the raw headers; they parse the Received chain, show delays between hops and summarize SPF, DKIM and DMARC.',c:['Google Admin Toolbox: Messageheader','Microsoft Message Header Analyzer (MHA)'],r:'Large delays at one hop can point to a misbehaving relay. The first hop tells you the sending infrastructure.',sec:'Quick triage of reported messages. Remember headers can contain personal data: paste only what you are allowed to share.',src:[['https://toolbox.googleapps.com/apps/messageheader/','Google Admin Toolbox Messageheader'],['https://github.com/microsoft/MHA','Microsoft MHA source']]},
{n:'swaks',w:'The "Swiss Army Knife for SMTP", a command-line tool for sending test email with full control over every part.',h:'It speaks SMTP directly, so you can set the envelope sender, headers, TLS and authentication separately, and watch the whole conversation.',c:['swaks --to you@shop.test --server mx1.shop.test','swaks --to you@shop.test --from test@shop.test --server mx1.shop.test --tls','swaks --to you@shop.test --header "Subject: SPF test" --server mx1.shop.test'],r:'The transcript shows every SMTP command and reply code: 250 accepted, 550 rejected, often with the policy reason.',sec:'Test that your own mail servers reject spoofed mail as your DMARC policy says. Only test servers you are authorized to test.',src:[['https://jetmore.org/john/code/swaks/','swaks']]},
{n:'CyberChef',w:'GCHQ\'s open-source "cyber Swiss Army knife" that runs in the browser.',h:'Chain small operations ("recipes"): decode base64 or quoted-printable, extract URLs, defang them so they cannot be clicked, parse headers.',c:['Recipe: From Base64 → Extract URLs → Defang URL','Recipe: Decode quoted-printable → Extract email addresses'],r:'Outputs appear live as you add operations. Defanged URLs look like hxxps://shop-support[.]test.',sec:'Safely unpack attachments and links from phishing samples, and share indicators without creating clickable links.',src:[['https://gchq.github.io/CyberChef/','CyberChef']]},
{n:'GoPhish',w:'An open-source phishing simulation framework for authorized awareness exercises.',h:'You create sending profiles, templates and landing pages, launch a campaign to a target list, and it tracks opens, clicks, submissions and reports.',c:['./gophish   (then open the admin UI on https://127.0.0.1:3333)','Campaigns > New Campaign: template, landing page, sending profile, group'],r:'The dashboard shows a timeline per recipient. Track the report rate, not just the click rate.',sec:'Measure and improve how your organization responds to phishing. Run it only with written approval from leadership, and never collect real passwords.',src:[['https://getgophish.com/','GoPhish']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'SPF passes for a message. What has been verified?',o:['The From: address you see','The sending server is authorized for the envelope (MAIL FROM) domain','The message is safe','The body was not changed'],a:1,e:'SPF only covers the envelope domain. DMARC is what ties results to the visible From:.',s:RFC(7208)},
{q:'What does DMARC require to pass?',o:['SPF and DKIM must both pass','SPF or DKIM passes, and its domain aligns with the From: domain','Only a DMARC record','A valid TLS certificate'],a:1,e:'One aligned pass is enough.',s:RFC(9989)},
{q:'A domain publishes p=none. What happens to spoofed mail using it?',o:['It is rejected','It goes to spam','It is usually delivered; the owner only gets reports','It is deleted'],a:2,e:'p=none is monitoring mode. Move to quarantine, then reject.',s:RFC(9989)},
{q:'An email passes SPF, DKIM and DMARC. What does that prove?',o:['It is legitimate','The domain in the From: address authorized it, whatever that domain is','The sender is a real company','The links are safe'],a:1,e:'A look-alike domain the attacker owns passes too, as in the lab.',s:RFC(9989)},
{q:'What replaced the pct= tag in the 2026 DMARC standard?',o:['Nothing','t=y test mode','np=','psd='],a:1,e:'RFC 9989 removed pct= because receivers applied it inconsistently.',s:RFC(9989)},
{q:'A domain in a link starts with xn--. What is it?',o:['Always malware','The ASCII (punycode) form of a Unicode domain name, which can hide look-alike letters','An IPv6 address','A Microsoft service'],a:1,e:'Normal for many languages, but worth checking against the brand it claims to be.',s:RFC(3492)},
{q:'Finance gets an email from a supplier asking to update their bank account. Best response?',o:['Reply to the email to confirm','Call the supplier on a number already in your records','Check the email signature','Update it if DMARC passed'],a:1,e:'Verify out of band. A reply goes straight back to the attacker, and a hacked real mailbox passes DMARC.',s:CISASE},
{q:'Which MFA type stops a fake sign-in page from capturing a usable login?',o:['SMS codes','Authenticator app codes','Push approvals','Passkeys or FIDO2 security keys'],a:3,e:'They are bound to the real site\'s domain (module 8). Codes can be typed into a fake page and relayed.',s:CISAPH}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[RFC(9989),'RFC 9989','DMARC (May 2026)'],[RFC(9990),'RFC 9990','DMARC aggregate reporting'],[RFC(9991),'RFC 9991','DMARC failure reporting'],[RFC(7208),'RFC 7208','SPF'],[RFC(6376),'RFC 6376','DKIM'],[RFC(8601),'RFC 8601','Authentication-Results header'],[RFC(5321),'RFC 5321','SMTP'],[RFC(5322),'RFC 5322','Internet Message Format'],[RFC(3492),'RFC 3492','Punycode'],[UTS39,'Unicode UTS #39','Unicode security mechanisms'],
[SP177,'NIST SP 800-177 Rev. 1','Trustworthy Email'],[CISAPH,'CISA and partners','Phishing guidance: stopping the attack cycle at phase one'],[CISASE,'CISA','Avoiding social engineering and phishing attacks'],[SPIDER,'CISA advisory AA23-320A','Scattered Spider'],
[IC3PR,'FBI','2025 Internet Crime Report press release (April 2026)'],[IC3,'FBI IC3','2025 Internet Crime Report'],[GSEND,'Google','Email sender guidelines'],
[ATT('T1566'),'MITRE ATT&CK T1566','Phishing'],[ATT('T1566/004'),'MITRE ATT&CK T1566.004','Spearphishing Voice'],[ATT('T1621'),'MITRE ATT&CK T1621','Multi-Factor Authentication Request Generation']
]}]}
]});
}
