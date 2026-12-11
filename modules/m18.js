/* Module 18: Wireless security
   PMK derivation: PBKDF2-HMAC-SHA1, 4096 iterations, SSID as salt, 256-bit output (IEEE 802.11i; test vector "password"/"IEEE").
   WPA3 facts: Wi-Fi Alliance security page; Wi-Fi 7 requires WPA3 (CableLabs, August 2026). KRACK: krackattacks.com.
   Bluetooth: NIST SP 800-121 Rev. 2 (with 2022 updates); BLUFFS CVE-2023-24023.
   The survey lab is simulated; output follows nmcli and iw formats. */
{
const {esc,h,$,$$}=CFM;
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;
const WFA='https://www.wi-fi.org/security';
const CL='https://www.cablelabs.com/blog/wi-fi-7-wpa3-security-compatibility-device-manufacturers';
const KRACK='https://www.krackattacks.com/';
const DRAGON='https://wpa3.mathyvanhoef.com/';
const OWE='https://www.rfc-editor.org/rfc/rfc8110';
const SAE='https://www.rfc-editor.org/rfc/rfc7664';
const BT='https://csrc.nist.gov/pubs/sp/800/121/r2/upd1/final';
const WLAN='https://csrc.nist.gov/pubs/sp/800/153/final';
const NVD=c=>`https://nvd.nist.gov/vuln/detail/${c}`;

/* ---------- hero: what an eavesdropper gets ---------- */
const FLOW={
wpa2:[['Beacon and probe','AP advertises RSN: WPA2-Personal (PSK), cipher CCMP.','Network name and security settings: public by design.'],
['Association','Client joins. Both sides already share the PMK, computed from passphrase and SSID.','Nothing secret yet.'],
['4-way handshake, message 1','AP sends a random ANonce.','The ANonce.'],
['Message 2','Client sends its SNonce plus a MIC computed with the PTK, which depends on the PMK.','The SNonce and a MIC. Together with message 1 that is enough to test password guesses offline: compute PMK, derive PTK, check the MIC. No further contact with the network is needed.'],
['Messages 3 and 4','AP sends the group key, encrypted; client confirms.','Encrypted key material.'],
['Data','Traffic is encrypted with keys from the PTK.','Ciphertext. But anyone who later learns the passphrase and captured the handshake can decrypt recorded traffic: no forward secrecy.']],
wpa3:[['Beacon and probe','AP advertises RSN: WPA3-Personal (SAE), and Protected Management Frames required.','Network name and settings.'],
['SAE commit','Both sides exchange values from the Dragonfly password-authenticated key exchange (RFC 7664 family), using fresh random secrets.','Values that do not let an observer test password guesses offline. Each guess needs a live exchange with the AP, which can rate-limit it.'],
['SAE confirm','Each side proves it derived the same key.','Confirmations bound to this one session.'],
['4-way handshake','Runs as before, but on a fresh PMK produced by SAE.','Nothing useful for guessing the password.'],
['Data','Encrypted traffic, and management frames such as disconnects are protected too.','Ciphertext. Learning the password later does not decrypt recorded sessions: forward secrecy.']]};
function hero(box){
  box.className='panel';
  box.innerHTML=`<h3>What a listener captures</h3><p class="mini" style="margin:0 0 8px">Step through a connection to a home network and see what someone in radio range records at each step.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap"><button type="button" class="toggle md" data-k="wpa2" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">WPA2-Personal</button><button type="button" class="toggle md" data-k="wpa3" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">WPA3-Personal</button></div>
<ol class="fl" style="margin:10px 0 0;padding-left:1.4em"></ol><div style="display:flex;gap:6px;margin-top:6px"><button type="button" class="go pv">Back</button><button type="button" class="go nx">Next step</button></div><p class="fb vr" style="margin:8px 0 0"></p>`;
  let md='wpa2',st=0;
  const draw=()=>{$$('.md',box).forEach(b=>b.classList.toggle('on',b.dataset.k===md));const F=FLOW[md];st=Math.max(0,Math.min(st,F.length-1));
    $('.fl',box).innerHTML=F.slice(0,st+1).map(([n,d,c],i)=>`<li style="margin:0 0 6px;${i<st?'opacity:.6':''}"><b>${esc(n)}</b>: ${esc(d)}<br><span class="mini"><b>Listener gets:</b> ${esc(c)}</span></li>`).join('');
    const end=st===F.length-1;$('.vr',box).className='fb vr '+(end?(md==='wpa2'?'no':'ok'):'');
    $('.vr',box).textContent=end?(md==='wpa2'?'Verdict: a captured handshake lets an attacker guess the passphrase offline as fast as their hardware allows. Only a long, random passphrase protects you.':'Verdict: no offline guessing and forward secrecy. Password strength still matters against online guessing, but far less.'):`Step ${st+1} of ${F.length}`;return{md,st,end}};
  box.addEventListener('click',e=>{const b=e.target.closest('.md');if(b){md=b.dataset.k;st=0;draw()}});
  $('.nx',box).onclick=()=>{st++;draw()};$('.pv',box).onclick=()=>{st--;draw()};draw();
  box._go=(m,s)=>{md=m;st=s;return draw()};
}
const heroTest=box=>{const f=[];let r=box._go('wpa2',99);if(!r.end||!/offline/.test(box.textContent))f.push('hero: WPA2 end should mention offline guessing');
  r=box._go('wpa3',99);if(!r.end||!/forward secrecy/.test(box.textContent))f.push('hero: WPA3 end should mention forward secrecy');
  box._go('wpa2',0);return f};

/* ---------- PMK calculator (real PBKDF2 in the browser) ---------- */
async function pmk(pass,ssid){const enc=new TextEncoder();const k=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveBits']);
  const b=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(ssid),iterations:4096,hash:'SHA-1'},k,256);return[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')}
const fmtT=s=>{if(!isFinite(s))return'forever';const u=[['years',31557600],['days',86400],['hours',3600],['minutes',60],['seconds',1]];for(const [n,v] of u)if(s>=v){const x=s/v;return(x>=1e6?x.toExponential(1):x.toLocaleString('en-US',{maximumFractionDigits:x<10?1:0}))+' '+n}return'under a second'};
function pmkBox(box){
  box.innerHTML=`<h3>Derive a WPA2 key yourself</h3><p class="mini" style="margin:0 0 8px">WPA2-Personal turns the passphrase into a 256-bit Pairwise Master Key with PBKDF2-HMAC-SHA1, 4,096 rounds, using the network name as salt. This runs the real function in your browser; nothing is sent anywhere. Use made-up values, not your real Wi-Fi password.</p>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:6px"><label class="mini">Network name (SSID)<input type="text" class="mono ps" value="IEEE" spellcheck="false" style="width:100%;box-sizing:border-box"></label><label class="mini">Passphrase (8 to 63 characters)<input type="text" class="mono pp" value="password" spellcheck="false" autocomplete="off" style="width:100%;box-sizing:border-box"></label></div>
<button type="button" class="go pg" style="margin-top:6px">Derive PMK</button><pre class="mono detail po" style="white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0"></pre>
<h3 style="margin-top:14px">How long would guessing take?</h3><p class="mini" style="margin:0 0 6px">An attacker with a captured WPA2 handshake runs this function once per guess. Pick how your passphrase was made and an assumed guessing speed.</p>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:6px"><label class="mini">Passphrase made of<select class="gk"><option value="dict">one common word or leaked password</option><option value="w4">4 random words from a 7,776-word list</option><option value="w6">6 random words from a 7,776-word list</option><option value="c8">8 random lowercase letters</option><option value="c12">12 random letters and digits</option><option value="c20" selected>20 random letters and digits</option></select></label>
<label class="mini">Assumed guesses per second<select class="gr"><option value="1e4">10 thousand</option><option value="1e6" selected>1 million</option><option value="1e8">100 million</option><option value="1e10">10 billion</option></select></label></div><p class="fb go2" style="margin:6px 0 0"></p>`;
  const SP={dict:[1e7,'about ten million candidates'],w4:[7776**4,'7,776⁴ ≈ 3.7 × 10¹⁵'],w6:[7776**6,'7,776⁶ ≈ 2.2 × 10²³'],c8:[26**8,'26⁸ ≈ 2.1 × 10¹¹'],c12:[62**12,'62¹² ≈ 3.2 × 10²¹'],c20:[62**20,'62²⁰ ≈ 7.0 × 10³⁵']};
  const est=()=>{const [n,txt]=SP[$('.gk',box).value],r=+$('.gr',box).value,s=n/2/r;$('.go2',box).className='fb go2 '+(s>3.15e9?'ok':'no');$('.go2',box).textContent=`Search space ${txt}. Expected time to find it (half the space): ${fmtT(s)}.`;return s};
  $('.gk',box).onchange=est;$('.gr',box).onchange=est;est();
  const go=async()=>{const s=$('.ps',box).value,p=$('.pp',box).value;if(p.length<8||p.length>63){$('.po',box).textContent='WPA2 passphrases must be 8 to 63 characters.';return null}
    $('.po',box).textContent='Working…';const t0=performance.now(),k=await pmk(p,s),ms=performance.now()-t0;$('.po',box).textContent=`PMK = ${k}\nComputed in ${ms.toFixed(0)} ms in your browser. Change one letter of the SSID and the key changes completely: the salt stops precomputed tables from working across networks.`;return k};
  $('.pg',box).onclick=go;box._pmk=pmk;box._est=(k,r)=>{$('.gk',box).value=k;$('.gr',box).value=r;return est()};go();
}
const pmkTest=async box=>{const f=[];
  if(await box._pmk('password','IEEE')!=='f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e')f.push('pmk: IEEE test vector 1 failed');
  if(await box._pmk('ThisIsAPassword','ThisIsASSID')!=='0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af')f.push('pmk: IEEE test vector 2 failed');
  if(box._est('dict','1e6')>60)f.push('pmk: dictionary word should fall in seconds');
  if(box._est('c20','1e10')<3.15e9*1e6)f.push('pmk: 20 random characters should take ages');
  box._est('c20','1e6');return f};

/* ---------- survey lab ---------- */
const NM=`BSSID              SSID           CHAN  SIGNAL  SECURITY
3C:84:6A:10:22:01  Corp           36    82      WPA3 802.1X
3C:84:6A:10:22:02  Corp-Guest     6     79      WPA2 WPA3
D8:3A:DD:5E:91:40  Corp-Guest     11    88      --
3C:84:6A:10:22:05  Lab-5G         149   64      WPA3
00:1B:A9:44:07:3C  Lobby-Printer  1     58      WEP
B0:4E:26:71:C2:9A  Warehouse-Cams 11    41      WPA1 WPA2
F4:92:BF:0A:33:18  Cafe-Free      6     35      OWE`;
const BSS={
'Corp':`BSS 3c:84:6a:10:22:01(on wlan0)
	freq: 5180
	SSID: Corp
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: IEEE 802.1X/SHA-256
		 * Capabilities: 1-PTKSA-RC 1-GTKSA-RC MFP-required MFP-capable (0x00c0)`,
'Corp-Guest':`BSS 3c:84:6a:10:22:02(on wlan0)
	freq: 2437
	SSID: Corp-Guest
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK SAE
		 * Capabilities: 1-PTKSA-RC 1-GTKSA-RC MFP-capable (0x0080)
BSS d8:3a:dd:5e:91:40(on wlan0)
	freq: 2462
	SSID: Corp-Guest
	capability: ESS ShortSlotTime (0x0401)`,
'Lab-5G':`BSS 3c:84:6a:10:22:05(on wlan0)
	freq: 5745
	SSID: Lab-5G
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: SAE
		 * Capabilities: 1-PTKSA-RC 1-GTKSA-RC MFP-required MFP-capable (0x00c0)`,
'Lobby-Printer':`BSS 00:1b:a9:44:07:3c(on wlan0)
	freq: 2412
	SSID: Lobby-Printer
	capability: ESS Privacy ShortSlotTime (0x0411)`,
'Warehouse-Cams':`BSS b0:4e:26:71:c2:9a(on wlan0)
	freq: 2462
	SSID: Warehouse-Cams
	RSN:	 * Version: 1
		 * Group cipher: TKIP
		 * Pairwise ciphers: CCMP TKIP
		 * Authentication suites: PSK
		 * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)
	WPA:	 * Version: 1
		 * Group cipher: TKIP
		 * Pairwise ciphers: TKIP
		 * Authentication suites: PSK
	WPS:	 * Version: 1.0
		 * Wi-Fi Protected Setup State: 2 (Configured)
		 * AP setup locked: 0x00`,
'Cafe-Free':`BSS f4:92:bf:0a:33:18(on wlan0)
	freq: 2437
	SSID: Cafe-Free
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: OWE
		 * Capabilities: 1-PTKSA-RC 1-GTKSA-RC MFP-required MFP-capable (0x00c0)`};
const LCMD={
help:{o:`Wireless survey of the office, done with permission from IT. You are only
listening to beacons, which every device in range receives.

  nmcli -f BSSID,SSID,CHAN,SIGNAL,SECURITY dev wifi list
  sudo iw dev wlan0 scan ssid NAME       security details for one network
  cat approved-aps.txt                   the company's access point inventory`},
'nmcli -f BSSID,SSID,CHAN,SIGNAL,SECURITY dev wifi list':{o:NM},
'nmcli dev wifi list':{o:NM},
'cat approved-aps.txt':{o:`# Company access points (MAC prefix 3C:84:6A is our vendor)
3C:84:6A:10:22:01  Corp           WPA3-Enterprise, EAP-TLS
3C:84:6A:10:22:02  Corp-Guest     WPA2/WPA3 transition (legacy scanners)
3C:84:6A:10:22:05  Lab-5G         WPA3-Personal
00:1B:A9:44:07:3C  Lobby-Printer  legacy, scheduled for replacement
B0:4E:26:71:C2:9A  Warehouse-Cams vendor-managed`,x:'Compare with what is on the air. Anything broadcasting a company network name from a BSSID not on this list is a rogue access point until proven otherwise.'}};
const lfb=c=>{const m=/^sudo iw dev wlan0 scan ssid (\S+)$/.exec(c);if(m){const b=BSS[m[1]];return b?{o:b,x:m[1]==='Lobby-Printer'?'The Privacy bit is set but there is no RSN or WPA element: that combination means WEP.':m[1]==='Corp-Guest'?'Two BSSIDs share this name. The second has no Privacy bit and no RSN element: it is an open network.':undefined}:{e:`No network named "${m[1]}" in range. Names are case-sensitive.`}}
  if(/^(sudo )?iw\b/.test(c))return{e:'Use: sudo iw dev wlan0 scan ssid NAME'};return null};

CFM.register({id:18,title:'Wireless security',
intro:`<p class="lead">Radio ignores walls. Anyone in range can hear every Wi-Fi and Bluetooth frame, so wireless security comes down to what those frames reveal, and whether devices can tell the real network from an impostor.</p><p>You will step through what a listener captures with WPA2 and WPA3, derive a real WPA2 key in your browser, and survey an office's networks for weak and rogue access points.</p>`,
hero:{t:'custom',render:hero,test:heroTest},
sections:[
{id:'gens',title:'Generations of Wi-Fi security',nav:'Generations',blocks:[
{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Mode</th><th>Encryption</th><th>Status</th></tr></thead><tbody>
<tr><td><b>Open</b></td><td>None</td><td>Anyone nearby can read the traffic. Use only with a VPN or HTTPS-everything.</td></tr>
<tr><td><b>WEP</b> (1997)</td><td>RC4 with a short IV</td><td>Broken: keys can be recovered from captured traffic in minutes. Replace any device that needs it.</td></tr>
<tr><td><b>WPA</b> (2003)</td><td>TKIP</td><td>A stopgap for WEP hardware; deprecated. TKIP should be off everywhere.</td></tr>
<tr><td><b>WPA2</b> (2004)</td><td>CCMP (AES)</td><td>Still common. Personal mode allows offline guessing from a captured handshake. The 2017 KRACK key-reinstallation flaws were fixed by patches (<a href="${KRACK}">krackattacks.com</a>).</td></tr>
<tr><td><b>WPA3</b> (2018)</td><td>CCMP or GCMP; SAE handshake</td><td>Mandatory for Wi-Fi CERTIFIED devices; requires Protected Management Frames and disallows legacy protocols (<a href="${WFA}">Wi-Fi Alliance</a>). Wi-Fi CERTIFIED 7 devices must use WPA3 (<a href="${CL}">CableLabs, 2026</a>).</td></tr>
<tr><td><b>Enhanced Open (OWE)</b></td><td>Opportunistic encryption</td><td>For open hotspots: encrypts each client's traffic without a password (<a href="${OWE}">RFC 8110</a>), though it cannot prove the hotspot is genuine.</td></tr>
</tbody></table></div><p><b>Transition modes.</b> WPA3-Personal Transition Mode advertises WPA2 and WPA3 on one network so old clients still connect, which also lets an attacker push clients down to WPA2. The newer Compatibility Mode puts WPA3 information in separate elements that old clients ignore (<a href="${CL}">CableLabs</a>). Early WPA3 implementations also had side-channel and downgrade bugs, known as Dragonblood, fixed by updates (<a href="${DRAGON}">Dragonblood</a>).</p>`}]},
{id:'keys',title:'Keys and passphrases',nav:'Keys',cols:true,blocks:[
{t:'steps',title:'The WPA2 4-way handshake',steps:[
{m:'PMK',who:'both sides',d:'Pairwise Master Key: PBKDF2(passphrase, SSID, 4096, 256 bits) for WPA2-Personal, or from the EAP exchange for Enterprise, or from SAE for WPA3.'},
{m:'Message 1',who:'AP → client',d:'ANonce, a random number.'},
{m:'Message 2',who:'client → AP',d:'SNonce, plus a MIC. The client now derives the PTK from the PMK, both nonces and both MAC addresses.'},
{m:'Message 3',who:'AP → client',d:'The group key (GTK), encrypted, and a MIC: proof the AP knows the PMK too.'},
{m:'Message 4',who:'client → AP',d:'Acknowledgement. Both install keys; data encryption starts.'}],src:`From IEEE 802.11 as summarised in <a href="${WLAN}">NIST SP 800-153</a> and <a href="${KRACK}">the KRACK paper</a>.`},
{t:'custom',panel:true,render:pmkBox,test:pmkTest}]},
{id:'enterprise',title:'Enterprise Wi-Fi and its pitfalls',nav:'Enterprise',cols:true,blocks:[
{t:'html',h:`<p>WPA2- and WPA3-Enterprise use 802.1X: each user or device authenticates to a RADIUS server through the access point with an EAP method, and gets its own keys. There is no shared passphrase to leak.</p><ul>
<li><b>EAP-TLS</b> uses certificates on both sides. It is the strongest common choice: nothing a fake access point can capture lets it log in.</li>
<li><b>PEAP or EAP-TTLS with passwords</b> protect the password inside a TLS tunnel, but only if the client checks the server's certificate and name. A client that does not can hand its credentials to an evil twin.</li>
<li><b>WPA3-Enterprise 192-bit mode</b> adds a fixed suite of stronger algorithms for sensitive networks.</li></ul>`},
{t:'sort',title:'Strong or weak configuration?',intro:'Settings found during a wireless review.',itemLabel:'Setting',options:['Weak','Strong'],items:[
['Laptops connect with PEAP-MSCHAPv2 and "Do not validate server certificate" is ticked',0,'An evil twin with any certificate collects login attempts.'],
['EAP-TLS with device certificates issued by the company CA',1,'Mutual certificate authentication; nothing reusable to steal over the air.'],
['Clients validate the RADIUS server certificate against the company CA and the exact server name',1,'This is what makes PEAP and TTLS safe.'],
['Protected Management Frames set to optional on the WPA3 network',0,'WPA3 requires PMF; optional allows spoofed disconnects for clients that negotiate without it.'],
['WPS PIN enabled on the warehouse access point',0,'WPS PIN mode has a long history of weaknesses. Turn WPS off.'],
['Guest network on its own VLAN with client isolation and no route to internal systems',1,'Segmentation (module 11) limits what a guest can reach.'],
['A shared 10-character WPA2 passphrase that has not changed since 2019',0,'Every former employee and visitor may know it, and it is short enough to guess offline.']]}]},
{id:'lab',title:'Lab: survey the office',nav:'Lab',blocks:[
{t:'terminal',prompt:'auditor@survey:~$',start:'help',cmds:LCMD,fallback:lfb,intro:'<p>Passive survey: you only read beacons and probe responses.</p>',
chips:['help','nmcli -f BSSID,SSID,CHAN,SIGNAL,SECURITY dev wifi list','cat approved-aps.txt','sudo iw dev wlan0 scan ssid Corp-Guest','sudo iw dev wlan0 scan ssid Lobby-Printer','sudo iw dev wlan0 scan ssid Warehouse-Cams','sudo iw dev wlan0 scan ssid Lab-5G','sudo iw dev wlan0 scan ssid Cafe-Free','sudo iw dev wlan0 scan ssid Corp'],
testCmds:['nmcli dev wifi list','sudo iw dev wlan0 scan ssid corp'],expectErr:['sudo iw dev wlan0 scan ssid corp']},
{t:'check',title:'Survey findings',intro:'Use the terminal above.',qs:[
{q:'Which BSSID is a rogue access point using a company network name?',ph:'BSSID',mode:'ci',ans:['D8:3A:DD:5E:91:40'],ok:'Correct. An open network named Corp-Guest from an unknown vendor, on another channel, with the strongest signal: a classic evil twin set up to catch guests.',hint:'Compare nmcli with approved-aps.txt.'},
{q:'Which network still uses WEP?',ph:'SSID',mode:'ci',ans:['Lobby-Printer'],ok:'Correct: Privacy bit, no RSN or WPA element.',hint:'sudo iw dev wlan0 scan ssid Lobby-Printer'},
{q:'Which network still allows TKIP?',ph:'SSID',mode:'ci',ans:['Warehouse-Cams'],ok:'Correct. TKIP as the group cipher drags every client down to it for broadcast traffic.',hint:'Look at the Group cipher lines.'},
{q:'Which network also has WPS enabled?',ph:'SSID',mode:'ci',ans:['Warehouse-Cams'],ok:'Correct. Disable WPS; the vendor-managed label is not an excuse.',hint:'Look for a WPS element.'},
{q:'Which company network is WPA3-only, with PMF required?',ph:'SSID',mode:'ci',ans:['Lab-5G'],ok:'Correct: SAE only, MFP-required.',hint:'Authentication suites: SAE and MFP-required.'},
{q:'Which authentication suite does Cafe-Free use?',ph:'suite',mode:'ci',ans:['OWE'],ok:'Correct: Opportunistic Wireless Encryption (Wi-Fi Enhanced Open). Encrypted, but anyone can still set up a fake "Cafe-Free".',hint:'sudo iw dev wlan0 scan ssid Cafe-Free'}]}]},
{id:'bluetooth',title:'Bluetooth',nav:'Bluetooth',cols:true,blocks:[
{t:'html',h:`<p>Bluetooth security depends on how devices pair (<a href="${BT}">NIST SP 800-121 Rev. 2</a>):</p><div class="tablebox"><table class="stack"><tbody>
<tr><td><b>Numeric Comparison</b></td><td>Both devices show a six-digit number; the user confirms they match. Protects against man-in-the-middle.</td></tr>
<tr><td><b>Passkey Entry</b></td><td>The user types a code shown on one device into the other. Also protects against man-in-the-middle.</td></tr>
<tr><td><b>Just Works</b></td><td>For devices with no screen or keyboard. Encrypted, but with no protection against a man-in-the-middle during pairing.</td></tr>
<tr><td><b>Out of Band</b></td><td>Pairing data exchanged another way, such as NFC.</td></tr></tbody></table></div><p>Modern devices use Secure Connections, based on elliptic-curve Diffie-Hellman.</p>`},
{t:'html',h:`<h3>Recent research</h3><p><b>KNOB</b> (<a href="${NVD('CVE-2019-9506')}">CVE-2019-9506</a>) showed attackers could force very short encryption keys during setup. <b>BLUFFS</b> (<a href="${NVD('CVE-2023-24023')}">CVE-2023-24023</a>) showed session keys could be forced to repeat across sessions, undermining forward and future secrecy. Both are fixed by firmware and operating system updates that enforce minimum key lengths and fresh keys.</p><h3>Practical defence</h3><ul><li>Keep phone, laptop and headset firmware updated.</li><li>Turn Bluetooth off, or set it non-discoverable, when not needed.</li><li>Pair in private, and reject unexpected pairing requests.</li><li>Remove old pairings you no longer use.</li></ul>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'nmcli and iw',w:'Standard Linux tools to list nearby networks and read their security settings.',h:'nmcli (NetworkManager) gives a summary table; iw talks to the kernel\'s wireless stack and prints raw information elements such as RSN, WPA and WPS from beacons.',c:['nmcli -f BSSID,SSID,CHAN,SIGNAL,SECURITY dev wifi list','sudo iw dev wlan0 scan'],r:'In iw output, the RSN element\'s Authentication suites (PSK, SAE, IEEE 802.1X, OWE) and Capabilities (MFP-required) tell you the real security mode.',sec:'A free first pass for a wireless review and rogue access point check.',src:[['https://networkmanager.dev/docs/api/latest/nmcli.html','nmcli manual'],['https://wireless.docs.kernel.org/en/latest/en/users/documentation/iw.html','iw documentation']]},
{n:'Wireshark',w:'The standard packet analyser, with full 802.11 and EAPOL dissectors.',h:'With a capture from an adapter in monitor mode, it shows beacons, the 4-way handshake and management frames. For your own network, entering the passphrase lets it decrypt captured WPA2 traffic.',c:['wlan.fc.type_subtype == 0x08','eapol','wlan.fc.type_subtype == 0x0c'],r:'The first filter shows beacons, the second the handshake, the third deauthentication frames, which PMF protects.',sec:'Troubleshooting authentication and verifying that PMF and the expected ciphers are in use.',src:[['https://wiki.wireshark.org/HowToDecrypt802.11','Wireshark wiki: decrypting 802.11']]},
{n:'Kismet',w:'An open-source wireless network detector, sniffer and intrusion detection system.',h:'It listens passively on Wi-Fi, Bluetooth and other radios, builds an inventory of devices, and raises alerts for patterns such as spoofed access points and deauthentication floods.',c:['kismet -c wlan0'],r:'The web interface lists every device with channel, encryption and signal history; alerts appear in their own panel.',sec:'Continuous rogue access point and attack detection for a site.',src:[['https://www.kismetwireless.net/docs/','Kismet documentation']]},
{n:'hostapd',w:'The open-source access point daemon behind most Linux-based and many commercial access points.',h:'A plain configuration file sets the network name, security mode, ciphers and PMF.',c:['wpa_key_mgmt=SAE','ieee80211w=2','sae_pwe=2'],r:'ieee80211w=2 makes PMF required; SAE alone means WPA3-only.',sec:'Build a WPA3 lab network to test clients and settings.',src:[['https://w1.fi/hostapd/','hostapd project page']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'Why does a captured WPA2-Personal handshake matter?',o:['It contains the passphrase in clear text','It lets an attacker test passphrase guesses offline','It disconnects clients','It reveals the AP\'s location'],a:1,e:'Messages 1 and 2 carry the nonces and a MIC to check guesses against.',s:KRACK},
{q:'What does WPA3-Personal\'s SAE handshake add?',o:['Longer SSIDs','Resistance to offline guessing and forward secrecy','Faster speeds','WEP compatibility'],a:1,e:'Each guess needs a live exchange, and old sessions stay safe if the password leaks.',s:WFA},
{q:'Why is the SSID used as the salt when deriving the PMK?',o:['To make it shorter','So the same passphrase gives different keys on different networks, defeating precomputed tables','For roaming','It is not used'],a:1,e:'You saw the key change completely when the SSID changed.',s:WLAN},
{q:'Which Enterprise client setting is most dangerous?',o:['Using EAP-TLS','Not validating the RADIUS server certificate','Using a long username','Requiring PMF'],a:1,e:'The client may give its credentials to an evil twin.',s:WLAN},
{q:'What do Protected Management Frames prevent?',o:['All jamming','Spoofed deauthentication and disassociation frames','Weak passwords','Evil twins with different names'],a:1,e:'PMF authenticates management frames; WPA3 requires it.',s:WFA},
{q:'Which Bluetooth pairing method offers no protection against a man-in-the-middle?',o:['Numeric Comparison','Passkey Entry','Just Works','Out of Band'],a:2,e:'It exists for devices with no display or keyboard.',s:BT}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[WFA,'Wi-Fi Alliance','Security: WPA3, Enhanced Open, Protected Management Frames'],[CL,'CableLabs','Wi-Fi 7 and WPA3 compatibility (August 2026)'],[WLAN,'NIST SP 800-153','Guidelines for Securing Wireless Local Area Networks'],[KRACK,'Mathy Vanhoef','KRACK attacks'],[DRAGON,'Mathy Vanhoef and Eyal Ronen','Dragonblood'],[SAE,'RFC 7664','Dragonfly Key Exchange'],[OWE,'RFC 8110','Opportunistic Wireless Encryption'],
[BT,'NIST SP 800-121 Rev. 2','Guide to Bluetooth Security (2022 update)'],[NVD('CVE-2019-9506'),'NVD','CVE-2019-9506 (KNOB)'],[NVD('CVE-2023-24023'),'NVD','CVE-2023-24023 (BLUFFS)'],
['https://wiki.wireshark.org/HowToDecrypt802.11','Wireshark wiki','Decrypting 802.11'],['https://www.kismetwireless.net/docs/','Kismet'],['https://w1.fi/hostapd/','hostapd','Project page, with the annotated hostapd.conf in its source'],[ATT('T1557'),'MITRE ATT&CK T1557','Adversary-in-the-Middle']
]}]}
]});
}
