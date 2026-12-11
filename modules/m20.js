/* Module 20: Reverse engineering
   Taught as reading compiled code to understand what it does, from a defender's point of view.
   The code you step through is the XOR decoder from module 19's NightOwl family: real 32-bit x86 machine code
   (encodings checked against the Intel SDM opcode tables), executed by a small interpreter for exactly these instructions.
   Sources: Intel SDM; Microsoft x64 calling convention; System V x86-64 psABI; Ghidra (NSA, 12.2, October 2026);
   GNU binutils objdump; 37 CFR 201.40(b)(18) for the US security-research exemption. */
{
const {esc,h,$,$$}=CFM;
const SDM='https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html';
const MSCC='https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention';
const SYSV='https://gitlab.com/x86-psABIs/x86-64-ABI';
const GH='https://github.com/NationalSecurityAgency/ghidra';
const GHR='https://github.com/NationalSecurityAgency/ghidra/releases';
const GHC='https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraDocs/GhidraClass';
const GB='https://godbolt.org/';
const OBJ='https://sourceware.org/binutils/docs/binutils/objdump.html';
const GDB='https://sourceware.org/gdb/documentation/';
const X64='https://x64dbg.com/';
const CFR='https://www.ecfr.gov/current/title-37/chapter-II/subchapter-A/part-201/section-201.40';
const PEF='https://learn.microsoft.com/en-us/windows/win32/debug/pe-format';

const KEY=0x5C;
const enc=s=>[...s].map(c=>c.charCodeAt(0)^KEY);
const hx=x=>x.toString(16).toUpperCase().padStart(2,'0');

/* ---------- the decoder: real bytes, real semantics ---------- */
const PROG=[
 {a:0x401000,b:'31 C9',   t:'xor   ecx, ecx',        c:'i = 0;',                 n:'XOR a register with itself sets it to zero. Compilers use it because it is shorter than mov ecx, 0.'},
 {a:0x401002,b:'39 D1',   t:'cmp   ecx, edx',        c:'i < len ?',              n:'cmp subtracts EDX from ECX, keeps only the flags. CF (carry) is 1 when ECX is below EDX.'},
 {a:0x401004,b:'73 0B',   t:'jae   0x401011',        c:'if (i >= len) break;',   n:'Jump if above or equal (CF = 0): leave the loop once every byte is done.'},
 {a:0x401006,b:'8A 04 0E',t:'mov   al, [esi+ecx]',   c:'al = buf[i];',           n:'Load one byte from address ESI + ECX: the buffer start plus the index.'},
 {a:0x401009,b:'34 5C',   t:'xor   al, 0x5C',        c:'al ^= 0x5C;',            n:'XOR with the key 0x5C. XOR is its own inverse, so the same loop encodes and decodes.'},
 {a:0x40100B,b:'88 04 0E',t:'mov   [esi+ecx], al',   c:'buf[i] = al;',           n:'Write the decoded byte back in place.'},
 {a:0x40100E,b:'41',      t:'inc   ecx',             c:'i++;',                   n:'Next index.'},
 {a:0x40100F,b:'EB F1',   t:'jmp   0x401002',        c:'(back to the test)',     n:'Back to the comparison: F1 is -15, a jump backwards.'},
 {a:0x401011,b:'89 F0',   t:'mov   eax, esi',        c:'return buf;',            n:'By convention the return value goes in EAX.'},
 {a:0x401013,b:'C3',      t:'ret',                   c:'}',                      n:'Return to the caller.'}];
const IDX=Object.fromEntries(PROG.map((p,i)=>[p.a,i]));
const BUF=0x403000;
function machine(str){const s={eip:0x401000,eax:0,ecx:0x7FFE,edx:str.length,esi:BUF,cf:0,zf:0,mem:enc(str),steps:0,done:false};
  s.step=()=>{if(s.done)return;const i=IDX[s.eip];s.steps++;
    switch(i){case 0:s.ecx=0;s.cf=0;s.zf=1;break;
      case 1:{const r=(s.ecx-s.edx)>>>0;s.cf=s.ecx<s.edx?1:0;s.zf=r===0?1:0;break}
      case 2:if(!s.cf){s.eip=0x401011;return}break;
      case 3:s.eax=(s.eax&~0xFF)|s.mem[s.ecx];break;
      case 4:{const al=(s.eax&0xFF)^KEY;s.eax=(s.eax&~0xFF)|al;s.cf=0;s.zf=al===0?1:0;break}
      case 5:s.mem[s.ecx]=s.eax&0xFF;break;
      case 6:s.ecx=(s.ecx+1)>>>0;s.zf=s.ecx===0?1:0;break;
      case 7:s.eip=0x401002;return;
      case 8:s.eax=s.esi;break;
      case 9:s.done=true;return}
    s.eip=PROG[i+1].a};
  return s}
const r32=x=>'0x'+(x>>>0).toString(16).toUpperCase().padStart(8,'0');
function stepper(box){
  box.className='panel';
  box.innerHTML=`<h3>Step through real machine code</h3><p class="mini" style="margin:0 0 8px">This is the NightOwl decoder from module 19: ten 32-bit x86 instructions. The caller puts the buffer address in ESI and its length in EDX. Step through and watch the hidden string appear.</p>
<style>.rl{font-size:13px;font-variant-ligatures:none}.rl td,.rl th{padding:6px 8px}@media(max-width:640px){.rl .hb{display:none}.rl{font-size:11.5px}.rl td,.rl th{padding:5px 4px}}</style><div class="tablebox"><table class="rl"><thead><tr><th>Address</th><th class="hb">Bytes</th><th>Instruction</th><th>In C</th></tr></thead><tbody>${PROG.map(p=>`<tr data-a="${p.a}"><td class="mono">${p.a.toString(16).toUpperCase()}</td><td class="mono hb">${p.b}</td><td class="mono" style="white-space:nowrap">${esc(p.t)}</td><td class="mono" style="color:var(--muted)">${esc(p.c)}</td></tr>`).join('')}</tbody></table></div>
<p class="fb rn" style="margin:8px 0;min-height:3em"></p>
<div class="row" style="margin:6px 0"><button type="button" class="go rs1">Step</button><button type="button" class="rs8">Next loop</button><button type="button" class="rsr">Run to ret</button><button type="button" class="rs0">Reset</button></div>
<div class="tablebox"><table class="stack"><tbody class="rg"></tbody></table></div>
<p class="mini" style="margin:10px 0 4px">Memory at ESI (0x403000): the highlighted byte is [ESI+ECX].</p><div class="rm mono" style="display:grid;grid-template-columns:repeat(8,minmax(0,1fr));gap:4px;font-size:13px"></div>`;
  let s;
  const draw=()=>{const i=IDX[s.eip];$$('tr[data-a]',box).forEach(r=>{const on=!s.done&&+r.dataset.a===s.eip;r.style.background=on?'color-mix(in srgb,var(--red) 16%,var(--panel))':''});
    $('.rn',box).textContent=s.done?`Returned after ${s.steps} instructions. EAX holds the buffer address, and the buffer now reads "${s.mem.map(x=>String.fromCharCode(x)).join('')}".`:`Next: ${PROG[i].t}. ${PROG[i].n}`;
    $('.rg',box).innerHTML=[['EIP',r32(s.eip),'Address of the next instruction'],['EAX',r32(s.eax),`AL, the low byte, is 0x${hx(s.eax&0xFF)}`],['ECX',r32(s.ecx),'Loop index i'],['EDX',r32(s.edx),'Length'],['ESI',r32(s.esi),'Buffer address'],['Flags',`CF=${s.cf} ZF=${s.zf}`,'Set by cmp, xor and inc']].map(([k,v,d])=>`<tr><td class="mono"><b>${k}</b></td><td class="mono">${v}</td><td style="font-size:14px">${d}</td></tr>`).join('');
    $('.rm',box).innerHTML=s.mem.map((x,j)=>{const cur=!s.done&&j===s.ecx&&s.ecx<s.edx,dec=j<s.ecx||s.done;return`<div style="border:1px solid var(--line);border-radius:6px;padding:4px;text-align:center;${cur?'outline:2px solid var(--red);':''}${dec?'background:color-mix(in srgb,var(--tcp) 14%,var(--panel))':''}"><div>${hx(x)}</div><div style="color:var(--muted)">${x>31&&x<127?esc(String.fromCharCode(x)):'·'}</div></div>`}).join('')};
  const reset=()=>{s=machine('cdn-sync.example');draw()};
  $('.rs1',box).onclick=()=>{s.step();draw()};
  $('.rs8',box).onclick=()=>{const c=s.ecx;let n=0;while(!s.done&&n<20&&!(s.eip===0x401002&&s.ecx!==c)){s.step();n++}draw()};
  $('.rsr',box).onclick=()=>{let n=0;while(!s.done&&n<1000){s.step();n++}draw()};
  $('.rs0',box).onclick=reset;reset();box._s=()=>s;
}
const stepTest=box=>{const f=[];$('.rs0',box).click();$('.rs1',box).click();let s=box._s();if(s.ecx!==0||s.eip!==0x401002)f.push('stepper: first step should zero ECX');
  $('.rs8',box).click();s=box._s();if(s.ecx!==1||String.fromCharCode(s.mem[0])!=='c')f.push('stepper: one loop should decode "c"');
  $('.rsr',box).click();s=box._s();const out=s.mem.map(x=>String.fromCharCode(x)).join('');
  if(out!=='cdn-sync.example')f.push('stepper: decoded '+out);if(s.steps!==117)f.push('stepper: expected 117 instructions, got '+s.steps);if(s.eax!==BUF)f.push('stepper: EAX should hold the buffer');
  const m=machine('');while(!m.done)m.step();if(m.steps!==5)f.push('stepper: empty buffer should take 5 instructions');
  $('.rs0',box).click();return f};

/* ---------- compile pipeline figure ---------- */
const PIPE=[['Source code','decode.c'],['Compiler','gcc, clang, MSVC'],['Assembly','xor al, 0x5C'],['Linker','joins the pieces'],['Executable','8A 04 0E 34 5C']];
const pipeSvg=()=>`<svg viewBox="0 0 664 214" style="width:100%;height:auto" role="img" aria-label="Source code is compiled to assembly, assembled and linked into an executable. Disassemblers turn bytes back into assembly exactly; decompilers turn it into approximate C.">
${PIPE.map(([t,sub],i)=>{const x=2+i*132;return`<rect x="${x}" y="40" width="120" height="62" rx="8" fill="var(--soft)" stroke="var(--line)"/><text x="${x+60}" y="66" text-anchor="middle" style="font:700 12px Inter,sans-serif;stroke:var(--soft)">${t}</text><text x="${x+60}" y="86" text-anchor="middle" style="font:11px 'JetBrains Mono',monospace;fill:var(--muted);stroke:var(--soft)">${esc(sub)}</text>${i<4?`<path d="M${x+120} 71 h12" stroke="var(--ink)" stroke-width="2" marker-end="url(#ar20)"/>`:''}`}).join('')}
<defs><marker id="ar20" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="var(--ink)"/></marker><marker id="ar20r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="var(--red)"/></marker></defs>
<path d="M590 104 C 590 152, 330 152, 326 106" fill="none" stroke="var(--red)" stroke-width="2" marker-end="url(#ar20r)"/><text x="460" y="162" text-anchor="middle" style="font:600 12px Inter,sans-serif;fill:var(--red)">Disassembler: exact</text>
<path d="M600 104 C 600 204, 64 204, 62 106" fill="none" stroke="var(--red)" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#ar20r)"/><text x="300" y="200" text-anchor="middle" style="font:600 12px Inter,sans-serif;fill:var(--red)">Decompiler: approximate C, no original names</text>
<text x="4" y="24" style="font:13px Inter,sans-serif;fill:var(--muted);stroke-width:0">Building a program throws information away. Reverse engineering recovers what it can.</text></svg>`;

/* ---------- XOR helper ---------- */
function xorBox(box){box.className='panel';
  box.innerHTML=`<h3>XOR decoder</h3><p class="mini" style="margin:0 0 8px">Paste hex bytes and a one-byte key. Works on the lab's data; nothing leaves the page.</p>
<label class="mini">Hex bytes</label><input class="xb mono" style="width:100%;box-sizing:border-box" spellcheck="false" value="2C 31 37 30 71 32 2F 33">
<div class="row" style="margin-top:8px;align-items:end"><div style="flex:0 1 140px;min-width:0"><label class="mini">Key (hex)</label><input class="xk mono" style="width:100%;box-sizing:border-box" value="5C" maxlength="4"></div><button type="button" class="go xg">Decode</button></div>
<pre class="xo mono" style="white-space:pre-wrap;overflow-wrap:anywhere;margin-top:8px"></pre>`;
  const go=()=>{const bs=$('.xb',box).value.replace(/0x/gi,'').replace(/[^0-9a-f]/gi,''),k=parseInt($('.xk',box).value.replace(/^0x/i,''),16);
    if(!bs||bs.length%2||isNaN(k)||k>255){$('.xo',box).textContent='Enter an even number of hex digits and a key from 00 to FF.';return null}
    const out=bs.match(/../g).map(p=>parseInt(p,16)^k).map(x=>x>31&&x<127?String.fromCharCode(x):'.').join('');$('.xo',box).textContent=out;return out};
  $('.xg',box).onclick=go;box._go=(b,k)=>{$('.xb',box).value=b;$('.xk',box).value=k;return go()};go()}

/* ---------- lab ---------- */
const S='nightowl_c.exe',C2='sync-api.example';
const DATA=(()=>{const m=new Uint8Array(0x40);enc(C2).forEach((x,i)=>m[i]=x);[...'Mozilla/4.0 (compatible; NightOwl/2.4)'].slice(0,0x20).forEach((c,i)=>m[0x20+i]=c.charCodeAt(0));return m})();
const xxd=(off,len)=>{const lines=[];for(let o=off;o<off+len;o+=16){const row=[];for(let j=o;j<Math.min(off+len,o+16);j++){const k=j-0x2000;row.push(k>=0&&k<DATA.length?DATA[k]:0)}
  const hexs=[];for(let j=0;j<16;j+=2)hexs.push(j<row.length?row[j].toString(16).padStart(2,'0')+(j+1<row.length?row[j+1].toString(16).padStart(2,'0'):'  '):'    ');
  lines.push(o.toString(16).padStart(8,'0')+': '+hexs.join(' ')+'  '+row.map(x=>x>31&&x<127?String.fromCharCode(x):'.').join(''))}return lines.join('\n')};
const DIS=`${S}:     file format pei-i386

Disassembly of section .text:

  401000:\t31 c9                \txor    ecx,ecx
  401002:\t39 d1                \tcmp    ecx,edx
  401004:\t73 0b                \tjae    401011 <.text+0x11>
  401006:\t8a 04 0e             \tmov    al,BYTE PTR [esi+ecx*1]
  401009:\t34 5c                \txor    al,0x5c
  40100b:\t88 04 0e             \tmov    BYTE PTR [esi+ecx*1],al
  40100e:\t41                   \tinc    ecx
  40100f:\teb f1                \tjmp    401002 <.text+0x2>
  401011:\t89 f0                \tmov    eax,esi
  401013:\tc3                   \tret`;
const CALLER=`${S}:     file format pei-i386

Disassembly of section .text:

  401290:\tbe 00 30 40 00 \tmov    esi,0x403000
  401295:\tba 10 00 00 00 \tmov    edx,0x10
  40129a:\te8 61 fd ff ff \tcall   401000 <.text>
  40129f:\t50             \tpush   eax
  4012a0:\t68 50 30 40 00 \tpush   0x403050
  4012a5:\t68 00 31 40 00 \tpush   0x403100
  4012aa:\te8 b1 00 00 00 \tcall   401360
  4012af:\t83 c4 0c       \tadd    esp,0xc`;
const LCMD={
help:{o:`Case 2291, part 2: a newer NightOwl build. Static tools only;
nothing here runs the sample.

  file ${S}
  strings -n 8 ${S}
  objdump -h ${S}
  objdump -d -M intel --start-address=0x401000 --stop-address=0x401014 ${S}
  objdump -d -M intel --start-address=0x401290 --stop-address=0x4012b2 ${S}
  xxd -s 0x2000 -l 64 ${S}
  cat ghidra/FUN_00401000.c
  cat ghidra/xrefs.txt`},
['file '+S]:{o:`${S}: PE32 executable (GUI) Intel 80386, for MS Windows`},
['strings -n 8 '+S]:{o:`This program cannot be run in DOS mode.
.text
.rdata
.data
Mozilla/4.0 (compatible; NightOwl/2.4)
http://%s/gate.php
InternetOpenUrlA
HttpSendRequestA
wsprintfA
KERNEL32.dll
WININET.dll
USER32.dll`,x:'The URL is only a template, http://%s/gate.php. The domain is filled in at run time, so it is stored somewhere in a form strings cannot see.'},
['objdump -h '+S]:{o:`${S}:     file format pei-i386

Sections:
Idx Name          Size      VMA       LMA       File off  Algn
  0 .text         00000a00  00401000  00401000  00000400  2**2
  1 .rdata        00000600  00402000  00402000  00000e00  2**2
  2 .data         00000200  00403000  00403000  00002000  2**2`,x:'.data is loaded at virtual address 0x403000 but stored at file offset 0x2000. So address 0x403000 in the code means offset 0x2000 in the file.'},
['objdump -d -M intel --start-address=0x401000 --stop-address=0x401014 '+S]:{o:DIS,x:'The same ten instructions you stepped through at the top of this page.'},
['objdump -d -M intel --start-address=0x401290 --stop-address=0x4012b2 '+S]:{o:CALLER,x:'The caller loads ESI and EDX, then calls 0x401000. The result in EAX is pushed as an argument to the next call, alongside two other addresses.'},
'cat ghidra/FUN_00401000.c':{o:`/* Exported from Ghidra's Decompiler window. Ghidra cannot know the
   original names, so it invents FUN_, in_ and unaff_ names. */

byte * FUN_00401000(void)
{
  uint in_EDX;
  byte *unaff_ESI;
  uint uVar1;

  for (uVar1 = 0; uVar1 < in_EDX; uVar1 = uVar1 + 1) {
    unaff_ESI[uVar1] = unaff_ESI[uVar1] ^ 0x5c;
  }
  return unaff_ESI;
}`,x:'This build passes its arguments in ESI and EDX, which is not a standard convention, so Ghidra shows them as in_EDX and unaff_ESI. Correcting the function signature turns them into real parameters; renaming it decode_string(buf, len) makes every caller easier to read.'},
'cat ghidra/xrefs.txt':{o:`References to FUN_00401000 (3)
  FUN_00401200  0040129a  CALL   args: ESI=0x00403000, EDX=0x10
  FUN_00401200  004012d4  CALL   args: ESI=0x00403010, EDX=0x0
  FUN_00401500  00401533  CALL   args: ESI=0x00403020, EDX=0x0

References to DAT_00403100 (1)
  FUN_00401200  004012a5  PUSH   (destination buffer for wsprintfA)
References to s_http://%s/gate.php_00403050 (1)
  FUN_00401200  004012a0  PUSH`,x:'Only the first call has a non-zero length: the others are unused slots in this build. Then wsprintfA formats http://%s/gate.php with the decoded string.'}};
const lfb=c=>{let m=/^xxd -s (0x[0-9a-f]+|\d+) -l (0x[0-9a-f]+|\d+) (\S+)$/i.exec(c);
  if(m){if(m[3]!==S)return{e:`xxd: ${m[3]}: No such file`};const o=Number(m[1]),l=Math.min(256,Number(m[2]));return{o:xxd(o,l),x:o<=0x2000&&o+l>0x2000?'The first 16 bytes at 0x2000 are the encoded string; the readable text after them is the user agent.':undefined}}
  if(/^(xxd|objdump|strings|file)\b/.test(c))return{e:'Use one of the commands from help, with the same options.'};
  if(/^cat /.test(c))return{e:`${c.slice(4)}: No such file`};return null};

/* ---------- module ---------- */
CFM.register({id:20,title:'Reverse engineering',
intro:`<p class="lead">Reverse engineering means working out what a program does from the program itself, without its source code. Defenders use it to recover what malware hides, check what a vendor's software really does, and understand a vulnerability well enough to detect attacks on it.</p><p>Start by stepping through real x86 machine code; by the end you will recover a hidden command-and-control address from a malware sample with the same tools analysts use.</p>`,
hero:{t:'custom',render:stepper,test:stepTest},
sections:[
{id:'compile',title:'What compiling throws away',nav:'Compiling',cols:true,blocks:[
{t:'html',h:`${pipeSvg()}<p>A compiler turns readable source into machine code: bytes the processor executes. On the way, names, comments, types and structure are mostly lost. A <b>disassembler</b> turns bytes back into assembly exactly, one instruction at a time. A <b>decompiler</b> goes further and guesses at C, which is easier to read but can be wrong.</p>`},
{t:'html',h:`<h3>What survives, and where to look</h3><div class="tablebox"><table class="stack"><tbody>
<tr><td><b>Imports</b></td><td>Names of the operating system functions it calls (module 19). Usually present, unless packed.</td></tr>
<tr><td><b>Strings</b></td><td>Messages, paths and URLs, unless encoded, as in this module's lab.</td></tr>
<tr><td><b>Headers</b></td><td>Section layout, entry point, compile time (<a href="${PEF}">PE format</a>).</td></tr>
<tr><td><b>Symbols</b></td><td>Function names, if the build kept them. Release builds and malware usually strip them.</td></tr>
<tr><td><b>Code</b></td><td>The logic itself, always: the processor needs it.</td></tr></tbody></table></div>
<h3>Is it allowed?</h3><p>Analysing malware that attacked you is normal defensive work. Reverse engineering commercial software can be limited by its licence and by law: in the US, section 1201 of the DMCA restricts bypassing technical protections, with exemptions that include <a href="${CFR}">good-faith security research</a> on lawfully acquired software. Follow your organisation's policy and get advice when in doubt.</p>`}]},
{id:'asm',title:'Assembly in an hour',nav:'Assembly',cols:true,blocks:[
{t:'html',h:`<h3>Registers</h3><p>Registers are the processor's own tiny, fast variables. On 64-bit x86 they are RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP and R8 to R15. The low 32 bits of RAX are called EAX and the lowest byte AL, which is why the decoder uses AL for one byte at a time.</p><div class="tablebox"><table class="stack"><tbody>
<tr><td class="mono">RIP / EIP</td><td>Address of the next instruction</td></tr>
<tr><td class="mono">RSP</td><td>Top of the stack, where calls keep return addresses and local variables</td></tr>
<tr><td class="mono">RAX / EAX</td><td>Return value of a function</td></tr>
<tr><td class="mono">Flags</td><td>Results of the last comparison: zero (ZF), carry (CF), sign (SF), overflow (OF)</td></tr></tbody></table></div>
<h3>Calling conventions</h3><p>Where a function finds its arguments depends on the platform:</p><div class="tablebox"><table class="stack"><thead><tr><th>Platform</th><th>First arguments</th><th>Return</th></tr></thead><tbody>
<tr><td>Windows x64 (<a href="${MSCC}">Microsoft</a>)</td><td class="mono">RCX, RDX, R8, R9, then the stack</td><td class="mono">RAX</td></tr>
<tr><td>Linux and macOS x64 (<a href="${SYSV}">System V ABI</a>)</td><td class="mono">RDI, RSI, RDX, RCX, R8, R9</td><td class="mono">RAX</td></tr>
<tr><td>32-bit Windows</td><td>Mostly on the stack; some conventions use ECX and EDX</td><td class="mono">EAX</td></tr></tbody></table></div>`},
{t:'html',h:`<h3>Twelve instructions cover most code</h3><div class="tablebox"><table class="stack"><tbody>
<tr><td class="mono">mov a, b</td><td>Copy b into a. Square brackets mean memory: [esi+ecx] is the byte at that address.</td></tr>
<tr><td class="mono">lea a, [b+c]</td><td>Compute an address without reading memory; often plain arithmetic.</td></tr>
<tr><td class="mono">add, sub, inc, dec</td><td>Arithmetic.</td></tr>
<tr><td class="mono">and, or, xor</td><td>Bitwise logic. xor eax, eax sets EAX to zero.</td></tr>
<tr><td class="mono">cmp a, b</td><td>Subtract b from a and set flags, discarding the result.</td></tr>
<tr><td class="mono">test a, b</td><td>AND a with b and set flags. test eax, eax asks "is it zero?"</td></tr>
<tr><td class="mono">jmp</td><td>Always jump.</td></tr>
<tr><td class="mono">je / jne, jb / jae, jl / jge</td><td>Jump if equal or not; below or above-or-equal (unsigned); less or greater-or-equal (signed).</td></tr>
<tr><td class="mono">call / ret</td><td>Call a function and return from it.</td></tr>
<tr><td class="mono">push / pop</td><td>Put a value on the stack or take one off.</td></tr></tbody></table></div><p class="mini">Every instruction and flag is defined in the <a href="${SDM}">Intel 64 and IA-32 Software Developer's Manuals</a>.</p>`},
{t:'sort',title:'Recognise the pattern',intro:'What does each snippet do in C terms?',itemLabel:'Assembly',code:true,options:['Set to zero','Loop','If statement','Function call','Read an array element','XOR decoding'],items:[
['xor eax, eax',0,'The shortest way to write zero; you will see it constantly, often just before ret as "return 0".'],
['top:\ncmp ecx, 10\njge done\n...\ninc ecx\njmp top',1,'Test, body, increment, jump back: a for loop over i = 0 to 9.'],
['test eax, eax\nje else_part',2,'If EAX is zero, skip to the else part: if (x) { ... } else { ... }.'],
['mov edx, 2\nmov ecx, 1\ncall f',3,'On Windows x64, the first two arguments go in RCX and RDX: f(1, 2).'],
['movzx eax, byte [rsi+rcx]',4,'Load buf[i] and zero-extend it to 32 bits.'],
['mov al, [esi+ecx]\nxor al, 0x5C\nmov [esi+ecx], al',5,'Read, XOR with a constant, write back, inside a loop: the signature of simple string obfuscation.']]}]},
{id:'ghidra',title:'Working in Ghidra',nav:'Ghidra',cols:true,blocks:[
{t:'html',h:`<p><a href="${GH}">Ghidra</a> is the free, open-source reverse engineering suite the NSA released in 2019. It disassembles and decompiles many processor types, and teams can share projects. The <a href="${GHR}">current release</a> is 12.2, from October 2026.</p><p>Analysts rarely read a program from the first instruction. They start from clues found in triage, such as an interesting string or import, and follow references back to the code that uses them.</p>`},
{t:'steps',title:'A typical first session',steps:[
{m:'Create a project and import the file',who:'Ghidra',tag:'set-up',d:'Ghidra detects the format (PE, ELF, Mach-O) and processor.'},
{m:'Run auto-analysis',who:'Ghidra',tag:'automatic',d:'It finds functions, follows calls, identifies library code and names imports.'},
{m:'Start from a clue',who:'You',tag:'triage',d:'Open the strings or imports list, pick something interesting such as http://%s/gate.php or InternetOpenUrlA, and look at its references.'},
{m:'Read the decompiler beside the listing',who:'You',tag:'read',d:'The decompiler gives the shape; the listing shows exactly what the processor does when the C looks odd.'},
{m:'Rename and retype as you learn',who:'You',tag:'annotate',d:'FUN_00401000 becomes decode_string, param_1 becomes buf. Each name makes the callers easier to read.'},
{m:'Write down indicators and behaviours',who:'You',tag:'report',d:'Decoded domains, keys, file paths and capabilities go into the case notes and detections (module 19).'}],src:`A common first-session workflow. Ghidra ships its own Beginner, Intermediate and Advanced classes: see <a href="${GHC}">GhidraClass</a>.`},
{t:'html',h:`<h3>Obstacles you will meet</h3><p>Malware authors try to slow analysts down. Recognising these is part of the job; each has standard answers in analyst training:</p><ul><li><b>Packing</b>: the real code is compressed or encrypted until run time (module 19).</li><li><b>String encoding</b>: like this module's XOR, from one-byte keys to real encryption.</li><li><b>Anti-debugging and sandbox checks</b>: the program behaves differently when watched.</li><li><b>Control-flow obfuscation</b>: code reordered into a maze of jumps so the decompiler output is hard to follow.</li></ul>`}]},
{id:'lab',title:'Lab: find the hidden C2 address',nav:'Lab',blocks:[
{t:'html',h:`<p>NightOwl 2.4 no longer stores its server name in plain text, so module 19's strings trick finds nothing. Use the disassembly, the section table and the raw bytes to recover it, then decode it with the tool beside the terminal.</p>`},
{t:'terminal',prompt:'analyst@lab:~/case-2291$',start:'help',cmds:LCMD,fallback:lfb,
chips:['strings -n 8 '+S,'cat ghidra/xrefs.txt','objdump -d -M intel --start-address=0x401290 --stop-address=0x4012b2 '+S,'cat ghidra/FUN_00401000.c','objdump -h '+S,'xxd -s 0x2000 -l 64 '+S,'objdump -d -M intel --start-address=0x401000 --stop-address=0x401014 '+S,'file '+S],
testCmds:['help','xxd -s 0x2000 -l 16 '+S,'xxd -s 0x2000 -l 16 other.exe','cat notes.txt'],expectErr:['xxd -s 0x2000 -l 16 other.exe','cat notes.txt']},
{t:'custom',render:xorBox,test:box=>{const f=[],o=box._go([...DATA.slice(0,16)].map(hx).join(' '),'5C');if(o!==C2)f.push('xor helper decoded '+o);if(box._go('ABC','5C')!==null)f.push('xor helper accepted odd hex');box._go('2C 31 37 30 71 32 2F 33','5C');return f}},
{t:'check',title:'Your findings',intro:'Work from the terminal and the decoder.',qs:[
{q:'What one-byte key does the decoder use?',ph:'hex',mode:'ci',ans:['0x5c','5c','5ch','92'],ok:'Correct: xor al, 0x5C, or param_1[i] ^ 0x5c in Ghidra.',hint:'Look at the decoder or the decompiled function.'},
{q:'Which address does the caller pass in ESI?',ph:'address',mode:'ci',ans:['0x403000','403000','0x00403000','00403000'],ok:'Correct: mov esi, 0x403000.',hint:'The caller disassembly at 0x401290.'},
{q:'How many bytes long is the encoded string?',ph:'number',mode:'ci',ans:['16','0x10'],ok:'Correct: mov edx, 0x10.',hint:'Look at EDX in the caller.'},
{q:'At which file offset are those bytes stored?',ph:'offset',mode:'ci',ans:['0x2000','2000'],ok:'Correct: .data starts at VMA 0x403000 and file offset 0x2000.',hint:'objdump -h shows VMA and File off.'},
{q:'What is the decoded C2 domain?',ph:'domain',mode:'ci',ans:[C2,'sync-api[.]example'],ok:'Correct. A new indicator that hash- and string-based checks missed: block it and hunt for it.',hint:'Copy the first 16 bytes from xxd into the decoder with key 5C.'},
{q:'What full URL will it contact?',ph:'URL',mode:'ci',ans:['http://'+C2+'/gate.php','hxxp://sync-api[.]example/gate.php'],ok:'Correct: wsprintfA fills http://%s/gate.php with the decoded domain.',hint:'Combine the template from strings with the domain.'}]},
{t:'html',h:`<p class="mini">Write your own YARA rule for this build: the decoder bytes from module 19 still match, even though the strings changed. That is why code-based rules outlast string-based ones.</p>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Ghidra',w:'The NSA\'s free, open-source reverse engineering suite.',h:'Disassembler, decompiler, cross-references, scripting in Java and Python, and shared projects for teams. Supports many processors and file formats.',c:['ghidraRun','analyzeHeadless /cases case2291 -import nightowl_c.exe'],r:'The GUI shows the listing, decompiler and symbol tree side by side; headless mode runs the same analysis from scripts.',sec:'The main free tool for reading what malware or unknown software does.',src:[[GH,'Ghidra on GitHub'],[GHR,'Ghidra releases']]},
{n:'Compiler Explorer',w:'A website that shows the assembly a compiler produces for your code, as you type.',h:'Pick a compiler and options, write a few lines of C, and each line is coloured to match its instructions.',c:['Try: int f(int x) { return x * 9; } with gcc -O2'],r:'Optimised code often looks nothing like the source: x * 9 becomes lea eax, [rdi+rdi*8].',sec:'The fastest way to learn what common C patterns look like compiled, so you recognise them in real binaries.',src:[[GB,'godbolt.org']]},
{n:'objdump and readelf',w:'GNU binutils\' command-line tools for inspecting object files and executables.',h:'objdump disassembles code and lists sections, headers and relocations; readelf shows ELF structures in detail.',c:['objdump -h file','objdump -d -M intel file','readelf -h -S file'],r:'Section tables map virtual addresses to file offsets; -M intel picks Intel syntax over the default AT&T.',sec:'Quick, scriptable looks at a binary without opening a full suite.',src:[[OBJ,'objdump manual']]},
{n:'GDB',w:'The GNU debugger, standard on Linux.',h:'Run a program instruction by instruction, set breakpoints, and inspect registers and memory, like the stepper at the top of this page but on real processes.',c:['gdb ./program','break *0x401000','x/16xb $esi','info registers'],r:'x/16xb prints 16 bytes in hex at an address; info registers shows them all.',sec:'Watch decoding happen in a lab VM, or debug your own software.',src:[[GDB,'GDB documentation']]},
{n:'x64dbg',w:'An open-source debugger for Windows programs, 32 and 64-bit.',h:'Breakpoints, memory views and plugins, aimed at analysing programs without source code.',c:['Set a breakpoint on InternetOpenUrlA, then run in the lab VM'],r:'When the breakpoint hits, the URL argument is visible in a register or on the stack.',sec:'Dynamic analysis of Windows malware in an isolated lab.',src:[[X64,'x64dbg']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'What does a decompiler give you?',o:['The original source code','Approximate C reconstructed from machine code, without the original names','The program\'s passwords','A packed copy'],a:1,e:'Names and comments are gone; structure is reconstructed and can be wrong.',s:GH},
{q:'What does xor eax, eax do?',o:['Encrypts EAX','Sets EAX to zero','Compares EAX to zero','Nothing'],a:1,e:'Anything XOR itself is zero; it is shorter than mov eax, 0.',s:SDM},
{q:'On Windows x64, where is the first integer argument to a function?',o:['RDI','RCX','The stack','RAX'],a:1,e:'RCX, RDX, R8, R9. Linux and macOS use RDI, RSI, RDX, RCX, R8, R9.',s:MSCC},
{q:'Code references address 0x403000, and .data has VMA 0x403000 and file offset 0x2000. Where are the bytes in the file?',o:['0x403000','0x2000','0x1000','0x5000'],a:1,e:'Subtract the section\'s VMA and add its file offset.',s:OBJ},
{q:'Why did strings miss NightOwl 2.4\'s domain?',o:['It was compressed','It was XOR-encoded and only decoded at run time','It was in a resource','It was too short'],a:1,e:'Encoded data does not look like text until the code decodes it.',s:SDM},
{q:'Why might a YARA rule based on code bytes outlast one based on strings?',o:['Code bytes never change','Authors change strings and servers often but reuse decoding routines','Strings cannot be matched','It is faster'],a:1,e:'The decoder survived the change from 2.3 to 2.4 while the plain-text domain disappeared.',s:GH}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[SDM,'Intel','64 and IA-32 Architectures Software Developer\'s Manuals'],[MSCC,'Microsoft Learn','x64 calling convention'],[SYSV,'x86-64 psABI','System V Application Binary Interface'],[GH,'NSA','Ghidra'],[GHR,'NSA','Ghidra releases (12.2, October 2026)'],[GHC,'NSA','GhidraClass training material'],[GB,'Compiler Explorer','godbolt.org'],[OBJ,'GNU binutils','objdump'],[GDB,'GNU','GDB documentation'],[X64,'x64dbg','x64dbg'],[PEF,'Microsoft Learn','PE format'],[CFR,'eCFR','37 CFR 201.40, exemptions to section 1201 (b)(18): good-faith security research']
]}]}
]});
}
