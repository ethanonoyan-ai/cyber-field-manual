/* Module 9: Web application security
   The SQL lab runs on a small SQL engine written for this course (CFM.sql). It parses and evaluates a real subset of
   SQLite's SELECT syntax, including UNION, comments, LIKE, ORDER BY and LIMIT, and reports SQLite's own error messages. */
{
const {esc,h,$,$$}=CFM;
const OW=(n,s)=>`https://top10.owasp.org/2025/A${String(n).padStart(2,'0')}_2025-${s}/`;
const CS=s=>`https://cheatsheetseries.owasp.org/cheatsheets/${s}.html`;
const CWE=n=>`https://cwe.mitre.org/data/definitions/${n}.html`;

/* ================= mini SQL engine (SQLite subset) ================= */
const KW=new Set(['SELECT','FROM','WHERE','AND','OR','NOT','UNION','ALL','ORDER','BY','ASC','DESC','LIMIT','NULL','LIKE','AS','IS']);
class SqlErr extends Error{}
function lex(sql){
  const t=[];let i=0;
  while(i<sql.length){
    const c=sql[i];
    if(/\s/.test(c)){i++;continue}
    if(sql.startsWith('--',i)){while(i<sql.length&&sql[i]!=='\n')i++;continue}
    if(sql.startsWith('/*',i)){const e=sql.indexOf('*/',i+2);i=e<0?sql.length:e+2;continue}
    if(c==="'"){let j=i+1,v='';for(;;){if(j>=sql.length)throw new SqlErr(`unrecognized token: "${sql.slice(i)}"`);if(sql[j]==="'"){if(sql[j+1]==="'"){v+="'";j+=2;continue}break}v+=sql[j++]}t.push({k:'str',v,x:sql.slice(i,j+1)});i=j+1;continue}
    let m;
    if((m=/^\d+(\.\d+)?/.exec(sql.slice(i)))){t.push({k:'num',v:+m[0],x:m[0]});i+=m[0].length;continue}
    if((m=/^[A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(i)))){const u=m[0].toUpperCase();t.push(KW.has(u)?{k:'kw',v:u,x:m[0]}:{k:'id',v:m[0].toLowerCase(),x:m[0]});i+=m[0].length;continue}
    if((m=/^(==|!=|<>|<=|>=|\|\||[=<>+\-*,();])/.exec(sql.slice(i)))){t.push({k:'op',v:m[0],x:m[0]});i+=m[0].length;continue}
    throw new SqlErr(`unrecognized token: "${c}"`);
  }
  return t;
}
function parse(sql){
  const T=lex(sql);let p=0;
  const peek=()=>T[p],near=()=>{if(p>=T.length)throw new SqlErr('incomplete input');throw new SqlErr(`near "${T[p].x}": syntax error`)};
  const is=(k,v)=>T[p]&&T[p].k===k&&(v===undefined||T[p].v===v),eat=(k,v)=>{if(is(k,v))return T[p++];near()};
  const primary=()=>{const t=peek();if(!t)near();
    if(t.k==='num'||t.k==='str'){p++;return{n:'lit',v:t.v}}
    if(is('kw','NULL')){p++;return{n:'lit',v:null}}
    if(is('op','(')){p++;const e=expr();eat('op',')');return e}
    if(is('op','-')){p++;return{n:'neg',e:primary()}}
    if(t.k==='id'){p++;if(is('op','('))throw new SqlErr(`no such function: ${t.x}`);return{n:'col',v:t.v,x:t.x}}
    near()};
  const add=()=>{let l=primary();while(is('op','+')||is('op','-')||is('op','||')||is('op','*')){const o=T[p++].v;l={n:'bin',o,l,r:primary()}}return l};
  const cmp=()=>{let l=add();
    if(T[p]&&T[p].k==='op'&&['=','==','!=','<>','<','>','<=','>='].includes(T[p].v)){const o=T[p++].v;return{n:'cmp',o,l,r:add()}}
    if(is('kw','NOT')&&T[p+1]&&T[p+1].v==='LIKE'){p+=2;return{n:'not',e:{n:'like',l,r:add()}}}
    if(is('kw','LIKE')){p++;return{n:'like',l,r:add()}}
    if(is('kw','IS')){p++;const neg=is('kw','NOT')?(p++,true):false;const r=add();const e={n:'is',l,r};return neg?{n:'not',e}:e}
    return l};
  const not=()=>is('kw','NOT')?(p++,{n:'not',e:not()}):cmp();
  const and=()=>{let l=not();while(is('kw','AND')){p++;l={n:'and',l,r:not()}}return l};
  const expr=()=>{let l=and();while(is('kw','OR')){p++;l={n:'or',l,r:and()}}return l};
  const select=()=>{eat('kw','SELECT');const cols=[];
    if(is('op','*')){p++;cols.push({star:true})}else{do{const s=p,e=expr();let name=T.slice(s,p).map(x=>x.x).join(' ');if(is('kw','AS')){p++;name=eat('id').x}cols.push({e,name})}while(is('op',',')&&++p)}
    let from=null;if(is('kw','FROM')){p++;from=eat('id')}let where=null;if(is('kw','WHERE')){p++;where=expr()}if(!from&&cols[0].star)throw new SqlErr('no tables specified');return{cols,from:from&&from.v,fromX:from&&from.x,where}};
  const q={sel:[select()],all:[]};
  while(is('kw','UNION')){p++;q.all.push(is('kw','ALL')?(p++,true):false);q.sel.push(select())}
  if(is('kw','ORDER')){p++;eat('kw','BY');q.order=expr();q.desc=is('kw','DESC')?(p++,true):(is('kw','ASC')&&p++,false)}
  if(is('kw','LIMIT')){p++;q.limit=eat('num').v}
  if(is('op',';')){p++;if(p<T.length)throw new SqlErr('The supplied SQL string contains more than one statement')}
  if(p<T.length)near();
  return q;
}
const numish=v=>typeof v==='number'||(typeof v==='string'&&/^\s*-?\d+(\.\d+)?\s*$/.test(v));
const truthy=v=>v!==null&&v!==undefined&&(typeof v==='number'?v!==0:numish(v)?+v!==0:false);
function cmpVals(a,b){if(a===null||b===null)return null;if(numish(a)&&numish(b)&&(typeof a==='number'||typeof b==='number'))return(+a)-(+b);if(typeof a==='number'&&typeof b==='string')return-1;if(typeof a==='string'&&typeof b==='number')return 1;return a<b?-1:a>b?1:0}
function ev(e,row,cols){switch(e.n){
  case'lit':return e.v;
  case'col':{const i=cols.indexOf(e.v);if(i<0)throw new SqlErr(`no such column: ${e.x}`);return row?row[i]:null}
  case'neg':{const v=ev(e.e,row,cols);return v===null?null:-v}
  case'bin':{const a=ev(e.l,row,cols),b=ev(e.r,row,cols);if(a===null||b===null)return null;if(e.o==='||')return String(a)+String(b);const x=+a||0,y=+b||0;return e.o==='+'?x+y:e.o==='-'?x-y:x*y}
  case'cmp':{const c=cmpVals(ev(e.l,row,cols),ev(e.r,row,cols));if(c===null)return null;return({'=':c===0,'==':c===0,'!=':c!==0,'<>':c!==0,'<':c<0,'>':c>0,'<=':c<=0,'>=':c>=0})[e.o]?1:0}
  case'like':{const a=ev(e.l,row,cols),b=ev(e.r,row,cols);if(a===null||b===null)return null;const re=new RegExp('^'+String(b).replace(/[.*+?^${}()|[\]\\]/g,'\\$&').replace(/%/g,'.*').replace(/_/g,'.')+'$','is');return re.test(String(a))?1:0}
  case'is':{const a=ev(e.l,row,cols),b=ev(e.r,row,cols);return(a===null&&b===null)||(a!==null&&b!==null&&cmpVals(a,b)===0)?1:0}
  case'not':{const v=ev(e.e,row,cols);return v===null?null:truthy(v)?0:1}
  case'and':{const a=ev(e.l,row,cols),b=ev(e.r,row,cols);if(a!==null&&!truthy(a)||b!==null&&!truthy(b))return 0;return a===null||b===null?null:1}
  case'or':{const a=ev(e.l,row,cols),b=ev(e.r,row,cols);if(truthy(a)||truthy(b))return 1;return a===null||b===null?null:0}
}}
function run(db,sql){
  const q=parse(sql);let out=null,names=null;
  q.sel.forEach((s,k)=>{
    const tb=s.from===null?{cols:[],rows:[[]]}:db[s.from];if(!tb)throw new SqlErr(`no such table: ${s.fromX}`);
    const cols=s.cols[0].star?tb.cols.map(c=>({e:{n:'col',v:c,x:c},name:c})):s.cols;
    cols.forEach(c=>ev(c.e,null,tb.cols));if(s.where)ev(s.where,null,tb.cols); /* resolve names first, like SQLite's prepare step */
    const rows=tb.rows.filter(r=>!s.where||truthy(ev(s.where,r,tb.cols))).map(r=>cols.map(c=>ev(c.e,r,tb.cols)));
    if(k===0){out=rows;names=cols.map(c=>c.name)}
    else{if(cols.length!==names.length)throw new SqlErr('SELECTs to the left and right of UNION do not have the same number of result columns');
      if(q.all[k-1])out=out.concat(rows);else{const seen=new Set(out.map(r=>JSON.stringify(r)));out=out.filter((r,i,a)=>a.findIndex(x=>JSON.stringify(x)===JSON.stringify(r))===i);rows.forEach(r=>{const j=JSON.stringify(r);if(!seen.has(j)){seen.add(j);out.push(r)}})}}
  });
  if(q.order){const o=q.order;const idx=o.n==='lit'&&typeof o.v==='number'?o.v-1:names.indexOf(o.v);if(idx<0||idx>=names.length)throw new SqlErr(o.n==='lit'?`1st ORDER BY term out of range - should be between 1 and ${names.length}`:`no such column: ${o.x||o.v}`);out.sort((a,b)=>{const c=cmpVals(a[idx],b[idx])||0;return q.desc?-c:c})}
  if(q.limit!=null)out=out.slice(0,q.limit);
  return{cols:names,rows:out};
}
const DB_SCHEMA={
products:['CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL, released INTEGER)',['id','name','category','price','released'],[[1,'Gift card $25','Gifts',25,1],[2,'Gift card $100','Gifts',100,1],[3,'Enamel mug','Kitchen',12,1],[4,'Tea set','Kitchen',40,1],[5,'Noise-cancelling headphones','Gadgets',89,1],[6,'Prototype drone (unreleased)','Gadgets',499,0]]],
users:['CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_sha256 TEXT, role TEXT)',['id','username','password_sha256','role'],[[1,'shopadmin','f0d24c00fc9f99dac71d5600a5c4dc75a4349025bfc9fc1ee53d072c0b2f5894','admin'],[2,'mia','1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032','customer'],[3,'raj','e6d9fa13c47197b9b8b05963659dd1ef3ebc4569bcb4115ec497ee4bc00c5bfb','customer']]],
secrets:['CREATE TABLE secrets (id INTEGER PRIMARY KEY, name TEXT, value TEXT)',['id','name','value'],[[1,'backup_passphrase','plum-orbit-candle-91'],[2,'flag','FLAG{union-select-reads-any-table}']]]
};
const DB={};Object.entries(DB_SCHEMA).forEach(([n,[sql,cols,rows]],i)=>DB[n]={cols,rows});
DB.sqlite_master={cols:['type','name','tbl_name','rootpage','sql'],rows:Object.entries(DB_SCHEMA).map(([n,[sql]],i)=>['table',n,n,i+2,sql])};
CFM.sql={run:(sql,db=DB)=>run(db,sql),SqlErr};
const PRODUCT_SQL=c=>`SELECT id, name, price FROM products WHERE category = '${c}' AND released = 1`;
const safeQuery=c=>DB.products.rows.filter(r=>r[2]===c&&r[4]===1).map(r=>[r[0],r[1],r[3]]);

/* ---------- hero: injection visualizer ---------- */
function viz(box){
  box.className='panel';
  box.innerHTML=`<h3>Watch a query get injected</h3><p class="mini" style="margin:0 0 8px">The shop builds its product search by pasting your text into SQL. Type a category, then try the payloads.</p>
<div class="q"><label class="mini">Category <input type="text" class="cat mono" value="Gifts" spellcheck="false" autocomplete="off"></label></div>
<div class="chips pl"><button type="button">Gifts</button><button type="button">Gifts'</button><button type="button">' OR 1=1--</button><button type="button">' UNION SELECT 1, 2, 3--</button><button type="button">' UNION SELECT name, sql, 0 FROM sqlite_master--</button></div>
<label class="mini" style="display:block;margin:8px 0"><input type="checkbox" class="par"> Use a parameterized query (the fix)</label>
<pre class="hex qs" style="white-space:pre-wrap;word-break:break-all"></pre><div class="tablebox"><table class="res"><thead></thead><tbody></tbody></table></div><div class="fb vr"></div>`;
  const draw=()=>{const c=$('.cat',box).value,par=$('.par',box).checked,qs=$('.qs',box);
    if(par){qs.innerHTML=`SELECT id, name, price FROM products WHERE category = <mark>?</mark> AND released = 1\n-- bound value: ${esc(JSON.stringify(c))}`;const rows=safeQuery(c);showRows(['id','name','price'],rows);const v=$('.vr',box);v.className='fb vr ok';v.textContent=`${rows.length} row(s). The database receives your text only as a value, never as SQL, so quotes and keywords have no effect.`;return rows}
    qs.innerHTML=`SELECT id, name, price FROM products WHERE category = '<mark>${esc(c)}</mark>' AND released = 1`;
    const v=$('.vr',box);try{const r=run(DB,PRODUCT_SQL(c));showRows(r.cols,r.rows);const odd=r.rows.some(x=>!DB.products.rows.some(p=>p[0]===x[0]&&p[1]===x[1]&&p[3]===x[2]&&p[4]===1));v.className='fb vr '+(odd?'no':'');v.textContent=odd?`${r.rows.length} row(s), including data the page was never meant to show. Your input changed the query's logic.`:`${r.rows.length} row(s).`;return r.rows}
    catch(e){showRows([],[]);v.className='fb vr no';v.textContent='Database error: '+e.message+'. Error messages like this tell an attacker the input reached SQL unescaped.';return null}};
  const showRows=(cols,rows)=>{$('thead',box).innerHTML=cols.length?`<tr>${cols.map(c=>`<th>${esc(c)}</th>`).join('')}</tr>`:'';$('tbody',box).innerHTML=rows.map(r=>`<tr>${r.map(x=>`<td class="mono" style="word-break:break-all">${esc(x)}</td>`).join('')}</tr>`).join('')};
  $('.pl',box).addEventListener('click',e=>{const b=e.target.closest('button');if(b){$('.cat',box).value=b.textContent;draw()}});
  box.addEventListener('input',draw);box.addEventListener('change',draw);box._draw=draw;draw();
}
const vizTest=box=>{const f=[],set=(v,p)=>{$('.cat',box).value=v;$('.par',box).checked=p;return box._draw()};
  if((set('Gifts',false)||[]).length!==2)f.push('viz: Gifts should return 2 rows');
  if(set("Gifts'",false)!==null||!/unrecognized token/.test($('.vr',box).textContent))f.push('viz: lone quote should give unrecognized token');
  if((set("' OR 1=1--",false)||[]).length!==6)f.push('viz: OR 1=1 should return all 6 products');
  if((set("' UNION SELECT 1, 2, 3--",false)||[]).length!==1)f.push('viz: UNION 1,2,3 should return one row');
  if(set("' UNION SELECT 1, 2--",false)!==null||!/same number of result columns/.test($('.vr',box).textContent))f.push('viz: column mismatch error missing');
  if((set("' UNION SELECT name, sql, 0 FROM sqlite_master--",false)||[]).length!==3)f.push('viz: sqlite_master should list 3 tables');
  if(set("' OR 1=1--",true).length!==0)f.push('viz: parameterized query should return nothing');
  set('Gifts',false);return f};

/* ================= the shop.test request lab ================= */
const SESS={'mia-7f3a91':'mia'};
const ORDERS={1041:{owner:'raj',items:['Tea set'],total:40,ship_to:'12 Elm St'},1042:{owner:'shopadmin',items:['Prototype drone (unreleased)'],total:0,ship_to:'Warehouse',note:'internal test order FLAG{idor-change-the-number}'},1043:{owner:'mia',items:['Enamel mug','Gift card $25'],total:37,ship_to:'4 Oak Ave'}};
const LOCK_VULN={"name":"shop-web","lockfileVersion":3,"packages":{"node_modules/express":{"version":"4.21.2"},"node_modules/event-stream":{"version":"3.3.6","dependencies":{"flatmap-stream":"^0.1.0"}},"node_modules/flatmap-stream":{"version":"0.1.1"},"node_modules/lodash":{"version":"4.17.21"}}};
const LOCK_FIXED={"name":"shop-web","lockfileVersion":3,"packages":{"node_modules/express":{"version":"4.21.2"},"node_modules/event-stream":{"version":"4.0.1"},"node_modules/lodash":{"version":"4.17.21"}}};
const COOKIE_KEY='lab-only-cookie-signing-key-7c1e';
const b64=s=>btoa(s),unb64=s=>{try{return atob(s.replace(/-/g,'+').replace(/_/g,'/'))}catch(e){return null}};
let S;const resetState=()=>{S={cart:25,coupons:0,fails:0,log:[]}};resetState();
const J=(status,obj,extra={})=>({status,headers:Object.assign({'content-type':'application/json'},extra),body:JSON.stringify(obj,null,2)});
const T=(status,txt,type='text/plain')=>({status,headers:{'content-type':type},body:txt});
const user=r=>SESS[r.cookies.session]||null;

const CH=[
{id:'a01',code:'A01',name:'Broken Access Control',title:'Read someone else\'s order',
 goal:'You are signed in as mia. Your order is 1043. Can you read other customers\' orders?',hint:'Change the number in the URL. The server only checks that you are signed in.',
 req:['GET','/api/orders/1043','Cookie: session=mia-7f3a91',''],exploit:['GET','/api/orders/1042','Cookie: session=mia-7f3a91',''],flag:'FLAG{idor-change-the-number}',
 vuln:`app.get('/api/orders/:id', requireLogin, (req, res) => {\n  const order = db.orders.get(req.params.id);\n  if (!order) return res.status(404).json({error: 'not found'});\n  res.json(order);              // no check that the order is yours\n});`,
 fixed:`app.get('/api/orders/:id', requireLogin, (req, res) => {\n  const order = db.orders.get(req.params.id);\n  if (!order || order.owner !== req.user.name)   // check ownership on every object\n    return res.status(404).json({error: 'not found'});\n  res.json(order);\n});`,
 cwe:[639,862],
 handle(r,fx){const m=/^\/api\/orders\/(\d+)$/.exec(r.path);if(!m||r.method!=='GET')return null;const u=user(r);if(!u)return J(401,{error:'sign in first'});const o=ORDERS[m[1]];if(!o||(fx&&o.owner!==u))return J(404,{error:'not found'});return J(200,Object.assign({id:+m[1]},o))}},
{id:'a02',code:'A02',name:'Security Misconfiguration',title:'Find a file that should never be served',
 goal:'The team deploys by copying the whole project folder into the web root, with debug mode on. Find the configuration file holding the database password.',hint:'Frameworks keep secrets in a dot-file in the project root. Try GET /.env (and /.git/config).',
 req:['GET','/','',''],exploit:['GET','/.env','',''],flag:'FLAG{dotfiles-in-the-web-root}',
 vuln:`# nginx\nlocation / {\n  root /srv/shop-web;      # the whole repository, .env and .git included\n  autoindex on;\n}`,
 fixed:`location ~ /\\. { deny all; return 404; }   # never serve dot-files\nlocation / {\n  root /srv/shop-web/public;   # serve only the build output\n  autoindex off;\n}`,
 cwe:[538,552],
 handle(r,fx){if(r.method!=='GET')return null;
  if(r.path==='/')return T(200,'<!doctype html><title>shop.test</title><h1>Welcome to shop.test</h1>','text/html');
  if(r.path==='/.env')return fx?T(404,'Not Found'):T(200,'APP_ENV=production\nDEBUG=true\nDB_HOST=10.0.0.12\nDB_USER=shop\nDB_PASSWORD=Pr0d-db-2026!\nSESSION_SECRET=changeme\n# FLAG{dotfiles-in-the-web-root}');
  if(r.path==='/.git/config')return fx?T(404,'Not Found'):T(200,'[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://deploy:ghp_EXAMPLEONLY@git.shop.test/shop/shop-web.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*');
  if(r.path==='/debug')return fx?T(404,'Not Found'):T(500,'Traceback (most recent call last):\n  File "/srv/shop-web/app.py", line 88, in handler\n    conn = connect(host="10.0.0.12", user="shop")\nOperationalError: too many connections');
  return null}},
{id:'a03',code:'A03',name:'Software Supply Chain Failures',title:'Spot the poisoned dependency',
 goal:'The shop\'s build pulls packages from npm. One dependency in the lockfile is a real package that was published with code to steal cryptocurrency in 2018. Which one?',hint:'GET /package-lock.json. Look for a package that event-stream depends on.',
 req:['GET','/package-lock.json','',''],exploit:['GET','/package-lock.json','',''],answer:'flatmap-stream',
 vuln:`// package.json\n"dependencies": {\n  "event-stream": "^3.3.4"    // caret range: any 3.x, including a hijacked 3.3.6\n}`,
 fixed:`"dependencies": { "event-stream": "4.0.1" }   // exact pin, lockfile committed\n// CI: npm ci (installs only what the lockfile says)\n//     npm audit signatures (checks registry signatures and provenance)`,
 cwe:[1357,506],
 handle(r,fx){if(r.method==='GET'&&r.path==='/package-lock.json')return J(200,fx?LOCK_FIXED:LOCK_VULN);return null}},
{id:'a04',code:'A04',name:'Cryptographic Failures',title:'Read the "encrypted" card data',
 goal:'The payment page says card data is stored encrypted. Look at what the API sends back for mia.',hint:'GET /api/me/payment, then paste the odd-looking values into the decoder below the editor.',
 req:['GET','/api/me/payment','Cookie: session=mia-7f3a91',''],exploit:['GET','/api/me/payment','Cookie: session=mia-7f3a91',''],flag:'FLAG{base64-is-not-encryption}',
 vuln:`// "encrypt" before saving\nconst stored = Buffer.from(cardNumber).toString('base64');`,
 fixed:`// never store the full number: hand it to the payment processor\nconst { token, last4 } = await processor.tokenize(cardNumber);\nsave({ token, last4 });   // nothing to decrypt if the database leaks`,
 cwe:[312,261],
 handle(r,fx){if(r.method!=='GET'||r.path!=='/api/me/payment')return null;if(!user(r))return J(401,{error:'sign in first'});
  return fx?J(200,{card_last4:'1111',token:'tok_lab_8f2c41d9'}):J(200,{card_last4:'1111',card_encrypted:'NDExMTExMTExMTExMTExMQ==',backup_note_encrypted:'RkxBR3tiYXNlNjQtaXMtbm90LWVuY3J5cHRpb259'})}},
{id:'a05s',code:'A05',name:'Injection (SQL)',title:'Read the secrets table with SQL injection',
 goal:'The product search pastes ?category= into SQL. Find the flag stored somewhere else in the database.',hint:"Break out with a quote, then UNION SELECT three columns. sqlite_master lists every table. Example: /api/products?category=' UNION SELECT 1,2,3--",
 req:['GET','/api/products?category=Gifts','',''],exploit:['GET',"/api/products?category=' UNION SELECT id, name, value FROM secrets--",'',''],flag:'FLAG{union-select-reads-any-table}',
 vuln:"const sql = `SELECT id, name, price FROM products\n             WHERE category = '${req.query.category}' AND released = 1`;\nres.json(db.all(sql));",
 fixed:"const sql = `SELECT id, name, price FROM products\n             WHERE category = ? AND released = 1`;\nres.json(db.all(sql, [req.query.category]));   // input is bound as data",
 cwe:[89],
 handle(r,fx){if(r.method!=='GET'||r.path!=='/api/products')return null;const c=r.query.category??'';
  if(fx)return J(200,safeQuery(c).map(([id,name,price])=>({id,name,price})));
  try{const out=run(DB,PRODUCT_SQL(c));return J(200,out.rows.map(x=>Object.fromEntries(out.cols.map((k,i)=>[k,x[i]]))))}catch(e){return J(500,{error:'SQLITE_ERROR: '+e.message})}}},
{id:'a05x',code:'A05',name:'Injection (XSS)',title:'Make the search page run your script',
 goal:'The search page repeats your search term in its HTML. Get it to run JavaScript in the visitor\'s browser.',hint:'Try /search?q=<img src=x onerror=alert(document.domain)>. URL characters are decoded for you.',
 req:['GET','/search?q=mug','',''],exploit:['GET','/search?q=<img src=x onerror=alert(document.domain)>','',''],flag:'FLAG{reflected-xss-runs-in-your-origin}',
 vuln:"res.send(`<h1>Results for ${req.query.q}</h1>`);",
 fixed:"res.set('Content-Security-Policy', \"default-src 'self'; script-src 'self'\");\nres.send(`<h1>Results for ${escapeHtml(req.query.q)}</h1>`);   // < becomes &lt;",
 cwe:[79],
 handle(r,fx){if(r.method!=='GET'||r.path!=='/search')return null;const q=r.query.q??'';const v=fx?esc(q):q;return{status:200,headers:Object.assign({'content-type':'text/html'},fx?{'content-security-policy':"default-src 'self'; script-src 'self'"}:{}),body:`<!doctype html><title>Search</title><h1>Results for ${v}</h1><p>0 products found.</p>`}}},
{id:'a06',code:'A06',name:'Insecure Design',title:'Get the order for free',
 goal:'Your cart holds a $25 gift card. New customers get WELCOME10 for $10 off. The design never says how many times a code can be used.',hint:'Send the same coupon request again. And again.',
 req:['POST','/api/cart/coupon','Cookie: session=mia-7f3a91\nContent-Type: application/json','{"code":"WELCOME10"}'],exploit:['POST','/api/cart/coupon','Cookie: session=mia-7f3a91\nContent-Type: application/json','{"code":"WELCOME10"}'],repeat:3,flag:'FLAG{coupon-reuse-by-design}',
 vuln:`cart.total -= coupons[code].amount;   // applied every time it is sent`,
 fixed:`if (cart.appliedCoupons.has(code)) return res.status(409).json({error: 'coupon already used'});\ncart.appliedCoupons.add(code);\ncart.total = Math.max(0, cart.total - coupons[code].amount);\n// design rule written down first: one welcome coupon per customer, never below zero`,
 cwe:[837,841],
 handle(r,fx){if(r.method!=='POST'||r.path!=='/api/cart/coupon')return null;if(!user(r))return J(401,{error:'sign in first'});let b;try{b=JSON.parse(r.body||'{}')}catch(e){return J(400,{error:'body must be JSON'})}
  if(b.code!=='WELCOME10')return J(404,{error:'unknown coupon'});
  if(fx){if(S.coupons>=1)return J(409,{error:'coupon already used'});S.coupons++;S.cart=Math.max(0,S.cart-10);return J(200,{cart_total:S.cart})}
  S.coupons++;S.cart-=10;return J(200,Object.assign({cart_total:S.cart,coupons_applied:S.coupons},S.cart<=0?{message:'Order total is $0 or less. Checkout complete.',flag:'FLAG{coupon-reuse-by-design}'}:{}))}},
{id:'a07',code:'A07',name:'Authentication Failures',title:'Find the admin account and get in',
 goal:'The login API answers differently for unknown users and wrong passwords, and never locks out. Find the admin user name among admin, administrator, root and shopadmin, then try the company\'s favourite passwords: Password1, Welcome1, Summer2026!, Spring2026!',hint:'Change "username" until the error message changes, then change "password".',
 req:['POST','/api/login','Content-Type: application/json','{"username":"admin","password":"Password1"}'],exploit:['POST','/api/login','Content-Type: application/json','{"username":"shopadmin","password":"Spring2026!"}'],flag:'FLAG{no-lockout-no-limits}',
 vuln:`const u = db.users.find(name);\nif (!u) return res.status(401).json({error: 'No account with that username'});\nif (!verify(u, password)) return res.status(401).json({error: 'Incorrect password for ' + name});\nissueSession(u);`,
 fixed:`if (tooManyFailures(ip, name)) return res.status(429).json({error: 'Too many attempts. Try again in 15 minutes.'});\nconst u = db.users.find(name);\nif (!u || !verify(u, password)) {           // same answer either way\n  recordFailure(ip, name);\n  return res.status(401).json({error: 'Invalid username or password'});\n}\nrequireSecondFactor(u);                     // MFA for admin accounts`,
 cwe:[204,307],
 handle(r,fx){if(r.method!=='POST'||r.path!=='/api/login')return null;let b;try{b=JSON.parse(r.body||'{}')}catch(e){return J(400,{error:'body must be JSON'})}
  const known={shopadmin:'Spring2026!',mia:'letmein'};
  if(fx){if(S.fails>=5)return J(429,{error:'Too many attempts. Try again in 15 minutes.'});if(known[b.username]!==b.password){S.fails++;return J(401,{error:'Invalid username or password'})}return J(200,{mfa_required:true,message:'Enter the code from your authenticator app'})}
  if(!(b.username in known))return J(401,{error:'No account with that username'});if(known[b.username]!==b.password)return J(401,{error:'Incorrect password for '+b.username});
  return J(200,Object.assign({session:b.username+'-'+'9c2e44'},b.username==='shopadmin'?{flag:'FLAG{no-lockout-no-limits}'}:{}))}},
{id:'a08',code:'A08',name:'Software or Data Integrity Failures',title:'Promote yourself through a cookie',
 goal:'The site keeps your role in a cookie called prefs and trusts it. Become an admin and open /admin.',hint:'Decode prefs with the decoder (Base64), change "customer" to "admin", encode it again and put it back in the Cookie header.',
 req:['GET','/admin','Cookie: session=mia-7f3a91; prefs=eyJ1c2VyIjoibWlhIiwicm9sZSI6ImN1c3RvbWVyIn0=',''],exploit:['GET','/admin','Cookie: session=mia-7f3a91; prefs='+btoa('{"user":"mia","role":"admin"}'),''],flag:'FLAG{unsigned-cookie-trusted}',
 vuln:`const prefs = JSON.parse(Buffer.from(req.cookies.prefs, 'base64'));\nif (prefs.role === 'admin') showAdmin();   // trusts data the client controls`,
 fixed:`// role comes from the server-side session, never from the client.\n// If state must live in a cookie, sign it and verify the signature:\nconst [data, sig] = req.cookies.prefs.split('.');\nif (!timingSafeEqual(sig, hmac(KEY, data))) return res.status(400).end();`,
 cwe:[565,602],
 handle(r,fx){if(r.method!=='GET'||r.path!=='/admin')return null;if(!user(r))return J(401,{error:'sign in first'});const raw=r.cookies.prefs||'';
  if(fx){const [d,s]=raw.split('.');if(!s||CFM.hmac256(COOKIE_KEY,d)!==s)return J(400,{error:'prefs signature mismatch, cookie rejected'});return J(403,{error:'admin role required'})}
  const txt=unb64(raw);let p;try{p=JSON.parse(txt)}catch(e){return J(400,{error:'could not parse prefs cookie'})}
  return p.role==='admin'?J(200,{admin_panel:true,user:p.user,flag:'FLAG{unsigned-cookie-trusted}'}):J(403,{error:'admin role required',your_role:p.role})}},
{id:'a09',code:'A09',name:'Security Logging and Alerting Failures',title:'What did the logs catch?',
 goal:'Now be the defender. Make a failed login (A07 preset), then read the application log at /internal/logs. Switch on the fix and do it again.',hint:'GET /internal/logs shows every line the app wrote during your session.',
 req:['GET','/internal/logs','',''],exploit:['GET','/internal/logs','',''],answer:'no',
 vuln:`logger.level = 'info';\napp.use((req, res, next) => { res.on('finish', () => {\n  if (res.statusCode < 400) logger.info(req.method + ' ' + req.path);   // only successes\n}); next(); });`,
 fixed:`app.use((req, res, next) => { res.on('finish', () => {\n  logger.info({ ts, ip, user, method, path, status });          // every request\n  if ([401, 403, 429].includes(res.statusCode)) security.record(req, res);\n  if (security.failuresInLast(ip, '5m') >= 5) alert('possible brute force', ip);\n}); next(); });`,
 cwe:[778,223],
 handle(r,fx){if(r.method!=='GET'||r.path!=='/internal/logs')return null;const lines=S.log.filter(l=>l.fx?true:l.status<400).filter(l=>l.fx===fx).map(l=>`${l.ts} ${fx?(l.status>=400?'WARN ':'INFO ')+'ip=203.0.113.5 ':'INFO '}${l.method} ${l.path} ${fx?'status='+l.status:''}`.trim());
  const fails=S.log.filter(l=>l.fx&&[401,403,429].includes(l.status)).length;if(fx&&fails>=5)lines.push('ALERT 5 or more auth or access failures from 203.0.113.5 in 5 minutes: paging on-call');
  return T(200,lines.length?lines.join('\n'):'(log is empty for this mode: make some requests first)')}},
{id:'a10',code:'A10',name:'Mishandling of Exceptional Conditions',title:'Get a transfer past the limit',
 goal:'Transfers over $1,000 are blocked by a fraud check. Send $5,000 to eve anyway.',hint:'The check calls amount.toFixed(2), which only works on numbers. What if amount is a string? Look at what the catch block does.',
 req:['POST','/api/transfer','Cookie: session=mia-7f3a91\nContent-Type: application/json','{"to":"eve","amount":5000}'],exploit:['POST','/api/transfer','Cookie: session=mia-7f3a91\nContent-Type: application/json','{"to":"eve","amount":"5000"}'],flag:'FLAG{fail-open-on-error}',
 vuln:`try {\n  if (Number(req.body.amount.toFixed(2)) > 1000) return res.status(403).json({error: 'over daily limit'});\n} catch (e) {\n  logger.warn('fraud check failed', e);   // ...and carries on: fails open\n}\ntransfer(req.body.to, req.body.amount);`,
 fixed:`const amount = req.body.amount;\nif (typeof amount !== 'number' || !Number.isFinite(amount) || amount <= 0)\n  return res.status(400).json({error: 'invalid amount'});\ntry { if (amount > 1000) return res.status(403).json({error: 'over daily limit'}); }\ncatch (e) { return res.status(503).json({error: 'check unavailable'}); }  // fail closed`,
 cwe:[636],
 handle(r,fx){if(r.method!=='POST'||r.path!=='/api/transfer')return null;if(!user(r))return J(401,{error:'sign in first'});let b;try{b=JSON.parse(r.body||'{}')}catch(e){return J(400,{error:'body must be JSON'})}const a=b.amount;
  if(fx){if(typeof a!=='number'||!Number.isFinite(a)||a<=0)return J(400,{error:'invalid amount'});if(a>1000)return J(403,{error:'over daily limit'});return J(200,{status:'sent',to:b.to,amount:a})}
  try{if(Number(a.toFixed(2))>1000)return J(403,{error:'over daily limit'})}catch(e){if(+a>1000)return J(200,{status:'sent',to:b.to,amount:+a,warning:'fraud check skipped after error: '+e.message,flag:'FLAG{fail-open-on-error}'})}
  return J(200,{status:'sent',to:b.to,amount:+a||0})}}
];

function parseReq(m,u,hd,bd){
  const [path,qs='']=u.trim().split(/\?(.*)/s);const query={};
  qs.split('&').filter(Boolean).forEach(kv=>{const i=kv.indexOf('=');const k=i<0?kv:kv.slice(0,i),v=i<0?'':kv.slice(i+1);const dec=x=>{try{return decodeURIComponent(x.replace(/\+/g,' '))}catch(e){return x}};query[dec(k)]=dec(v)});
  const headers={};hd.split('\n').forEach(l=>{const i=l.indexOf(':');if(i>0)headers[l.slice(0,i).trim().toLowerCase()]=l.slice(i+1).trim()});
  const cookies={};(headers.cookie||'').split(';').forEach(c=>{const i=c.indexOf('=');if(i>0)cookies[c.slice(0,i).trim()]=c.slice(i+1).trim()});
  return{method:m,path:path.replace(/^https?:\/\/[^/]+/,'')||'/',query,headers,cookies,body:bd};
}
function serve(r,fx){
  let res=null;for(const c of CH){res=c.handle(r,fx[c.id]);if(res)break}
  if(!res)res=T(404,'Not Found');
  S.log.push({ts:new Date().toISOString().slice(11,19),method:r.method,path:r.path,status:res.status,fx:!!fx.a09});
  return res;
}
const STATUS={200:'OK',400:'Bad Request',401:'Unauthorized',403:'Forbidden',404:'Not Found',409:'Conflict',429:'Too Many Requests',500:'Internal Server Error',503:'Service Unavailable'};
/* Would this HTML run script in a browser? Parsed with DOMParser, which never executes anything. */
function xssCheck(html){const d=new DOMParser().parseFromString(html,'text/html');const hits=[];
  d.querySelectorAll('script').forEach(s=>hits.push('<script> element: '+s.textContent.slice(0,60)));
  d.querySelectorAll('*').forEach(el=>[...el.attributes].forEach(a=>{if(/^on/i.test(a.name))hits.push(`${el.tagName.toLowerCase()} ${a.name}="${a.value.slice(0,60)}"`);if(/^(href|src|action|formaction)$/i.test(a.name)&&/^\s*javascript:/i.test(a.value))hits.push(`${a.name}=${a.value.slice(0,60)}`)}));return hits}

function lab(box){
  const fx={};
  box.innerHTML=`<div class="two"><div>
<label class="mini">Challenge <select class="ch">${CH.map((c,i)=>`<option value="${i}">${c.code}: ${esc(c.title)}</option>`).join('')}</select></label>
<div class="cinfo"></div>
<label style="display:block;margin:10px 0"><input type="checkbox" class="fx"> Apply the fix on the server</label>
<details><summary class="mini">Server code</summary><pre class="code" style="white-space:pre-wrap"></pre></details>
<details style="margin-top:8px"><summary class="mini">Hint</summary><p class="hint mini"></p></details>
</div><div>
<div class="row" style="display:flex;gap:6px"><select class="m" aria-label="Method"><option>GET</option><option>POST</option></select><input type="text" class="u mono" aria-label="URL path" spellcheck="false" autocomplete="off" style="flex:1;min-width:0"></div>
<label class="mini">Headers<textarea class="hd mono short" rows="3" spellcheck="false" style="width:100%"></textarea></label>
<label class="mini">Body<textarea class="bd mono short" rows="2" spellcheck="false" style="width:100%"></textarea></label>
<div class="btns"><button type="button" class="go send">Send request</button><button type="button" class="rs">Reset challenge</button></div>
<pre class="hex resp" style="white-space:pre-wrap;word-break:break-word;max-height:340px;overflow:auto">Press Send request.</pre><div class="fb xss"></div></div></div>
<div class="panel" style="margin-top:14px"><h3>Decoder</h3><div class="row" style="display:flex;gap:6px;flex-wrap:wrap"><input type="text" class="din mono" aria-label="Text to encode or decode" spellcheck="false" style="flex:1;min-width:200px"><button type="button" data-d="b64d">Base64 decode</button><button type="button" data-d="b64e">Base64 encode</button><button type="button" data-d="urld">URL decode</button><button type="button" data-d="urle">URL encode</button></div><pre class="hex dout" style="white-space:pre-wrap;word-break:break-all">Decoded or encoded text appears here.</pre></div>`;
  const sel=$('.ch',box);
  const load=()=>{const c=CH[+sel.value];$('.cinfo',box).innerHTML=`<p style="margin:8px 0 4px"><b><a href="${OW(+c.code.slice(1),c.name.replace(/ \(.*\)/,'').replace(/ /g,'_'))}">${c.code}:2025 ${esc(c.name)}</a></b></p><p style="margin:0">${esc(c.goal)}</p><p class="mini">Weaknesses: ${c.cwe.map(n=>`<a href="${CWE(n)}">CWE-${n}</a>`).join(', ')}</p>`;
    $('.fx',box).checked=!!fx[c.id];$('.code',box).textContent=fx[c.id]?c.fixed:c.vuln;$('.hint',box).textContent=c.hint;
    const [m,u,hd,bd]=c.req;$('.m',box).value=m;$('.u',box).value=u;$('.hd',box).value=hd;$('.bd',box).value=bd;$('.resp',box).textContent='Press Send request.';$('.xss',box).textContent=''};
  const send=()=>{const r=parseReq($('.m',box).value,$('.u',box).value,$('.hd',box).value,$('.bd',box).value);const res=serve(r,fx);
    $('.resp',box).textContent=`HTTP/1.1 ${res.status} ${STATUS[res.status]||''}\n${Object.entries(res.headers).map(([k,v])=>k+': '+v).join('\n')}\n\n${res.body}`;
    const x=$('.xss',box);x.className='fb xss';x.textContent='';
    if(/text\/html/.test(res.headers['content-type'])){const hits=xssCheck(res.body);if(hits.length&&!res.headers['content-security-policy']){x.className='fb xss no';x.textContent=`A browser rendering this page would run your code: ${hits[0]}. It runs with the site's cookies and permissions. FLAG{reflected-xss-runs-in-your-origin}`}else if(/search/.test(r.path)){x.className='fb xss ok';x.textContent=fx.a05x?'Your input came back escaped as text, and a Content-Security-Policy would block inline script anyway.':'No script in this response.'}}
    return res};
  sel.onchange=load;$('.send',box).onclick=send;
  $('.fx',box).onchange=()=>{const c=CH[+sel.value];fx[c.id]=$('.fx',box).checked;$('.code',box).textContent=fx[c.id]?c.fixed:c.vuln};
  $('.rs',box).onclick=()=>{resetState();load()};
  $$('[data-d]',box).forEach(b=>b.onclick=()=>{const v=$('.din',box).value,o=$('.dout',box);try{o.textContent=({b64d:()=>new TextDecoder().decode(Uint8Array.from(atob(v.trim().replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))),b64e:()=>btoa(String.fromCharCode(...new TextEncoder().encode(v))),urld:()=>decodeURIComponent(v.replace(/\+/g,' ')),urle:()=>encodeURIComponent(v)})[b.dataset.d]()}catch(e){o.textContent='Could not decode: '+e.message}});
  box._api={fx,sel,load,send,set:(m,u,hd,bd)=>{$('.m',box).value=m;$('.u',box).value=u;$('.hd',box).value=hd;$('.bd',box).value=bd}};
  load();
}
const labTest=box=>{const f=[],A=box._api;
  CH.forEach((c,i)=>{A.sel.value=i;A.load();resetState();
    for(const fixOn of [false,true]){A.fx[c.id]=fixOn;
      const pre=(A.set(...c.req),A.send());if(pre.status>=500&&!fixOn)f.push(`lab ${c.id}: preset request errors`);
      let res;for(let k=0;k<(c.repeat||1);k++){A.set(...c.exploit);res=A.send()}
      let shown=$('.resp',box).textContent+$('.xss',box).textContent;if(c.id==='a04'){try{shown+=atob(JSON.parse(res.body).backup_note_encrypted||'')}catch(e){}}
      if(c.flag){if(!fixOn&&!shown.includes(c.flag))f.push(`lab ${c.id}: exploit did not reveal the flag`);if(fixOn&&shown.includes(c.flag))f.push(`lab ${c.id}: flag still shown with the fix on`)}
      if(c.id==='a03'&&(!fixOn)!==shown.includes('flatmap-stream'))f.push('lab a03: lockfile content wrong');
      resetState()}
    A.fx[c.id]=false});
  /* A09: failed login is not logged without the fix, and is logged with it */
  resetState();A.fx.a09=false;A.set(...CH[7].req);A.send();A.set('GET','/internal/logs','','');let lg=A.send().body;if(/api\/login/.test(lg))f.push('lab a09: vulnerable logger should not record the failed login');
  resetState();A.fx.a09=true;A.set(...CH[7].req);A.send();A.set('GET','/internal/logs','','');lg=A.send().body;if(!/WARN .*\/api\/login status=401/.test(lg))f.push('lab a09: fixed logger should record the failed login');
  A.fx.a09=false;resetState();A.sel.value=0;A.load();
  /* engine details */
  try{run(DB,"SELECT * FROM nope");f.push('sql: unknown table accepted')}catch(e){if(e.message!=='no such table: nope')f.push('sql: wrong unknown-table message: '+e.message)}
  try{run(DB,"SELECT secret FROM users");f.push('sql: unknown column accepted')}catch(e){if(e.message!=='no such column: secret')f.push('sql: wrong unknown-column message')}
  if(run(DB,"SELECT name FROM products WHERE name LIKE '%mug%'").rows.length!==1)f.push('sql: LIKE failed');
  if(run(DB,"SELECT id FROM products ORDER BY 1 DESC LIMIT 2").rows.map(r=>r[0]).join()!=='6,5')f.push('sql: ORDER BY/LIMIT failed');
  if(run(DB,"SELECT username FROM users WHERE role = 'admin' AND (1=1 OR 1=2)").rows.length!==1)f.push('sql: precedence failed');
  return f};

/* ---------- OWASP table ---------- */
const TOP=[
[1,'Broken_Access_Control','Broken Access Control','Users act outside their permissions: other people\'s records, admin functions, forced browsing. Now also covers server-side request forgery (SSRF).','Stays #1; SSRF merged in'],
[2,'Security_Misconfiguration','Security Misconfiguration','Default settings, debug mode, exposed files, missing hardening and headers.','Up from #5'],
[3,'Software_Supply_Chain_Failures','Software Supply Chain Failures','Compromised or vulnerable dependencies, build systems and distribution channels.','New name, widened from 2021\'s Vulnerable and Outdated Components'],
[4,'Cryptographic_Failures','Cryptographic Failures','Missing or weak encryption, bad randomness, poor key handling, data sent in clear text.','Down from #2'],
[5,'Injection','Injection','Untrusted input interpreted as code: SQL, OS commands, LDAP, and cross-site scripting.','Down from #3'],
[6,'Insecure_Design','Insecure Design','Flaws in the design itself, such as business logic with no limits. No code fix can patch a missing rule.','Down from #4'],
[7,'Authentication_Failures','Authentication Failures','Weak login: user enumeration, no rate limits, credential stuffing, broken sessions.','Renamed from Identification and Authentication Failures'],
[8,'Software_or_Data_Integrity_Failures','Software or Data Integrity Failures','Trusting code or data without checking integrity: unsigned updates, tampered cookies, unsafe deserialization.','Same rank'],
[9,'Security_Logging_and_Alerting_Failures','Security Logging & Alerting Failures','Attacks that are not logged, or logged with nobody alerted.','Renamed from Logging and Monitoring Failures'],
[10,'Mishandling_of_Exceptional_Conditions','Mishandling of Exceptional Conditions','Errors and odd inputs handled badly: failing open, leaking details, inconsistent state.','New in 2025']];

CFM.register({id:9,title:'Web application security',
intro:`<p class="lead">Web apps are where most organizations meet the internet, and where attackers find the most mistakes. The OWASP Top 10 is the industry's shared list of the riskiest ones.</p><p>Start with the injection visualizer: type into the box and watch your text become part of a SQL query. Then attack and fix all ten 2025 risks against a simulated shop with a request editor that works like Burp Suite's Repeater.</p>`,
hero:{t:'custom',render:viz,test:vizTest},
sections:[
{id:'how',title:'How a web request becomes an attack',nav:'Basics',cols:true,blocks:[
{t:'html',h:`<p>Every attack in this module follows one pattern: <b>the server trusts something the client controls.</b> The client controls everything in a request: the URL and its parameters, every header (including cookies), and the body. Browsers are only one way to send requests; tools like curl and Burp Suite send anything you type.</p><p>So the server must decide, on every request:</p><ol><li><b>Who is this?</b> (authentication, module 8)</li><li><b>May they do this, to this object?</b> (access control)</li><li><b>Is this input data, or could it become code?</b> (injection)</li><li><b>What if this step fails?</b> (error handling, logging)</li></ol>`},
{t:'html',h:`<h3>The two rules that prevent most bugs</h3><div class="callout"><b>Never build code from strings.</b> Use parameterized queries for SQL, safe APIs instead of shell commands, and context-aware output encoding for HTML (<a href="${CS('SQL_Injection_Prevention_Cheat_Sheet')}">SQL injection</a> and <a href="${CS('Cross_Site_Scripting_Prevention_Cheat_Sheet')}">XSS prevention</a> cheat sheets).</div><div class="callout"><b>Check permission on the server, for every object, every time.</b> Hiding a button is not access control (<a href="${CS('Authorization_Cheat_Sheet')}">Authorization cheat sheet</a>).</div><p>For a full checklist of what a secure app must do, OWASP publishes the Application Security Verification Standard, <a href="https://asvs.owasp.org/">ASVS 5.0</a> (2025).</p>`}
]},
{id:'top10',title:'The OWASP Top 10:2025',nav:'Top 10',blocks:[{t:'html',h:`<div class="tablebox"><table class="stack"><thead><tr><th>Rank</th><th>Risk</th><th>What it means</th><th>Change since 2021</th></tr></thead><tbody>${TOP.map(([n,s,name,what,chg])=>`<tr><td class="mono">A${String(n).padStart(2,'0')}</td><td><a href="${OW(n,s)}">${esc(name)}</a></td><td>${esc(what)}</td><td>${esc(chg)}</td></tr>`).join('')}</tbody></table></div><p class="src">Ranking and changes from the <a href="https://top10.owasp.org/2025/0x00_2025-Introduction/">OWASP Top 10:2025 introduction</a>. OWASP builds the list from vulnerability data contributed by testing firms and a community survey.</p>`}]},
{id:'lab',title:'Lab: attack and fix shop.test',nav:'Lab',lead:`<p>Pick a challenge, read the goal, edit the request and send it. When you have the flag, tick <b>Apply the fix on the server</b>, read the fixed code, and send your exploit again to watch it fail. Everything runs in this page; nothing is sent anywhere.</p>`,blocks:[
{t:'custom',panel:true,render:lab,test:labTest},
{t:'check',title:'Flags and findings',intro:'One answer per challenge.',qs:[
{q:'A01: flag from another customer\'s order',ph:'FLAG{...}',ans:['FLAG{idor-change-the-number}'],ok:'Correct. An insecure direct object reference (IDOR): the ID was guessable and ownership was never checked.',hint:'Try order 1042.'},
{q:'A02: flag from the exposed config file',ph:'FLAG{...}',ans:['FLAG{dotfiles-in-the-web-root}'],ok:'Correct. The same file leaked the database password and a session secret of "changeme".',hint:'GET /.env'},
{q:'A03: which package in the lockfile was malicious?',ph:'package name',mode:'ci',ans:['flatmap-stream'],ok:'Correct. In 2018 a new maintainer of event-stream added flatmap-stream 0.1.1, which targeted the Copay bitcoin wallet. Projects that depended on event-stream with a caret version range picked it up automatically.',hint:'Read the dependencies of event-stream 3.3.6.'},
{q:'A04: flag hidden in the "encrypted" data',ph:'FLAG{...}',ans:['FLAG{base64-is-not-encryption}'],ok:'Correct. Base64 has no key. The card number decodes to 4111111111111111, a standard test number.',hint:'Base64-decode backup_note_encrypted.'},
{q:'A05: flag from the secrets table',ph:'FLAG{...}',ans:['FLAG{union-select-reads-any-table}'],ok:'Correct. UNION SELECT let you read a table the query never mentioned. sqlite_master told you it existed.',hint:"/api/products?category=' UNION SELECT id, name, value FROM secrets--"},
{q:'A05: flag for running script on the search page',ph:'FLAG{...}',ans:['FLAG{reflected-xss-runs-in-your-origin}'],ok:'Correct. Reflected XSS: anyone who follows your crafted link runs your script as the site.',hint:'/search?q=<img src=x onerror=alert(1)>'},
{q:'A06: flag for the free order',ph:'FLAG{...}',ans:['FLAG{coupon-reuse-by-design}'],ok:'Correct. Each request was valid on its own; the design never limited reuse.',hint:'Send the coupon request three times.'},
{q:'A07: flag for the admin login',ph:'FLAG{...}',ans:['FLAG{no-lockout-no-limits}'],ok:'Correct. Different error messages revealed shopadmin; no lockout let you try passwords freely.',hint:'shopadmin, with a seasonal password.'},
{q:'A08: flag from the admin panel',ph:'FLAG{...}',ans:['FLAG{unsigned-cookie-trusted}'],ok:'Correct. Data from the client was trusted without an integrity check.',hint:'Base64 of {"user":"mia","role":"admin"} in the prefs cookie.'},
{q:'A09: with the vulnerable logger, does your failed login appear in the log? (yes or no)',mode:'ci',ans:['no'],ok:'Correct. Only successes were logged, so a brute-force attack is invisible. The fixed logger records failures and raises an alert after five.',hint:'Send a failed login, then GET /internal/logs.'},
{q:'A10: flag for the over-limit transfer',ph:'FLAG{...}',ans:['FLAG{fail-open-on-error}'],ok:'Correct. A string amount made the check throw, and the catch block let the transfer through.',hint:'Send "amount":"5000" as a string.'}
]}]},
{id:'defend',title:'Defenses that hold up',nav:'Defenses',blocks:[{t:'html',h:`<div class="grid3">
<div class="panel"><h3>Access control</h3><p>Deny by default. Enforce on the server, per object, using the session's identity, never IDs or roles sent by the client. Log denials. Test it: every endpoint, as every role.</p></div>
<div class="panel"><h3>Injection</h3><p>Parameterized queries or a safe ORM. Encode output for its context (HTML body, attribute, JavaScript, URL). Add a strict <a href="https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP">Content-Security-Policy</a> as a second layer.</p></div>
<div class="panel"><h3>Configuration</h3><p>Deploy build output only. Turn debug off. Serve security headers. Automate the hardening so every server matches (CIS Benchmarks, module 5).</p></div>
<div class="panel"><h3>Supply chain</h3><p>Commit lockfiles, pin versions, install with <code>npm ci</code>, check signatures and provenance, keep a software bill of materials, and watch advisories for what you ship (<a href="https://slsa.dev/">SLSA</a>).</p></div>
<div class="panel"><h3>Logic and errors</h3><p>Write the business rules down before coding (one coupon, never below zero). Validate types at the edge. When anything unexpected happens, fail closed and return a generic error.</p></div>
<div class="panel"><h3>Logging and alerting</h3><p>Log authentication results, access denials and input validation failures with who, what, when and where, and alert on patterns. Never log passwords or tokens (<a href="${CS('Logging_Cheat_Sheet')}">Logging cheat sheet</a>).</p></div></div>`}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Burp Suite',w:'The standard intercepting proxy for web testing. The lab above copies its Repeater and Decoder tabs.',h:'Your browser sends traffic through Burp on 127.0.0.1:8080. Proxy shows and pauses requests, Repeater lets you edit and resend one, Intruder sends many variations, and Decoder converts encodings.',c:['Proxy > Intercept: turn on, browse, edit, Forward','Right-click a request > Send to Repeater','Intruder: mark §1043§ in /api/orders/§1043§ and load numbers 1000 to 1100'],r:'Compare response length and status between variations: a different length on one ID often means you found someone else\'s data.',sec:'Manual testing of access control, injection and logic flaws, which scanners miss.',src:[['https://portswigger.net/burp/documentation','Burp Suite documentation'],['https://portswigger.net/web-security','PortSwigger Web Security Academy (free labs)']]},
{n:'ZAP',w:'A free, open-source web app scanner and proxy.',h:'It spiders a site to find pages, runs passive checks on all traffic (headers, cookies, leaks) and active attacks on parameters (injection, XSS). It also runs headless in CI pipelines.',c:['zap.sh -cmd -quickurl https://staging.shop.test -quickout report.html','docker run -t zaproxy/zap-stable zap-baseline.py -t https://staging.shop.test'],r:'Alerts are graded High, Medium, Low and Informational with a confidence level. Confirm each by hand before reporting it.',sec:'Automated baseline scans of your own apps on every build; a first pass before manual testing.',src:[['https://www.zaproxy.org/docs/','ZAP documentation']]},
{n:'sqlmap',w:'Automates finding and exploiting SQL injection.',h:'It sends crafted values to a parameter, infers from responses, errors and timing whether SQL is injectable, identifies the database, and can then list and dump tables.',c:["sqlmap -u 'https://staging.shop.test/api/products?category=Gifts' --batch","sqlmap -u '...?category=Gifts' --tables","sqlmap -r request.txt -p category --level 3"],r:'"Parameter \'category\' is vulnerable" plus the technique (boolean-based, error-based, UNION, time-based). --tables and --dump show what an attacker could read.',sec:'Confirm and measure injection in authorized tests. It is noisy and can change data: never point it at systems you do not own or have written permission to test.',src:[['https://github.com/sqlmapproject/sqlmap/wiki/Usage','sqlmap usage wiki']]},
{n:'ffuf',w:'A fast web fuzzer for finding hidden files, directories and parameters.',h:'It replaces the word FUZZ in a URL, header or body with each line of a word list and reports responses that differ, by status, size or word count.',c:['ffuf -u https://staging.shop.test/FUZZ -w common.txt','ffuf -u https://staging.shop.test/FUZZ -w common.txt -mc 200,403 -fs 0','ffuf -u https://staging.shop.test/api/orders/FUZZ -w ids.txt -H "Cookie: session=..."'],r:'Each hit shows status, size, words and lines. Filter out the "not found" size with -fs so only real files remain, such as /.env or /.git/config.',sec:'Discover forgotten files and endpoints (A02) and test object IDs at scale (A01).',src:[['https://github.com/ffuf/ffuf','ffuf on GitHub']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'Which fix actually prevents SQL injection?',o:['Removing quotes from input','A web application firewall','Parameterized queries','Hiding database errors'],a:2,e:'Binding input as data means it can never change the query\'s structure. The others are partial and bypassable.',s:CS('SQL_Injection_Prevention_Cheat_Sheet')},
{q:'You change /api/invoices/551 to 552 and see another company\'s invoice. Which category is this?',o:['A05 Injection','A01 Broken Access Control','A07 Authentication Failures','A04 Cryptographic Failures'],a:1,e:'You were authenticated correctly; the server failed to check you may access that object.',s:OW(1,'Broken_Access_Control')},
{q:'Where does server-side request forgery (SSRF) sit in the 2025 list?',o:['Its own category, A10','Merged into A01 Broken Access Control','Merged into A05 Injection','It was removed'],a:1,e:'The 2025 edition rolled SSRF into Broken Access Control.',s:'https://top10.owasp.org/2025/0x00_2025-Introduction/'},
{q:'Why is output encoding needed even if you validate input?',o:['It is faster','Data may come from many sources and be shown in different contexts','Browsers require it','It replaces HTTPS'],a:1,e:'Encode at the point of output, for that context. Validation alone misses data that arrives by other paths.',s:CS('Cross_Site_Scripting_Prevention_Cheat_Sheet')},
{q:'A login page says "No account with that username." What is the risk?',o:['None','User enumeration: attackers learn which accounts exist','SQL injection','Cross-site scripting'],a:1,e:'Give the same response for an unknown user and a wrong password, and rate-limit attempts.',s:CS('Authentication_Cheat_Sheet')},
{q:'An error handler catches an exception during a permission check and continues. What is this called?',o:['Failing closed','Failing open','Defense in depth','Graceful degradation'],a:1,e:'A10:2025 covers this. Unexpected errors in security checks must deny.',s:OW(10,'Mishandling_of_Exceptional_Conditions')},
{q:'What made the event-stream attack spread to so many projects?',o:['A bug in npm','A malicious new maintainer, and version ranges that accepted the new release automatically','A stolen password','A typo in the package name'],a:1,e:'Caret ranges and unpinned installs pulled the hijacked version into many builds without anyone choosing it.',s:'https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident'}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
['https://top10.owasp.org/2025/','OWASP Top 10:2025'],['https://top10.owasp.org/2025/0x00_2025-Introduction/','OWASP Top 10:2025','what changed'],...TOP.map(([n,s,name])=>[OW(n,s),`A${String(n).padStart(2,'0')}:2025`,name]),
['https://asvs.owasp.org/','OWASP ASVS'],[CS('SQL_Injection_Prevention_Cheat_Sheet'),'OWASP SQL Injection Prevention Cheat Sheet'],[CS('Cross_Site_Scripting_Prevention_Cheat_Sheet'),'OWASP XSS Prevention Cheat Sheet'],[CS('Authorization_Cheat_Sheet'),'OWASP Authorization Cheat Sheet'],[CS('Authentication_Cheat_Sheet'),'OWASP Authentication Cheat Sheet'],[CS('Logging_Cheat_Sheet'),'OWASP Logging Cheat Sheet'],
['https://www.sqlite.org/lang_select.html','SQLite','SELECT syntax the lab engine follows'],['https://www.sqlite.org/schematab.html','SQLite','the sqlite_master schema table'],['https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP','MDN','Content Security Policy'],
['https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident','npm blog','the event-stream incident'],['https://slsa.dev/','SLSA','supply-chain levels for software artifacts'],
[CWE(89),'CWE-89','SQL injection'],[CWE(79),'CWE-79','cross-site scripting'],[CWE(639),'CWE-639','authorization bypass through user-controlled key'],[CWE(636),'CWE-636','not failing securely'],
['https://portswigger.net/web-security','PortSwigger Web Security Academy'],['https://www.zaproxy.org/docs/','ZAP'],['https://github.com/sqlmapproject/sqlmap/wiki/Usage','sqlmap'],['https://github.com/ffuf/ffuf','ffuf']
]}]}
]});
}
