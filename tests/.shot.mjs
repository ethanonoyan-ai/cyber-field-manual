import http from 'node:http';import fs from 'node:fs';import path from 'node:path';import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);const {chromium}=require('/opt/node-tools/node_modules/playwright');
const root=process.cwd();
const srv=http.createServer((q,r)=>{let p=path.join(root,decodeURIComponent(new URL(q.url,'http://x').pathname));if(fs.existsSync(p)&&fs.statSync(p).isDirectory())p+='/index.html';if(!fs.existsSync(p)){r.writeHead(404);return r.end()}r.writeHead(200,{'content-type':p.endsWith('.js')?'text/javascript':p.endsWith('.css')?'text/css':'text/html'});fs.createReadStream(p).pipe(r)});
await new Promise(r=>srv.listen(0,'127.0.0.1',r));
const [,,mod,w,...ids]=process.argv;
const b=await chromium.launch();const pg=await b.newPage({viewport:{width:+w,height:900}});
await pg.route(/githubusercontent|nvd|fonts/,r=>r.abort());
await pg.goto(`http://127.0.0.1:${srv.address().port}/#m${mod}`);await pg.waitForTimeout(1200);
if(process.env.PRE)await pg.evaluate(process.env.PRE);await pg.waitForTimeout(1500);
for(const id of ids){if(id==='top')await pg.evaluate(()=>scrollTo(0,0));else await pg.evaluate(i=>document.getElementById(i).scrollIntoView(),id);await pg.waitForTimeout(300);await pg.screenshot({path:`/tmp/shot-${mod}-${w}-${id}.png`})}
await b.close();srv.close();
