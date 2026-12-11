// Automated checks for every built module.
// Run: NODE_PATH=/opt/node-tools/node_modules node tests/run.mjs [moduleNumbers...]
// Serves the site locally, stubs the live feeds, then for each module:
// loads it, runs the page's own self-tests (terminal commands, answer checks,
// quizzes, packet checksums, custom widgets), fails on any console error,
// and checks that nothing overflows a 390px phone screen.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PW || '/opt/node-tools/node_modules/playwright');

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json' };
const server = http.createServer((req, res) => {
  const p = path.join(root, decodeURIComponent(new URL(req.url, 'http://x').pathname));
  if (!p.startsWith(root)) { res.writeHead(403); return res.end(); }
  const f = fs.existsSync(p) && fs.statSync(p).isDirectory() ? path.join(p, 'index.html') : p;
  if (!fs.existsSync(f)) { res.writeHead(404); return res.end('nf'); }
  res.writeHead(200, { 'content-type': types[path.extname(f)] || 'application/octet-stream' });
  fs.createReadStream(f).pipe(res);
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}/`;

const fx = {
  kev: { catalogVersion: '2026.12.10', count: 3, vulnerabilities: [
    { cveID: 'CVE-2026-0001', vendorProject: 'Acme', product: 'Router', vulnerabilityName: 'Acme Router <b>Injection</b>', dateAdded: '2026-12-01', knownRansomwareCampaignUse: 'Known' },
    { cveID: 'CVE-2026-0002', vendorProject: 'Acme', product: 'VPN', vulnerabilityName: 'Acme VPN Bypass', dateAdded: '2026-12-09', knownRansomwareCampaignUse: 'Unknown' }] },
  nvd: { totalResults: 1, vulnerabilities: [{ cve: { id: 'CVE-2026-0003', published: '2026-12-08T10:00:00', descriptions: [{ lang: 'en', value: 'Test <script>x</script>' }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.1 } }, { cvssData: { baseScore: 9.8 } }] } } }] },
  att: { collections: [{ name: 'Enterprise ATT&CK', versions: [{ version: '20.1', modified: '2026-11-05T15:11:27Z' }] }] }
};

const only = process.argv.slice(2).map(Number).filter(Boolean);
const browser = await chromium.launch({ executablePath: process.env.CHROME || undefined });
let failures = 0;
const report = (name, list) => { if (list.length) { failures += list.length; console.log(`FAIL ${name}`); list.forEach(x => console.log('   - ' + x)); } else console.log(`ok   ${name}`); };

async function newPage(width, feedsFail) {
  const ctx = await browser.newContext({ viewport: { width, height: 900 } });
  const page = await ctx.newPage();
  const errs = [];
  page.on('pageerror', e => errs.push('uncaught: ' + e.message));
  page.on('console', m => { if (m.type() === 'error' && !/fonts\.(googleapis|gstatic)/.test(m.text()) && !(feedsFail && /Failed to load resource/.test(m.text()))) errs.push('console: ' + m.text()); });
  await page.route(/fonts\.(googleapis|gstatic)\.com/, r => r.fulfill({ status: 200, body: '' }));
  await page.route(/raw\.githubusercontent\.com\/cisagov/, r => feedsFail ? r.abort() : r.fulfill({ json: fx.kev }));
  await page.route(/services\.nvd\.nist\.gov/, r => feedsFail ? r.fulfill({ status: 503, body: '' }) : r.fulfill({ json: fx.nvd }));
  await page.route(/raw\.githubusercontent\.com\/mitre-attack/, r => feedsFail ? r.abort() : r.fulfill({ json: fx.att }));
  return { page, errs, ctx };
}
const overflow = page => page.evaluate(() => document.documentElement.scrollWidth - innerWidth);

// home + live feeds
{
  const { page, errs, ctx } = await newPage(1200);
  await page.goto(base + '#home');
  await page.waitForSelector('.k .item');
  await page.waitForSelector('.n .item');
  await page.waitForSelector('.a .big');
  const f = [...errs];
  const kev = await page.$$eval('.k .item a', a => a.map(x => x.textContent));
  if (kev[0] !== 'CVE-2026-0002') f.push('KEV not sorted newest first: ' + kev.join(','));
  if (await page.$('.k .item b')) f.push('KEV name was rendered as HTML (escaping broken)');
  if (!(await page.textContent('.n .tag')).includes('9.8')) f.push('NVD should show the highest CVSS score');
  if (await page.$('.n script')) f.push('NVD description was rendered as HTML');
  if ((await page.textContent('.a .big')) !== 'v20.1') f.push('ATT&CK version wrong');
  if (!(await page.isHidden('.live-hint'))) f.push('blocked-feed hint shown although feeds loaded');
  const links = await page.$$eval('.map a', a => a.map(x => x.getAttribute('href')));
  if (links.length < 1) f.push('course map has no module links');
  report('home and live feeds', f);
  await ctx.close();
}
{
  const { page, errs, ctx } = await newPage(1200, true);
  await page.goto(base + '#home');
  await page.waitForSelector('.k-st.bad'); await page.waitForSelector('.n-st.bad'); await page.waitForSelector('.a-st.bad');
  const f = [...errs];
  if (await page.isHidden('.live-hint')) f.push('blocked-feed hint not shown when feeds fail');
  report('live feeds when offline', f);
  await ctx.close();
}

const built = await (async () => { const { page, ctx } = await newPage(1200); await page.goto(base); await page.waitForFunction(() => window.CFM); const b = await page.evaluate(() => [...CFM.BUILT]); await ctx.close(); return b; })();
for (const n of built.filter(n => !only.length || only.includes(n))) {
  for (const width of [1200, 390]) {
    const { page, errs, ctx } = await newPage(width);
    await page.goto(base + '#m' + n);
    await page.waitForSelector('.secnav', { timeout: 10000 }).catch(() => errs.push('module did not render'));
    await page.waitForTimeout(300);
    const f = [...errs];
    if (width === 1200) {
      const self = await page.evaluate(() => CFM.selftest());
      f.push(...self);
      const bad = await page.$$eval('#main a[href]', a => a.map(x => x.getAttribute('href')).filter(h => !/^(https:\/\/|#)/.test(h)));
      if (bad.length) f.push('links that are not https or in-page: ' + bad.slice(0, 5).join(', '));
      const nsrc = await page.$$eval('.srcs li', l => l.length);
      if (nsrc < 4) f.push('fewer than 4 sources listed');
      for (const id of await page.$$eval('.secnav [data-go]', b => b.map(x => x.dataset.go))) if (!(await page.$('#s-' + id))) f.push('section nav points nowhere: ' + id);
    } else {
      const ov = await overflow(page);
      if (ov > 1) f.push(`page is ${ov}px wider than a 390px phone`);
      const wide = await page.evaluate(() => [...document.querySelectorAll('#main *')].filter(e => { const r = e.getBoundingClientRect(); return r.right > innerWidth + 1 && !e.closest('.tablebox,.scroll,pre,.term,.hex,.detail,.out'); }).slice(0, 3).map(e => e.tagName + '.' + e.className));
      if (wide.length) f.push('elements past the screen edge: ' + wide.join(', '));
      const spill = await page.evaluate(() => [...document.querySelectorAll('#main *')].filter(e => { const cs = getComputedStyle(e); return cs.display !== 'inline' && e.scrollWidth > e.clientWidth + 1 && cs.overflowX === 'visible' && !e.closest('svg'); }).slice(0, 3).map(e => e.tagName + '.' + e.className + ' ' + e.scrollWidth + '/' + e.clientWidth));
      if (spill.length) f.push('content spilling out of its box: ' + spill.join(', '));
    }
    report(`module ${n} at ${width}px`, f);
    await ctx.close();
  }
}
// module 6: run each Python solution with real CPython and compare to the expected output
if (built.includes(6) && (!only.length || only.includes(6))) {
  const { execFileSync } = await import('node:child_process');
  const { page, ctx } = await newPage(1200);
  await page.goto(base + '#m6'); await page.waitForSelector('.secnav');
  const D = await page.evaluate(() => CFM.m6);
  const f = [];
  for (const e of D.ex) {
    const run = code => { try { return execFileSync('python3', ['-I', '-c', D.prelude + '\n' + code], { encoding: 'utf8' }).trim(); } catch (err) { return 'ERROR ' + err.stderr; } };
    const got = run(e.solution);
    if (got !== e.expected) f.push(`python "${e.id}": solution printed ${JSON.stringify(got)}, expected ${JSON.stringify(e.expected)}`);
    if (run(e.starter).startsWith('ERROR')) f.push(`python "${e.id}": starter code crashes`);
  }
  report('module 6 Python solutions (real CPython)', f);
  await ctx.close();
}
await browser.close(); server.close();
console.log(failures ? `\n${failures} problem(s) found` : '\nAll checks passed');
process.exit(failures ? 1 : 0);
