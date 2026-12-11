// GT v3: chay TRONG container ung dung (node, khong preload): kich dump routes.json; goi GET noi bo (127.0.0.1) toi
// moi duong dan mount literal chua goi (lam nap router lazy / app con) roi dump lai, toi khi khong con mount moi.
// Dung: node express_probe.js <port> <host> [out=/gtout]   -> in JSON {rounds, mounts_requested, layers}
'use strict';
const fs = require('fs'), http = require('http'), path = require('path');
const [port, host, out = '/gtout'] = process.argv.slice(2);
const sleep = ms => new Promise(r => setTimeout(r, ms));
function get(p) {
  return new Promise(res => {
    const rq = http.get({ host: '127.0.0.1', port: +port, path: p, headers: { host, 'x-gt-rid': 'mount' } }, r => {
      r.resume(); r.on('end', () => res(r.statusCode)); });
    rq.on('error', () => res(null)); rq.setTimeout(15000, () => { rq.destroy(); res(null); });
  });
}
async function dump() {
  const f = path.join(out, 'routes.json');
  const t0 = fs.existsSync(f) ? fs.statSync(f).mtimeMs : 0;
  fs.writeFileSync(path.join(out, 'dump.req'), String(Date.now()));
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    if (fs.existsSync(f) && fs.statSync(f).mtimeMs > t0) return JSON.parse(fs.readFileSync(f, 'utf8'));
  }
  throw new Error('dump timeout');
}
(async () => {
  const asked = new Set(['/']);
  await get('/');
  let j, rounds = 0;
  for (; rounds < 8; rounds++) {
    j = await dump();
    const mounts = [...new Set(j.layers.map(l => l.mount_full).filter(m => typeof m === 'string' && m && !asked.has(m)))].sort();
    if (!mounts.length) break;
    for (const m of mounts) { asked.add(m); await get(m.endsWith('/') ? m : m + '/'); }
  }
  console.log(JSON.stringify({ rounds, mounts_requested: [...asked].sort(), layers: j.layers.length }));
})().catch(e => { console.error(String(e)); process.exit(2); });
