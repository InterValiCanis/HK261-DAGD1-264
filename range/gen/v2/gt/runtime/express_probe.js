// GT v3: chay TRONG container ung dung (node, khong preload): kich dump routes.json; goi GET noi bo (127.0.0.1) toi
// moi duong dan mount literal chua goi (lam nap router lazy / app con) roi dump lai, toi khi khong con mount moi.
// Dung: node express_probe.js <port> <host> [out=/gtout]   -> in JSON {rounds, mounts_requested, layers}
'use strict';
const fs = require('fs'), http = require('http'), path = require('path');
const [port, host, out = '/gtout'] = process.argv.slice(2);
const sleep = ms => new Promise(r => setTimeout(r, ms));
function get(p) {
  // resolve MOT lan o bat ky su kien ket thuc nao (end / close / aborted / error): response bi dong khong 'end'
  // (vd mount stream cua Juice) truoc day lam promise treo -> vong su kien rong -> node thoat 0 khong in gi
  return new Promise(res => {
    let done = false;
    const fin = v => { if (!done) { done = true; res(v); } };
    const rq = http.get({ host: '127.0.0.1', port: +port, path: p, headers: { host, 'x-gt-rid': 'mount' } }, r => {
      r.on('end', () => fin(r.statusCode)); r.on('close', () => fin(r.statusCode)); r.on('aborted', () => fin(r.statusCode));
      r.on('error', () => fin(r.statusCode)); r.resume(); });
    rq.on('error', () => fin(null)); rq.on('close', () => fin(null));
    rq.setTimeout(15000, () => { rq.destroy(); fin(null); });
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
process.on('exit', c => process.stderr.write('probe exit ' + c + '\n'));
(async () => {
  const asked = new Set(['/']);
  await get('/');
  let j, rounds = 0;
  for (; rounds < 8; rounds++) {
    j = await dump();
    const mounts = [...new Set(j.layers.map(l => l.mount_full).filter(m => typeof m === 'string' && m && !asked.has(m)))].sort();
    process.stderr.write('round ' + rounds + ' layers ' + j.layers.length + ' new mounts ' + mounts.length + '\n');
    if (!mounts.length) break;
    for (const m of mounts) { asked.add(m); await get(m.endsWith('/') ? m : m + '/'); }
  }
  const res = JSON.stringify({ rounds, mounts_requested: [...asked].sort(), layers: j.layers.length });
  fs.writeFileSync(path.join(out, 'probe.json'), res);
  console.log(res);
})().catch(e => { console.error(String(e)); process.exit(2); });
