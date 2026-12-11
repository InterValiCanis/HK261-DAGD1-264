// GT v3 (notes/gt_v3_spec.md §2.1 R, §2.3): CHI dung khi DUNG GT (node -r <file>), KHONG co trong lab chay thu vien.
// (1) Moi lan express Router/Layer khop mot request: ghi {rid, url, method, layer route path | middleware name, status}
//     vao GT_OUT/req.jsonl (app log co dac quyen: duong dan khop route nao).
// (2) Theo yeu cau (file GT_OUT/dump.req xuat hien) hoac 30 s sau listen: duyet router stack moi app express -> routes.json.
'use strict';
const Module = require('module');
const fs = require('fs');
const path = require('path');
const OUT = process.env.GT_OUT || '/gtout';
try { fs.mkdirSync(OUT, { recursive: true }); } catch (e) {}
const apps = [];
const patched = new WeakSet();

function rel(file) { return file.replace(/\\/g, '/'); }

function patchLayer(Layer, kind) {
  if (!Layer || !Layer.prototype || patched.has(Layer.prototype)) return;
  patched.add(Layer.prototype);
  const orig = Layer.prototype.handle_request || Layer.prototype.handleRequest;
  const key = Layer.prototype.handle_request ? 'handle_request' : 'handleRequest';
  if (typeof orig !== 'function') return;
  Layer.prototype[key] = function (req, res, next) {
    try {
      if (req && req.app && apps.indexOf(req.app) < 0) apps.push(req.app);   // app thuc (ke ca app con mount)
      const rid = req.headers && req.headers['x-gt-rid'];
      if (rid) {
        const rec = { rid: String(rid), url: req.originalUrl || req.url, method: req.method, kind: kind,
          route: this.route ? String(this.route.path) : null, name: this.name || null, base: req.baseUrl || '',
          lpath: this.path !== undefined ? String(this.path) : null };
        if (!req.__gtHook) {
          req.__gtHook = true;
          // 'finish' khong phat khi client dong som (oracle chi doc toi BODY_CAP) -> ghi end MOT lan o finish hoac
          // close neu header da gui (status da do app quyet dinh); aborted danh dau body chua gui het
          const endRec = (ev) => {
            if (req.__gtEnd || (ev === 'close' && !res.headersSent)) return;
            req.__gtEnd = true;
            fs.appendFileSync(path.join(OUT, 'req.jsonl'), JSON.stringify({ rid: String(rid),
              url: req.originalUrl || req.url, end: true, status: res.statusCode, aborted: ev === 'close' }) + '\n');
          };
          res.on('finish', () => endRec('finish'));
          res.on('close', () => endRec('close'));
        }
        fs.appendFileSync(path.join(OUT, 'req.jsonl'), JSON.stringify(rec) + '\n');
      }
    } catch (e) {}
    return orig.apply(this, arguments);
  };
}

// regexp mount cua express 4 (path-to-regexp end:false) -> chuoi literal; khong phai literal -> null
function mountLiteral(re) {
  if (!re) return null;
  if (re === '/^\\/?(?=\\/|$)/i' || re === '/^\\/?$/i') return '';
  const m = /^\/\^(.*?)\\\/\?\(\?=\\\/\|\$\)\/i$/.exec(re);
  if (!m) return null;
  const lit = m[1].replace(/\\(.)/g, '$1');
  return /[()[\]*+?^$|{}]/.test(lit) ? null : lit;
}

function appPrefix(a) {
  let p = '', cur = a, n = 0;
  while (cur && cur.parent && n++ < 16) {
    const mp = Array.isArray(cur.mountpath) ? cur.mountpath[0] : cur.mountpath;
    if (typeof mp !== 'string') return null;
    p = (mp === '/' ? '' : mp) + p;
    cur = cur.parent;
  }
  return p;
}

function walk(stack, prefix, out, depth, appIdx) {
  for (const l of stack || []) {
    const re = l.regexp ? String(l.regexp) : null;
    if (l.route) {
      const rp = l.route.path;
      out.push({ app: appIdx, prefix: prefix, path: String(rp), methods: Object.keys(l.route.methods || {}),
        full: prefix === null || typeof rp !== 'string' ? null : prefix + rp,
        handlers: (l.route.stack || []).map(s => s.name || '<anon>'), regexp: re });
    } else if (l.handle && (l.handle.stack || (l.handle._router && l.handle._router.stack)) && depth < 12) {
      const lit = mountLiteral(re);
      const np = prefix === null || lit === null ? null : prefix + lit;
      out.push({ app: appIdx, prefix: prefix, mount: re, mount_full: np, name: l.name || '<anon>', router: true });
      walk(l.handle.stack || l.handle._router.stack, np, out, depth + 1, appIdx);
    } else if (l.__gtApp && depth < 12) {          // app con mount qua app.use/router.use (danh dau luc mount)
      const lit = mountLiteral(re);
      const np = prefix === null || lit === null ? null : prefix + lit;
      const sub = l.__gtApp._router || l.__gtApp.router;
      out.push({ app: appIdx, prefix: prefix, mount: re, mount_full: np, name: 'mounted_app', subapp: true });
      seenApps.add(l.__gtApp);
      walk(sub && sub.stack, np, out, depth + 1, appIdx);
    } else {
      const lit = mountLiteral(re);
      out.push({ app: appIdx, prefix: prefix, middleware: l.name || '<anon>', regexp: re,
        mount_full: prefix === null || lit === null ? null : prefix + lit });
    }
  }
}

let seenApps = new Set();
function dump(tag) {
  const out = [];
  seenApps = new Set();
  // chi duyet app GOC (khong la app con cua app/router nao) -> moi route mot lan, tien to day du
  // (khong duyet app goc voi tien to '' - mount lazy/vhost an trong closure se cho tien to SAI; chi dung router da chay)
  const orphan = apps.filter(a => a.__gtChild && !seenApps.has(a)).length;
  // moi router da chay: duyet lai voi baseUrl quan sat (bo sung tien to cho mount lazy/vhost; Python khu trung)
  let ri = 0;
  routers.forEach((bases, r) => {
    ri++;
    bases.forEach(b => walk(r.stack, b, out, 0, 'r' + ri + (bases.size > 1 ? '*' : '')));
  });
  fs.writeFileSync(path.join(OUT, 'routes.json.tmp'), JSON.stringify({ tag: tag, apps: apps.length, orphan_subapps: orphan, layers: out }));
  fs.renameSync(path.join(OUT, 'routes.json.tmp'), path.join(OUT, 'routes.json'));
}

function isApp(f) { return typeof f === 'function' && typeof f.handle === 'function' && typeof f.set === 'function'; }
function patchUse(proto, stackOf) {
  if (!proto || typeof proto.use !== 'function' || proto.use.__gt) return;
  const orig = proto.use;
  const wrapped = function () {
    const subs = [].concat.apply([], Array.from(arguments)).filter(isApp);
    let before = 0;
    try { const r = stackOf(this); before = r && r.stack ? r.stack.length : 0; } catch (e) {}
    const ret = orig.apply(this, arguments);
    if (subs.length) {
      try {
        const st = stackOf(this).stack;
        st.slice(before).forEach((l, i) => { l.__gtApp = subs[Math.min(i, subs.length - 1)]; });
        subs.forEach(a => { a.__gtChild = true; if (apps.indexOf(a) < 0) apps.push(a); });
        if (isApp(this) && apps.indexOf(this) < 0) apps.push(this);
      } catch (e) {}
    }
    return ret;
  };
  wrapped.__gt = true;
  proto.use = wrapped;
}

// router da chay -> tap req.baseUrl luc vao (= duong dan mount day du, ke ca mount lazy / vhost)
const routers = new Map();
function patchHandle(proto) {
  if (!proto || typeof proto.handle !== 'function' || proto.handle.__gt) return;
  const orig = proto.handle;
  const wrapped = function (req) {
    try {
      let set = routers.get(this);
      if (!set) { set = new Set(); routers.set(this, set); }
      if (set.size < 8) set.add(req.baseUrl || '');
    } catch (e) {}
    return orig.apply(this, arguments);
  };
  wrapped.__gt = true;
  proto.handle = wrapped;
}

const load = Module._load;
Module._load = function (request, parent, isMain) {
  const m = load.apply(this, arguments);
  try {
    const file = rel(Module._resolveFilename(request, parent, isMain));
    if (/\/(express|router)\/lib\/(router\/)?layer\.js$/.test(file)) patchLayer(m, file.indexOf('/express/') >= 0 ? 'express' : 'router');
    if (/\/express\/(index|lib\/express)\.js$/.test(file) && typeof m === 'function' && m.application && !m.__gtUse) {
      m.__gtUse = true;
      patchUse(m.application, a => a._router || a.router);
      try { patchUse(Object.getPrototypeOf(m.Router()), r => r); } catch (e) {}
      try { patchHandle(Object.getPrototypeOf(m.Router())); } catch (e) {}
    }
    if (/\/express\/(index|lib\/express)\.js$/.test(file) && typeof m === 'function' && !m.__gtWrapped) {
      const wrapped = function () { const a = m.apply(this, arguments); apps.push(a); return a; };
      Object.assign(wrapped, m); wrapped.__gtWrapped = true;
      return wrapped;
    }
  } catch (e) {}
  return m;
};

// yeu cau dump = mtime cua GT_OUT/dump.req moi hon lan dump truoc (khong xoa file: co the thuoc user khac)
let lastReq = 0;
if (!process.env.GT_NO_WATCH) setInterval(() => {
  try {
    const t = fs.statSync(path.join(OUT, 'dump.req')).mtimeMs;
    if (t > lastReq) { lastReq = t; dump('request'); }
  } catch (e) {}
}, 500).unref();
