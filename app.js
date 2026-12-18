'use strict';
/* 口播看稿（手机 / 平板版）· 运营台 · 实战派｜Mark商务英语
   排期和文案由 Mac 上的口播工作台加密后放在这里（data.bin），用看稿密码在手机上解开；密码不出手机。
   点「开录」记下哪条、几点，加密后写回 GitHub（marks 分支），Mac 拉回去，插线拉视频时按这个时间归题。 */

// ---------- 小工具 ----------
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pad = n => String(n).padStart(2, '0');
const ymd = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const parseD = s => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); };
const addDays = (s, n) => { const d = parseD(s); d.setDate(d.getDate() + n); return ymd(d); };
const today = () => ymd(new Date());
const WD = ['日', '一', '二', '三', '四', '五', '六'];
const md2 = s => { const d = parseD(s); return `${d.getMonth() + 1}/${d.getDate()}`; };
const wd = s => WD[parseD(s).getDay()];
const hm = t => { const d = new Date(t * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
const dayOf = t => ymd(new Date(t * 1000));
const fmtSec = s => { s = Math.max(0, Math.round(s)); return `${Math.floor(s / 60)}:${pad(s % 60)}`; };
const nowSec = () => Date.now() / 1000;
const LS = {
  get(k, d) { try { const v = localStorage.getItem('kb.' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem('kb.' + k, JSON.stringify(v)); } catch (e) { } },
  del(k) { try { localStorage.removeItem('kb.' + k); } catch (e) { } },
};
function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = 'toast ' + kind; el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => el.remove(), kind === 'err' ? 6000 : 3000);
}
const isIPad = () => /iPad/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const devName = () => LS.get('dev', '') || (isIPad() ? 'iPad' : /iPhone/.test(navigator.userAgent) ? 'iPhone' : '手机');
const standalone = () => window.navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;

// ---------- 本机存储（IndexedDB；用不了就退回 localStorage） ----------
const KV = {
  db: null,
  open() {
    if (!this.db) this.db = new Promise((res, rej) => {
      try {
        const r = indexedDB.open('koubo-kangao', 1);
        r.onupgradeneeded = () => r.result.createObjectStore('kv');
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
      } catch (e) { rej(e); }
    });
    return this.db;
  },
  async get(k) {
    try {
      const db = await this.open();
      return await new Promise(res => { const r = db.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => res(r.result); r.onerror = () => res(undefined); });
    } catch (e) { return LS.get('kv.' + k, undefined); }
  },
  async set(k, v) {
    try {
      const db = await this.open();
      await new Promise((res, rej) => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = res; t.onerror = () => rej(t.error); });
    } catch (e) { LS.set('kv.' + k, v); }
  },
  async del(k) {
    try {
      const db = await this.open();
      await new Promise(res => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = res; t.onerror = res; });
    } catch (e) { }
    LS.del('kv.' + k);
  },
};

// ---------- 加解密（和 Mac 上工作台的一样：PBKDF2-SHA256 → AES-256-CBC + HMAC-SHA256） ----------
const TE = new TextEncoder(), TD = new TextDecoder();
const B64 = {
  enc(buf) { const a = new Uint8Array(buf); let s = ''; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); },
  dec(s) { const b = atob(s); const a = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; },
};
const cat = (a, b) => { const c = new Uint8Array(a.length + b.length); c.set(a); c.set(b, a.length); return c; };
async function deriveRaw(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', TE.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: B64.dec(salt), iterations: iter }, base, 512);
  return { salt, raw: B64.enc(bits) };
}
async function importKeys(k) {
  const raw = B64.dec(k.raw);
  return {
    salt: k.salt,
    enc: await crypto.subtle.importKey('raw', raw.slice(0, 32), { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']),
    mac: await crypto.subtle.importKey('raw', raw.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
  };
}
async function openEnv(env, K) {
  if (!env || env.v !== 1) throw new Error('格式不对');
  const iv = B64.dec(env.iv), ct = B64.dec(env.ct), tag = B64.dec(env.mac);
  if (!(await crypto.subtle.verify('HMAC', K.mac, tag, cat(iv, ct)))) throw new Error('密码不对');
  let pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, K.enc, ct));
  if (env.gz) pt = new Uint8Array(await new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
  return JSON.parse(TD.decode(pt));
}
async function seal(obj, K) {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, K.enc, TE.encode(JSON.stringify(obj))));
  const tag = await crypto.subtle.sign('HMAC', K.mac, cat(iv, ct));
  return { v: 1, alg: 'A256CBC-HS256', salt: K.salt, gz: 0, iv: B64.enc(iv), ct: B64.enc(ct), mac: B64.enc(tag) };
}

// ---------- 全局状态 ----------
const A = { K: null, keyRec: null, env: null, data: null, via: '', fetchedAt: 0, offline: false, events: [], pushing: false, pushErr: '', needPw: false, saltChanged: false };
const M = { topics: [], byId: {}, days: {}, subs: [], scripts: {}, files: {}, state: { topics: {} }, cfg: {} };

// ---------- 取数据 ----------
async function fetchEnv() {
  const gh = A.data && A.data.gh;
  if (gh && gh.token && gh.repo) {  // 有 GitHub 密钥：直接读仓库里最新的一份（不用等 GitHub Pages 重新发布）
    try {
      const r = await fetch(`https://api.github.com/repos/${gh.repo}/contents/data.bin?ref=main`, {
        headers: { Authorization: 'Bearer ' + gh.token, Accept: 'application/vnd.github.raw+json' }, cache: 'no-store' });
      if (r.ok) return { env: await r.json(), via: 'GitHub' };
    } catch (e) { }
  }
  const r = await fetch('data.bin?t=' + Date.now(), { cache: 'no-store' });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return { env: await r.json(), via: '网页' };
}

async function refresh(quiet) {
  let got = null;
  try { got = await fetchEnv(); A.offline = navigator.onLine === false; } catch (e) { A.offline = true; }
  if (got) {
    A.env = got.env;
    if (A.K && got.env.salt !== A.K.salt) {  // 电脑上换了看稿密码
      A.saltChanged = true; A.needPw = true;
    } else if (A.K) {
      try {
        const d = await openEnv(got.env, A.K);
        if (!A.data || d.gen !== A.data.gen) { A.data = d; build(); }
        A.via = got.via; A.fetchedAt = Date.now();
        await KV.set('env', got.env);
      } catch (e) { A.needPw = true; }
    } else A.needPw = true;
  }
  pushEvents();
  if (!quiet || A.needPw) render();
  else renderTop();
}

const APP_V = '12-19a';   // 和 sw.js 的 V 一起改，页面上显示，方便看手机是不是新版
async function boot() {
  if ('serviceWorker' in navigator) {
    // 新版装好接手时自动刷新一次（在边看边录页、正在滚稿就不刷，下次打开再换）
    const had = !!navigator.serviceWorker.controller; let reloading = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (!had || reloading || route.name === 'cam' || camRecording() || (PR.p && PR.p.playing)) return;
      reloading = true; location.reload();
    });
    navigator.serviceWorker.register('sw.js').then(r => r && r.update && r.update()).catch(() => { });
  }
  try { navigator.storage && navigator.storage.persist && navigator.storage.persist(); } catch (e) { }
  A.events = (await KV.get('events')) || [];
  A.keyRec = await KV.get('keys');
  if (A.keyRec) { try { A.K = await importKeys(A.keyRec); } catch (e) { A.K = null; } }
  const cached = await KV.get('env');
  if (A.K && cached) {
    try { A.data = await openEnv(cached, A.K); A.env = cached; A.via = '本机存的'; build(); } catch (e) { }
  }
  if (!A.data && !A.K) A.needPw = true;
  render();
  refresh(true);
  setInterval(() => { if (document.visibilityState === 'visible') refresh(true); }, 5 * 60 * 1000);
  setInterval(() => pushEvents(), 60 * 1000);
  window.addEventListener('online', () => refresh(true));
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible') return;
    if (route.name === 'p' || route.name === 'cam') wake(true);
    if (A.pend && route.name !== 'pip') showPend();
    if (Date.now() - A.fetchedAt > 60 * 1000) refresh(true);
    pushEvents();
  });
}

// ---------- 排期（和 Mac 上工作台同一套算法） ----------
function withAdded(base) {
  const add = (M.cfg.platforms_add || []).filter(p => !base.includes(p));
  if (!add.length || !base.includes('抖音')) return base;
  const i = base.indexOf('抖音') + 1;
  return [...base.slice(0, i), ...add, ...base.slice(i)];
}
function build() {
  const d = A.data || {};
  M.scripts = d.scripts || {}; M.files = d.files || {}; M.state = d.state || { topics: {} }; M.cfg = d.cfg || {};
  M.topics = (d.topics || []).map(t => ({ ...t }));
  M.byId = {}; M.subs = []; M.days = {};
  M.topics.forEach(t => {
    M.byId[t.id] = t;
    const o = (M.state.topics || {})[t.id];
    t.eff = o && o.date !== undefined ? o.date : (t.date || '');
    const m = M.scripts[t.id] && M.scripts[t.id].meta;
    if (m && m.title && m.title !== t.title) { t.planTitle = t.title; t.title = m.title; }
    if (m && m.cover && m.cover !== t.cover) { t.planCover = t.cover; t.cover = m.cover; }
  });
  const mk = date => (M.days[date] = M.days[date] || { date, node: null, sub: null, mains: [] });
  const baseMain = {};
  (d.days || []).forEach(x => { const y = mk(x.date); y.node = x.node; if (x.main) baseMain[x.date] = x.main; });
  (d.days || []).forEach(x => {
    if (!x.sub) return;
    const id = 'F' + x.date.slice(5).replace('-', '');
    const ref = M.byId[baseMain[x.subRef]];
    const title = ref && ref.planCover ? x.sub.replace(ref.planCover, ref.cover) : x.sub;
    const sub = { id, kind: 'sub', date: x.date, eff: x.date, title, refId: baseMain[x.subRef] || null,
      cover: '跟读版_' + title.replace(/^跟读版｜/, '').replace(/（.*$/, '').trim(), platforms: x.platforms, cat: '跟读版副条' };
    M.subs.push(sub); M.days[x.date].sub = sub; M.byId[id] = sub;
  });
  M.topics.forEach(t => { if (t.eff) mk(t.eff).mains.push(t); });
}
const ov = id => (M.state.topics || {})[id] || {};
const fi = t => M.files[t.id] || { raw: 0, final: 0, cleaned: false };
const isRec = t => ov(t.id).rec ?? (fi(t).raw > 0 || !!fi(t).cleaned);
const isEdit = t => ov(t.id).edit ?? (fi(t).final > 0);
const platsOf = t => withAdded(t.platforms && t.platforms.length ? t.platforms : M.cfg.platforms || []);
const isPub = t => { const ps = platsOf(t); const p = ov(t.id).pub || {}; return ps.length > 0 && ps.every(x => p[x]); };
function hasScript(t) {
  if (t.kind === 'sub') { const r = M.byId[t.refId]; return !!(r && (((M.scripts[r.id] || {}).key_lines || []).length || (r.english || []).length)); }
  return !!M.scripts[t.id];
}
const coverOf = t => (t.cover || t.title || t.id).replace(/^跟读版_/, '跟读·');
const allItems = () => M.topics.concat(M.subs);

// ---------- 开录记录 ----------
function marksAll() {
  const m = {};
  const mac = (A.data && A.data.marks) || {};
  Object.entries(mac).forEach(([mk, x]) => { if (x && x.t0) m[mk] = { mk, id: x.id, label: x.label || '', t0: x.t0, t1: x.t1 || null, how: x.how || 'cam', dev: x.dev || '', void: !!x.void, up: 1, n: x.n || 0, mac: true }; });
  const seen = new Set((A.data && A.data.seen) || []);
  for (const e of A.events) {
    if (seen.has(e.ts + '-' + e.r)) continue; // 电脑已经收过这条，以电脑上的为准
    if (e.ev === 'start') m[e.mk] = Object.assign(m[e.mk] || { n: 0 }, { mk: e.mk, id: e.id, label: e.label, t0: e.t, how: e.how, dev: e.dev, up: e.up ? 1 : 0 });
    else if (m[e.mk]) {
      if (e.ev === 'end') m[e.mk].t1 = e.t;
      if (e.ev === 'void') m[e.mk].void = true;
      if (e.ev === 'fix') { m[e.mk].id = e.id; m[e.mk].label = e.label; }
      if (!e.up) m[e.mk].up = 0;
    }
  }
  return Object.values(m).sort((a, b) => b.t0 - a.t0);
}
const marksOf = t => marksAll().filter(x => x.id === t.id && !x.void);
const phoneRec = t => marksOf(t).length > 0;
const pendCount = () => A.events.filter(e => !e.up).length;

async function saveEvents() { await KV.set('events', A.events); updatePendBadge(); }
async function addEvent(ev) {
  ev.ts = Date.now(); ev.r = Math.random().toString(36).slice(2, 8); ev.up = 0;
  A.events.push(ev);
  if (A.events.length > 3000) A.events = A.events.slice(-3000);
  await saveEvents();
  pushEvents();
}
function newMk() { return `${devName().replace(/[^A-Za-z0-9]/g, '') || 'dev'}-${Date.now()}`; }
async function startMark(t, how) {
  const mk = newMk(), t0 = nowSec();
  await addEvent({ ev: 'start', mk, id: t.id, label: coverOf(t), t: t0, dev: devName(), how });
  return { mk, id: t.id, t0, how };
}
const endMark = mk => addEvent({ ev: 'end', mk, t: nowSec() });
const voidMark = mk => addEvent({ ev: 'void', mk, t: nowSec() });
const fixMark = (mk, t) => addEvent({ ev: 'fix', mk, id: t.id, label: coverOf(t), t: nowSec() });

async function pushEvents() {
  const gh = A.data && A.data.gh;
  if (!gh || !gh.token || !gh.repo || !A.K || A.pushing) { updatePendBadge(); return; }
  if (!A.events.some(e => !e.up)) { A.pushErr = ''; updatePendBadge(); return; }
  A.pushing = true;
  try {
    for (const e of A.events) {
      if (e.up) continue;
      const env = await seal({ ev: e.ev, mk: e.mk, id: e.id, label: e.label, t: e.t, dev: e.dev, how: e.how }, A.K);
      const r = await fetch(`https://api.github.com/repos/${gh.repo}/contents/m/${e.ts}-${e.r}.json`, {
        method: 'PUT', headers: { Authorization: 'Bearer ' + gh.token, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: 'm', branch: 'marks', content: B64.enc(TE.encode(JSON.stringify(env))) }) });
      if (r.ok || r.status === 422) { e.up = Date.now(); A.pushErr = ''; await saveEvents(); }
      else { A.pushErr = r.status === 401 ? 'GitHub 密钥失效了：在电脑的「手机看稿」里重新贴一个' : r.status === 404 ? '仓库里还没有 marks 分支，或者密钥没选这个仓库' : 'GitHub 返回 ' + r.status; break; }
    }
  } catch (err) { A.pushErr = '现在没网，有网了自动传'; }
  finally { A.pushing = false; updatePendBadge(); if (route.name === 'log') render(); }
}
function updatePendBadge() {
  const gh = A.data && A.data.gh;
  const n = gh && gh.token ? pendCount() : 0, b = $('#tab-pend');  // 电脑那边没开「传回电脑」就不催
  if (!b) return;
  b.textContent = n; b.classList.toggle('hidden', !n);
}

// ---------- 文案排版（和工作台一样） ----------
function inline(s) {
  return esc(s)
    .replace(/\*\*(.+?)\*\*/g, '<b>$1</b>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/〔([^〕]*)〕/g, (m, x) => `<mark class="${/^待你确认/.test(x) ? 'confirm' : 'cue'}">〔${x}〕</mark>`)
    .replace(/【(雅|新|解)】/g, '<span class="chip">$1</span>');
}
function md(src) {
  const L = (src || '').replace(/\r/g, '').split('\n'); const out = []; let i = 0;
  const isBlock = l => /^(#{1,4}\s|\s*[-*]\s|\s*\d+[.)、]\s|\s*\|)/.test(l);
  while (i < L.length) {
    const l = L[i]; let m;
    if ((m = l.match(/^(#{1,4})\s+(.*)/))) { out.push(`<h3>${inline(m[2])}</h3>`); i++; continue; }
    if (/^\s*\|/.test(l)) { while (i < L.length && /^\s*\|/.test(L[i])) i++; continue; }
    if (/^\s*[-*]\s+/.test(l)) { const r = []; while (i < L.length && /^\s*[-*]\s+/.test(L[i])) r.push(L[i++].replace(/^\s*[-*]\s+/, '')); out.push('<ul>' + r.map(x => `<li>${inline(x)}</li>`).join('') + '</ul>'); continue; }
    if (/^\s*\d+[.)、]\s+/.test(l)) { const r = []; while (i < L.length && /^\s*\d+[.)、]\s+/.test(L[i])) r.push(L[i++].replace(/^\s*\d+[.)、]\s+/, '')); out.push('<ol>' + r.map(x => `<li>${inline(x)}</li>`).join('') + '</ol>'); continue; }
    if (!l.trim()) { i++; continue; }
    const b = []; while (i < L.length && L[i].trim() && !isBlock(L[i])) b.push(L[i++]);
    out.push(`<p>${b.map(inline).join('<br>')}</p>`);
  }
  return out.join('');
}
function isEnglishLine(l) {
  const s = l.replace(/\*\*/g, '');
  const letters = (s.match(/[A-Za-z]/g) || []).length;
  const cjk = (s.match(/[㐀-鿿]/g) || []).length;
  return (letters >= 6 && cjk <= 2) || (letters > 12 && letters > cjk * 3);
}
function scriptBlocks(body) {
  const out = [];
  (body || '').split('\n').forEach(raw => {
    const l = raw.trim();
    if (!l || /^#/.test(l) || /^封面小标题/.test(l) || /^---+$/.test(l)) return;
    let type = 'zh';
    if (/^[（(].*[）)]$/.test(l) && /[㐀-鿿]/.test(l)) type = 'tr';
    else if (isEnglishLine(l)) type = 'en';
    out.push({ type, text: l });
  });
  return out;
}
function promptBlocks(t) {
  if (t.kind === 'sub') {
    const ref = M.byId[t.refId]; const sc = ref && M.scripts[ref.id];
    const lines = ((sc && sc.key_lines && sc.key_lines.length) ? sc.key_lines : (ref && ref.english)) || [];
    const blocks = sc ? scriptBlocks(sc.body) : [];
    const strip = s => s.replace(/\*\*/g, '').trim();
    const out = [{ type: 'zh', text: `跟读版｜${t.cover.replace(/^跟读版_/, '')}` }, { type: 'zh', text: '这几句，跟我读两遍。' }];
    lines.forEach(en => {
      const k = blocks.findIndex(b => b.type === 'en' && strip(b.text) === strip(en));
      const tr = k >= 0 && blocks[k + 1] && blocks[k + 1].type === 'tr' ? blocks[k + 1].text : '';
      out.push({ type: 'en', text: en }); if (tr) out.push({ type: 'tr', text: tr }); out.push({ type: 'en', text: en });
    });
    return out;
  }
  const sc = M.scripts[t.id];
  if (sc) return scriptBlocks(sc.body);
  return [{ type: 'zh', text: '〔这条的文案还没写好，先按选题信息讲〕' }, { type: 'zh', text: t.scene || '' },
    ...(t.wrong ? [{ type: 'en', text: t.wrong }, { type: 'tr', text: '（常见错句）' }] : []),
    ...(t.english || []).map(e => ({ type: 'en', text: e }))].filter(b => b.text);
}
const BASE_CPM = 250;
function units(b) {
  const s = b.text.replace(/\*\*/g, '').replace(/〔[^〕]*〕/g, '');
  const cjk = (s.match(/[㐀-鿿]/g) || []).length;
  const words = (s.match(/[A-Za-z][A-Za-z'’\-]*/g) || []).length;
  const nums = (s.match(/\d+/g) || []).length;
  const pause = b.type === 'en' ? 1.1 : b.type === 'tr' ? 0.3 : 0.5;
  return { u: cjk + words * 1.7 + nums * 1.5, pause };
}
const estSeconds = (blocks, cpm) => blocks.reduce((a, b) => { const { u, pause } = units(b); return a + u / (BASE_CPM / 60) + pause; }, 0) * BASE_CPM / cpm;

// ---------- 提词器（和工作台录制间的一样，改成手指拖、点一下停） ----------
// 贴顶：只露几行、贴在屏幕最上面（前置摄像头就在那儿），看字的时候眼睛也差不多在看镜头。
// 说话才滚：只听声音大小、不认字。你出声它就按语速往下滚，停下来想一想它也停。
const P = { cpm: LS.get('cpm', 260), font: LS.get('pFont', isIPad() ? 46 : 30), mirror: LS.get('pMirror', false), readFrac: LS.get('pRead', 0.22), countdown: LS.get('pCount', true),
  strip: LS.get('pStrip', false), lines: LS.get('pLines', 6), width: LS.get('pWidth', isIPad() ? 60 : 100), scroll: LS.get('pScroll', 'voice'), sens: LS.get('pSens', 'mid'), face: LS.get('pFace', 'off') };
const LINE_H = 1.38;                                   // 提词行高（字号的倍数），算「露几行」用
const SENS = { hi: 0.005, mid: 0.009, lo: 0.016 };     // 说话才滚：多大声算在说话（越小越灵）
const FACE_SVG = 'data:image/svg+xml;utf8,' + encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 200 200'><g fill='none' stroke='white' stroke-width='3' stroke-linecap='round'><ellipse cx='100' cy='80' rx='36' ry='44'/><path d='M34 198c4-40 32-60 66-60s62 20 66 60'/><path d='M86 102q14 9 28 0'/></g><g fill='white'><circle cx='86' cy='76' r='4'/><circle cx='114' cy='76' r='4'/></g></svg>");
class VoiceGate {
  constructor() { this.ctx = null; this.an = null; this.src = null; this.stream = null; this.own = null; this.buf = null; this.level = 0; this.floor = 0.004; this.loudAt = -1e9; }
  prime() {   // 要在点按钮的那一下同步调用：iPhone 上声音要用户点过才放行
    try {
      if (!this.ctx) { const AC = window.AudioContext || window.webkitAudioContext; if (AC) this.ctx = new AC(); }
      if (this.ctx && this.ctx.state === 'suspended') this.ctx.resume().catch(() => { });
    } catch (e) { }
    return this;
  }
  async attach(stream) {   // 有录像的流就听它；没有就单独要一下麦克风
    this.prime();
    if (!this.ctx) return this;
    const s0 = stream && stream.getAudioTracks().length ? stream : null;
    if (this.src && (s0 ? this.stream === s0 : this.own)) return this;
    this.unhook();
    let s = s0;
    if (!s) { s = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false } }); this.own = s; }
    this.stream = s;
    this.an = this.ctx.createAnalyser(); this.an.fftSize = 1024;
    this.src = this.ctx.createMediaStreamSource(s); this.src.connect(this.an);
    this.buf = new Float32Array(this.an.fftSize);
    return this;
  }
  sample(ms) {   // 现在算不算在说话
    if (!this.an) return true;   // 麦克风没接上：照常滚
    this.an.getFloatTimeDomainData(this.buf);
    let s = 0; for (let i = 0; i < this.buf.length; i++) s += this.buf[i] * this.buf[i];
    const rms = Math.sqrt(s / this.buf.length); this.level = rms;
    this.floor = rms < this.floor ? this.floor * 0.95 + rms * 0.05 : Math.min(0.02, this.floor * 0.9997 + rms * 0.0003);   // 环境底噪：往下跟得快、往上跟得很慢
    if (rms > Math.max(this.floor * 2.5, SENS[P.sens] || SENS.mid)) this.loudAt = ms;
    return ms - this.loudAt < 700;   // 字和字之间、换气的短停顿不算停
  }
  unhook() {
    try { if (this.src) this.src.disconnect(); } catch (e) { }
    if (this.own) { this.own.getTracks().forEach(x => x.stop()); this.own = null; }
    this.src = null; this.an = null; this.stream = null;
  }
  detach() { this.unhook(); if (this.ctx) { this.ctx.close().catch(() => { }); this.ctx = null; } }
}
class Prompter {
  constructor(box, opt = {}) {
    this.box = box; this.inner = $('.prompter-inner', box); this.v = 0; this.playing = false; this.marks = []; this.total = 0; this.last = 0; this.cur = -1;
    this.fontKey = opt.fontKey || 'font';
    this.isStrip = opt.strip || (() => P.strip);
    this.gate = null; this.voice = null;
    let y0 = null, y = null, t0 = 0, moved = 0;
    box.addEventListener('pointerdown', e => { y0 = y = e.clientY; t0 = Date.now(); moved = 0; try { box.setPointerCapture(e.pointerId); } catch (err) { } });
    box.addEventListener('pointermove', e => { if (y === null) return; moved = Math.max(moved, Math.abs(e.clientY - y0)); this.nudge(y - e.clientY); y = e.clientY; });
    box.addEventListener('pointerup', () => { if (y0 !== null && moved < 8 && Date.now() - t0 < 350 && this.ontap) this.ontap(); y0 = y = null; });
    box.addEventListener('pointercancel', () => { y0 = y = null; });
    this.ro = new ResizeObserver(() => this.relayout()); this.ro.observe(box);
    const loop = ts => { this.step(ts); this.raf = requestAnimationFrame(loop); };
    this.raf = requestAnimationFrame(loop);
  }
  get fontPx() { return this.fontKey === 'camFont' ? LS.get('camFont', 24) : P.font; }
  get lineH() { return this.fontPx * LINE_H; }
  destroy() { cancelAnimationFrame(this.raf); this.ro.disconnect(); if (this.gate) { this.gate.detach(); this.gate = null; } }
  setBlocks(blocks) {
    this.blocks = blocks;
    this.inner.style.fontSize = this.fontPx + 'px';
    this.inner.innerHTML = blocks.map((b, i) => `<p class="pb ${b.type}" data-i="${i}">${inline(b.text)}</p>`).join('') + '<div style="height:70vh"></div>';
    this.cur = -1; this.v = 0; this.playing = false;
    requestAnimationFrame(() => this.relayout());
  }
  relayout() {
    if (!this.blocks) return;
    const keep = this.total ? this.v / this.total : 0;
    const strip = this.isStrip();
    this.inner.style.fontSize = this.fontPx + 'px';
    this.box.classList.toggle('strip', strip);
    this.box.style.setProperty('--sw', (strip ? P.width : 100) + '%');
    const h = strip ? Math.round(P.lines * this.lineH + this.fontPx * 0.5) + 'px' : '';
    if (this.box.style.height !== h) this.box.style.height = h;
    let t = 0;
    this.marks = $$('.pb', this.inner).map((el, i) => {
      const { u, pause } = units(this.blocks[i]);
      const dur = u / (BASE_CPM / 60) + pause;
      const m = { el, top: el.offsetTop, h: el.offsetHeight || 1, t0: t, dur }; t += dur; return m;
    });
    this.total = t; this.v = keep * t; this.render();
  }
  posAt(v) {
    const ms = this.marks; if (!ms.length) return 0;
    const m = ms.find(x => v < x.t0 + x.dur) || ms[ms.length - 1];
    return m.top + Math.min(1, Math.max(0, (v - m.t0) / m.dur)) * m.h;
  }
  vAt(pos) {
    for (const m of this.marks) if (pos < m.top + m.h) return m.t0 + Math.max(0, (pos - m.top) / m.h) * m.dur;
    return this.total;
  }
  step(ts) {
    const dt = this.last ? Math.min(0.1, (ts - this.last) / 1000) : 0; this.last = ts;
    if (this.playing) {
      const go = P.scroll !== 'voice' || !this.gate || this.gate.sample(ts);
      if (go !== this.voice) { this.voice = go; this.onvoice && this.onvoice(go); }
      if (!go) return;
      this.v = Math.min(this.total, this.v + dt * P.cpm / BASE_CPM);
      if (this.v >= this.total) { this.playing = false; this.onchange && this.onchange(); }
      this.render();
    }
  }
  render() {
    const y = this.isStrip() ? this.lineH * 1.25 : this.box.clientHeight * (this.fontKey === 'camFont' ? 0.3 : P.readFrac);
    const pos = this.posAt(this.v);
    this.inner.style.transform = `translateY(${y - pos}px)` + (P.mirror && this.fontKey !== 'camFont' ? ' scaleX(-1)' : '');
    const rl = $('.readline', this.box); if (rl) rl.style.top = y + 'px';
    const cur = this.marks.findIndex(m => this.v < m.t0 + m.dur);
    if (cur !== this.cur) { this.marks.forEach((m, i) => m.el.classList.toggle('cur', i === cur || (cur < 0 && i === this.marks.length - 1))); this.cur = cur; }
    this.ontick && this.ontick();
  }
  nudge(px) { this.v = Math.max(0, Math.min(this.total, this.vAt(this.posAt(this.v) + px))); this.render(); }
  seek(v) { this.v = v; this.render(); }
  play() { if (this.v >= this.total) this.v = 0; this.playing = true; this.voice = null; this.onchange && this.onchange(); }
  pause() { this.playing = false; this.voice = null; this.onchange && this.onchange(); }
  toggle() { this.playing ? this.pause() : this.play(); }
  left() { return (this.total - this.v) * BASE_CPM / P.cpm; }
}
// 开始滚：说话才滚就先接上麦克风（接不上就按匀速滚）。prime 要在点击里同步调用，所以拆成两步。
function primeGate(pr) { if (P.scroll !== 'voice') return; (pr.gate || (pr.gate = new VoiceGate())).prime(); }
async function startPlay(pr, stream) {
  if (P.scroll === 'voice') {
    try { await (pr.gate || (pr.gate = new VoiceGate())).attach(stream || null); }
    catch (err) { toast('没拿到麦克风，先按匀速滚。' + (err && err.name === 'NotAllowedError' ? '要在浏览器设置里允许麦克风' : ''), 'err'); P.scroll = 'auto'; LS.set('pScroll', 'auto'); }
  }
  pr.play();
}
function voiceStat(pr) {
  const x = $('.pst', pr.box); if (!x) return;
  const txt = !pr.playing ? '' : P.scroll !== 'voice' ? '匀速' : pr.voice ? '● 在听' : '○ 等你开口';
  x.textContent = txt; x.classList.toggle('on', !!(pr.playing && P.scroll === 'voice' && pr.voice));
}
async function applyFace(box) {
  const f = box && $('.face', box); if (!f) return;
  const src = P.face === 'outline' ? FACE_SVG : P.face === 'photo' ? ((await KV.get('facePhoto')) || FACE_SVG) : '';
  f.style.backgroundImage = src ? `url("${src}")` : '';
  f.classList.toggle('hidden', !src);
}
function pickFacePhoto(cb) {   // 自己挑一张人脸照片，压小了存在这台设备上，不上传
  const inp = document.createElement('input'); inp.type = 'file'; inp.accept = 'image/*';
  inp.addEventListener('change', () => {
    const f = inp.files && inp.files[0]; if (!f) return;
    const url = URL.createObjectURL(f), img = new Image();
    img.onload = async () => {
      const k = Math.min(1, 360 / Math.max(img.width, img.height));
      const c = document.createElement('canvas'); c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height); URL.revokeObjectURL(url);
      await KV.set('facePhoto', c.toDataURL('image/jpeg', 0.82)); cb && cb();
    };
    img.onerror = () => { URL.revokeObjectURL(url); toast('这张图打不开，换一张', 'err'); };
    img.src = url;
  });
  inp.click();
}
// 提词设置（提词页和边看边录共用）
function promptSettings(kind) {
  const cam = kind === 'cam', fk = cam ? LS.get('camFont', 24) : P.font;
  const seg = (id, cur, opts) => `<div class="seg" id="${id}">${opts.map(([v, l]) => `<button data-v="${v}" class="${String(cur) === v ? 'on' : ''}">${l}</button>`).join('')}</div>`;
  const so = cam ? '' : ` so${P.strip ? '' : ' hidden'}`;
  return `<div class="r"><label>字号 <input type="range" min="${cam ? 16 : 20}" max="${cam ? 48 : 84}" step="1" value="${fk}" id="sfont"><span class="v" id="sfont-v">${fk}</span></label></div>
    ${cam ? '' : `<div class="r"><span class="lab">位置</span>${seg('sstrip', P.strip ? '1' : '0', [['1', '贴顶几行'], ['0', '整屏']])}</div>`}
    <div class="r${so}"><label>行数 <input type="range" min="3" max="10" step="1" value="${P.lines}" id="slines"><span class="v" id="slines-v">${P.lines}</span></label></div>
    <div class="r${so}"><label>宽度 <input type="range" min="40" max="100" step="5" value="${P.width}" id="swidth"><span class="v" id="swidth-v">${P.width}%</span></label></div>
    <div class="r"><span class="lab">滚法</span>${seg('sscroll', P.scroll, [['voice', '说话才滚'], ['auto', '匀速']])}</div>
    <div class="r"><label>语速 <input type="range" min="150" max="380" step="5" value="${P.cpm}" id="scpm"><span class="v" id="scpm-v">${P.cpm}</span></label></div>
    <div class="r"><span class="lab">灵敏度</span>${seg('ssens', P.sens, [['hi', '高'], ['mid', '中'], ['lo', '低']])}</div>
    <div class="r"><span class="lab">听众头像</span>${seg('sface', P.face, [['off', '关'], ['outline', '剪影'], ['photo', '照片']])}<button class="btn sm" id="sfacepick">换照片</button></div>
    ${cam ? `<div class="r"><span class="lab">画质</span>${seg('sq', LS.get('camQ', '4k'), [['4k', '4K'], ['1080', '1080p'], ['720', '720p']])}</div>`
      : `<div class="r"><button class="btn sm ${P.readFrac < 0.3 ? 'on' : ''}" id="pread" style="flex:1">${P.readFrac < 0.3 ? '整屏时读上面' : '整屏时读中间'}</button>
        <button class="btn sm ${P.mirror ? 'on' : ''}" id="pmirror" style="flex:1">镜像（提词镜用）</button>
        <button class="btn sm ${P.countdown ? 'on' : ''}" id="pcount" style="flex:1">倒数 3 秒</button></div>`}`;
}
function bindPromptSettings(root, pr, kind, getStream) {
  const cam = kind === 'cam';
  const on = (id, ev, fn) => { const x = $('#' + id, root); if (x) x.addEventListener(ev, fn); };
  const pick = (id, v) => { const s = $('#' + id, root); if (s) $$('button', s).forEach(x => x.classList.toggle('on', x.dataset.v === v)); };
  const seg = (id, fn) => on(id, 'click', e => { const b = e.target.closest('button[data-v]'); if (!b) return; pick(id, b.dataset.v); fn(b.dataset.v); });
  on('sfont', 'input', e => { const v = +e.target.value; if (cam) LS.set('camFont', v); else { P.font = v; LS.set('pFont', v); } $('#sfont-v', root).textContent = v; pr.relayout(); });
  seg('sstrip', v => { P.strip = v === '1'; LS.set('pStrip', P.strip); $$('.so', root).forEach(x => x.classList.toggle('hidden', !P.strip)); pr.relayout(); });
  on('slines', 'input', e => { P.lines = +e.target.value; LS.set('pLines', P.lines); $('#slines-v', root).textContent = P.lines; pr.relayout(); });
  on('swidth', 'input', e => { P.width = +e.target.value; LS.set('pWidth', P.width); $('#swidth-v', root).textContent = P.width + '%'; pr.relayout(); });
  seg('sscroll', v => {
    P.scroll = v; LS.set('pScroll', v);
    if (v === 'voice' && pr.playing) { primeGate(pr); startPlay(pr, getStream && getStream()); }
    voiceStat(pr);
  });
  on('scpm', 'input', e => { P.cpm = +e.target.value; LS.set('cpm', P.cpm); $('#scpm-v', root).textContent = P.cpm; pr.render(); });
  seg('ssens', v => { P.sens = v; LS.set('pSens', v); });
  const setFace = v => { P.face = v; LS.set('pFace', v); pick('sface', v); applyFace(pr.box); };
  seg('sface', v => { if (v !== 'photo') return setFace(v); KV.get('facePhoto').then(x => x ? setFace('photo') : pickFacePhoto(() => setFace('photo'))); });
  on('sfacepick', 'click', () => pickFacePhoto(() => setFace('photo')));
  seg('sq', v => { LS.set('camQ', v); if (!(C.rec && C.rec.state === 'recording')) openCam().catch(camErr); });
  on('pread', 'click', e => { P.readFrac = P.readFrac < 0.3 ? 0.4 : 0.22; LS.set('pRead', P.readFrac); e.target.textContent = P.readFrac < 0.3 ? '整屏时读上面' : '整屏时读中间'; e.target.classList.toggle('on', P.readFrac < 0.3); pr.render(); });
  on('pmirror', 'click', e => { P.mirror = !P.mirror; LS.set('pMirror', P.mirror); e.target.classList.toggle('on', P.mirror); pr.render(); });
  on('pcount', 'click', e => { P.countdown = !P.countdown; LS.set('pCount', P.countdown); e.target.classList.toggle('on', P.countdown); });
}
let WL = null;
async function wake(on) {
  try {
    if (on && 'wakeLock' in navigator) { if (!WL) { WL = await navigator.wakeLock.request('screen'); WL.addEventListener('release', () => { WL = null; }); } }
    else if (!on && WL) { await WL.release(); WL = null; }
  } catch (e) { }
}
function countdown(box, n = 3) {
  return new Promise(res => {
    if (!P.countdown) return res();
    const el = document.createElement('div'); el.className = 'count'; box.appendChild(el);
    const tick = () => { if (n <= 0) { el.remove(); return res(); } el.textContent = n--; setTimeout(tick, 1000); };
    tick();
  });
}

// ---------- 路由 ----------
let route = { name: 'today', arg: '' };
const PR = { p: null, cam: null };
function parseRoute() {
  const h = decodeURIComponent(location.hash.slice(1) || 'today');
  const [name, ...rest] = h.split('/');
  return { name, arg: rest.join('/') };
}
window.addEventListener('hashchange', () => render());
function leaving(prev) {
  if (prev.name === 'p' || prev.name === 'cam') { wake(false); if (PR.p) { PR.p.destroy(); PR.p = null; } }
  if (prev.name === 'cam') camClose();
  if (prev.name === 'pip') {   // 小窗还开着就把视频挪到页面外面留着，不然换页小窗就没了
    PIP.seq++;
    const v = PIP.v;
    if (v && (document.pictureInPictureElement === v || v.webkitPresentationMode === 'picture-in-picture')) {
      let h = $('#piphold'); if (!h) { h = document.createElement('div'); h.id = 'piphold'; document.body.appendChild(h); }
      h.appendChild(v);
    }
  }
}
function render() {
  const prev = route; route = parseRoute();
  if (prev.name !== route.name || prev.arg !== route.arg) leaving(prev);
  const app = $('#app');
  const full = route.name === 'p' || route.name === 'cam';
  document.body.classList.toggle('full', full && !A.needPw);
  if (A.needPw || !A.data) {
    $('#tabs').classList.add('hidden');
    return pageLock(app);
  }
  $('#tabs').classList.toggle('hidden', full);
  $$('#tabs a').forEach(a => a.classList.toggle('on', a.dataset.r === route.name || (route.name === 't' && a.dataset.r === LS.get('lastList', 'today'))));
  const pages = { today: pageToday, all: pageAll, t: pageTopic, p: pagePrompt, cam: pageCam, pip: pagePip, log: pageLog, set: pageSet };
  (pages[route.name] || pageToday)(app);
  if (!full) window.scrollTo(0, route.name === prev.name && route.arg === prev.arg ? window.scrollY : 0);
  updatePendBadge();
  if (A.pend && !full && route.name !== 'pip') showPend();   // 小窗提词页自己有「录完了」
}
function topBar(title, sub, back) {
  return `<div class="top">${back ? `<a class="back" href="${back}">‹</a>` : ''}<div style="flex:1;min-width:0"><h1>${esc(title)}</h1>${sub ? `<div class="sub" id="top-sub">${sub}</div>` : ''}</div></div>`;
}
function dataLine() {
  const gen = A.data && A.data.gen ? A.data.gen.slice(5, 16) : '';
  return `<span class="dot ${A.offline ? 'off' : ''}"></span>${A.offline ? '没网，用的是存在手机上的' : '已是最新'} · 电脑上更新于 ${esc(gen)}`;
}
function renderTop() { const s = $('#top-sub'); if (s && route.name === 'today') s.innerHTML = dataLine(); }

// ---------- 解锁 ----------
function pageLock(el) {
  el.innerHTML = `<div class="lock">
    <img src="icon-180.png" alt="">
    <h1>口播看稿</h1>
    <p>${A.saltChanged ? '电脑上换了看稿密码，输一次新的。' : '输入在电脑口播工作台「手机看稿」里设的看稿密码。输一次就记住，以后直接打开。'}</p>
    <form id="lockf"><input type="password" id="pw" autocomplete="current-password" placeholder="看稿密码" autofocus>
    <button class="btn pri block" type="submit" id="pwbtn">打开</button></form>
    <div class="err" id="pwerr"></div>
    ${!standalone() && /iPhone|iPad/.test(navigator.userAgent) ? '<p class="small">打开后建议点 Safari 下方的「分享」→「添加到主屏幕」：以后从桌面点开，没网也能看，记录也不会被 Safari 清掉。</p>' : ''}
  </div>`;
  $('#lockf').addEventListener('submit', async e => {
    e.preventDefault();
    const pw = $('#pw').value; if (!pw) return;
    $('#pwbtn').disabled = true; $('#pwbtn').textContent = '正在解开…'; $('#pwerr').textContent = '';
    try {
      if (!A.env) { const g = await fetchEnv(); A.env = g.env; A.via = g.via; }
      const rec = await deriveRaw(pw, A.env.salt, A.env.iter || 600000);
      const K = await importKeys(rec);
      const d = await openEnv(A.env, K);
      A.K = K; A.keyRec = rec; A.data = d; A.needPw = false; A.saltChanged = false; A.fetchedAt = Date.now();
      await KV.set('keys', rec); await KV.set('env', A.env);
      build(); render(); pushEvents();
    } catch (err) {
      $('#pwerr').textContent = /密码不对/.test(err.message) ? '密码不对，再试一次' : (A.env ? '解不开：' + err.message : '连不上，第一次打开要有网');
      $('#pwbtn').disabled = false; $('#pwbtn').textContent = '打开';
    }
  });
}

// ---------- 谁写的、谁改的（12-14 Mark 要所有地方都挂醒目小标签，和电脑工作台同一套判断） ----------
//   读文案 history，从最后一次整篇改写（写初稿 / Gemini 改稿、重改、升级）算起；之后的「检查…写回」记「校」，其余记「改」
const WHO_RE = [['Gemini', /gemini|agy|antigravity/i], ['Codex', /codex/i], ['Claude', /claude/i], ['Mark', /mark|本人/i]];
function whoOfLine(s) {
  let who = '', at = Infinity;
  for (const [n, re] of WHO_RE) { const m = re.exec(s); if (m && m.index < at) { at = m.index; who = n; } }
  return who || '其他';
}
function whoList(t) {
  const sc = t && (t.kind === 'sub' ? M.scripts[t.refId] : M.scripts[t.id]);   // 跟读副条用的是主条的英文句，标主条的
  if (!sc) return [];
  const meta = sc.meta || {}, h = meta.history;
  const list = Array.isArray(h) ? h.map(String).filter(Boolean) : h ? [String(h)] : [];
  if (!list.length) return /gemini/i.test(meta.status || '') ? [{ who: 'Gemini', act: '改', tip: 'Gemini 改稿（没记来历）' }]
    : [{ who: 'Claude', act: '写', tip: 'Claude 写的稿（没记来历）' }];
  const review = s => /检查|校对|核对|审稿/.test(s);
  const rewrite = s => !review(s) && /改稿|重改|升级|初稿|重写|写，|写$/.test(s);
  let r = -1;
  list.forEach((s, i) => { if (rewrite(s)) r = i; });
  const out = [], add = (who, act, tip) => { if (!out.some(x => x.who === who && x.act === act)) out.push({ who, act, tip }); };
  if (r >= 0) add(whoOfLine(list[r]), /改稿|重改|升级|重写/.test(list[r]) ? '改' : '写', list[r]);
  list.slice(r + 1).forEach(s => add(whoOfLine(s), review(s) ? '校' : '改', s));
  return out;
}
function whoTags(t, big) {
  const ws = whoList(t);
  if (!ws.length) return '';
  return `<span class="who-tags${big ? ' big' : ''}">${ws.map((w, i) => `<span class="who-tag w-${esc(w.who.toLowerCase())}${i ? ' sub' : ''}" title="${esc(w.tip)}">${esc(w.who)} ${esc(w.act)}</span>`).join('')}</span>`;
}

// ---------- 列表行 ----------
function chips(t, noWho) {
  const c = [];
  if (!noWho) c.push(whoTags(t));
  if (isRec(t)) c.push('<span class="chip ok">已进电脑</span>');
  else if (phoneRec(t)) {
    const ms = marksOf(t); const got = ms.some(m => m.n > 0);
    c.push(`<span class="chip ${got ? 'ok' : 'ph'}">${got ? '已进电脑' : '手机已录'}</span>`);
  }
  if (isEdit(t)) c.push('<span class="chip ok">已剪</span>');
  if (isPub(t)) c.push('<span class="chip ok">已发</span>');
  if (!hasScript(t)) c.push('<span class="chip">还没文案</span>');
  return c.join('');
}
function row(t, list) {
  const d = t.eff || '';
  return `<a class="row" href="#t/${esc(t.id)}" data-list="${list || ''}">
    <div class="d">${d ? `<b>${md2(d)}</b>周${wd(d)}` : '<b>备用</b>'}</div>
    <div class="m"><div class="c">${esc(coverOf(t))}</div><div class="t">${esc(t.title || '')}</div>
      <div class="chips"><span class="chip id">${esc(t.id)}</span>${chips(t)}</div></div>
    <div class="go">›</div></a>`;
}
document.addEventListener('click', e => {
  const a = e.target.closest('a.row[data-list]');
  if (a && a.dataset.list) LS.set('lastList', a.dataset.list);
});

// ---------- 今天 ----------
function pageToday(el) {
  const d = today();
  const day = M.days[d];
  const todays = day ? [...day.mains, ...(day.sub ? [day.sub] : [])] : [];
  const notDone = t => !isRec(t) && !phoneRec(t);
  const next = [];
  for (let i = 1; i <= 7; i++) { const x = M.days[addDays(d, i)]; if (x) { x.mains.forEach(t => next.push(t)); if (x.sub) next.push(x.sub); } }
  const overdue = allItems().filter(t => t.eff && t.eff < d && hasScript(t) && notDone(t)).sort((a, b) => (a.eff < b.eff ? 1 : -1));
  const waiting = marksAll().filter(m => !m.void && !m.n && M.byId[m.id] && !isRec(M.byId[m.id]));
  const main = todays.find(t => t.kind !== 'sub') || todays[0];
  el.innerHTML = topBar(`今天 ${md2(d)} 周${wd(d)}`, dataLine()) + `<div class="wrap">
    ${main ? `<div class="today-big">
      <div class="k">今天排的</div>
      <a href="#t/${esc(main.id)}" data-list="today" class="row-link"><div class="c">${esc(coverOf(main))}</div><div class="t">${esc(main.title || '')}</div></a>
      <div class="chips" style="margin-top:6px"><span class="chip">${esc(main.id)}</span>${chips(main)}</div>
      <div class="btns"><a class="btn gold" href="#pip/${esc(main.id)}">⧉ 小窗提词</a><a class="btn ghost" href="#cam/${esc(main.id)}">◎ 边看边录</a><a class="btn ghost" href="#p/${esc(main.id)}">▶ 提词</a><button class="btn ghost" data-act="rec" data-id="${esc(main.id)}">● 开录</button><a class="btn ghost" href="#t/${esc(main.id)}">文案</a></div>
    </div>` : `<div class="card"><div class="empty">今天没排口播。${day && day.node ? esc(day.node) : ''}</div></div>`}
    ${todays.filter(t => t !== main).length ? `<div class="card"><h2>今天还有</h2>${todays.filter(t => t !== main).map(t => row(t, 'today')).join('')}</div>` : ''}
    ${day && day.node && main ? `<div class="note">📌 ${esc(day.node)}</div>` : ''}
    ${waiting.length ? `<div class="card"><h2>手机上录了、还没进电脑 <span class="n">${waiting.length} 次</span></h2>
      ${waiting.slice(0, 8).map(m => `<div class="row"><div class="d"><b>${md2(dayOf(m.t0))}</b>${hm(m.t0)}</div><div class="m"><div class="c">${esc(m.label || m.id)}</div><div class="t">${esc(m.dev || '')} · ${m.how === 'web' ? '网页里录的' : '相机录的'} · ${m.up ? '记录已传到电脑' : '记录还没传（有网自动传）'}</div></div></div>`).join('')}
      <div class="small muted" style="padding:6px 2px 2px">回去用线把手机插到 Mac 上（解锁一下），视频会自动拉过去归到这几条。</div></div>` : ''}
    <div class="two">
    <div class="card"><h2>接下来 7 天 <span class="n">${next.length} 条</span></h2>${next.map(t => row(t, 'today')).join('') || '<div class="empty">没有了。</div>'}</div>
    <div class="card"><h2>之前排的、还没录 <span class="n">${overdue.length} 条</span></h2>${overdue.slice(0, 12).map(t => row(t, 'today')).join('') || '<div class="empty">都录了。</div>'}
      ${overdue.length > 12 ? `<a class="btn sm block" href="#all" style="margin:6px 0 4px">看全部 ${overdue.length} 条</a>` : ''}</div>
    </div>
  </div>`;
}

// ---------- 全部 ----------
function pageAll(el) {
  const f = LS.get('allF', 'todo'); const q = LS.get('allQ', '');
  el.innerHTML = topBar('全部题目', `${M.topics.length} 条主题 · ${Object.keys(M.scripts).length} 条有文案`) + `<div class="wrap">
    <input class="search" id="q" placeholder="搜编号、封面字、标题、英文" value="${esc(q)}">
    <div class="seg">${[['todo', '待录'], ['phone', '手机已录'], ['done', '已进电脑'], ['all', '全部']].map(([k, l]) => `<button data-f="${k}" class="${f === k ? 'on' : ''}">${l}</button>`).join('')}</div>
    <div class="card" id="all-list"></div></div>`;
  const draw = () => {
    const qq = LS.get('allQ', '').trim().toLowerCase(); const ff = LS.get('allF', 'todo');
    let xs = allItems().filter(t => {
      if (ff === 'todo' && (isRec(t) || phoneRec(t))) return false;
      if (ff === 'phone' && !(phoneRec(t) && !isRec(t))) return false;
      if (ff === 'done' && !isRec(t)) return false;
      if (!qq) return true;
      const sc = M.scripts[t.id] || {};
      return [t.id, t.cover, t.title, t.planTitle, (t.english || []).join(' '), (sc.key_lines || []).join(' ')].join(' ').toLowerCase().includes(qq);
    });
    xs.sort((a, b) => (a.eff || '9999') < (b.eff || '9999') ? -1 : (a.eff || '9999') > (b.eff || '9999') ? 1 : a.id < b.id ? -1 : 1);
    $('#all-list').innerHTML = xs.slice(0, 200).map(t => row(t, 'all')).join('') || '<div class="empty">没有。</div>';
  };
  $('#q').addEventListener('input', e => { LS.set('allQ', e.target.value); draw(); });
  $$('.seg button', el).forEach(b => b.addEventListener('click', () => { LS.set('allF', b.dataset.f); $$('.seg button', el).forEach(x => x.classList.toggle('on', x === b)); draw(); }));
  draw();
}

// ---------- 一条题 ----------
function pageTopic(el) {
  const t = M.byId[route.arg];
  if (!t) { el.innerHTML = topBar('找不到这条', '', '#today') + '<div class="wrap"><div class="card"><div class="empty">电脑上可能删了或改了编号。</div></div></div>'; return; }
  const sc = t.kind === 'sub' ? null : M.scripts[t.id];
  const ref = t.kind === 'sub' ? M.byId[t.refId] : null;
  const refSc = ref && M.scripts[ref.id];
  const meta = (sc && sc.meta) || {};
  const keys = (sc && sc.key_lines && sc.key_lines.length ? sc.key_lines : (t.kind === 'sub' ? ((refSc && refSc.key_lines) || (ref && ref.english) || []) : t.english)) || [];
  const wrong = meta.wrong_line || (t.wrong && /[A-Za-z]{3,}/.test(t.wrong) ? t.wrong : '');
  const blocks = promptBlocks(t);
  const secs = meta.est_seconds ? +meta.est_seconds : estSeconds(blocks, P.cpm);
  const ms = marksAll().filter(m => m.id === t.id);
  const back = '#' + LS.get('lastList', 'today');
  el.innerHTML = topBar(`${t.id}${t.eff ? ' · ' + md2(t.eff) + ' 周' + wd(t.eff) : ' · 备用'}`, '', back) + `<div class="wrap">
    <div class="head"><h1>${esc(t.title || coverOf(t))}${whoTags(t, true)}</h1>
      <span class="cover">封面：${esc(coverOf(t))}${meta.cover_sub ? ' ／ ' + esc(meta.cover_sub) : ''}</span>
      <div class="chips" style="margin-top:8px">${[t.cat, t.sub, t.level, t.material].filter(Boolean).map(x => `<span class="chip">${esc(x)}</span>`).join('')}<span class="chip">约 ${fmtSec(secs)}</span>${chips(t, true)}</div></div>
    <div class="acts">
      <a class="btn gold" href="#pip/${esc(t.id)}"><span>⧉</span>小窗提词·相机录</a>
      <a class="btn" href="#cam/${esc(t.id)}"><span>◎</span>边看边录</a>
      <a class="btn pri" href="#p/${esc(t.id)}"><span>▶</span>提词</a>
      <button class="btn red" data-act="rec" data-id="${esc(t.id)}"><span>●</span>开录·用相机</button>
    </div>
    ${meta.notes ? `<div class="note">📌 录前提醒：${inline(meta.notes)}</div>` : ''}
    ${keys.length || wrong ? `<div class="keys"><div class="k">这条要教的英文</div>
      ${wrong ? `<div class="en"><span class="wrong">${esc(wrong.replace(/\*\*/g, ''))}</span> <span class="small" style="color:#ff9c9c">✗ 常见错句</span></div>` : ''}
      ${keys.map(k => `<div class="en">${inline(k)}</div>`).join('')}
      ${meta.tips ? `<div class="small" style="opacity:.8;margin-top:6px">小 tips：${inline(meta.tips)}</div>` : ''}</div>` : ''}
    <div class="card script"><h2>${t.kind === 'sub' ? '跟读稿' : '正文'} <span class="n">${sc ? (sc.chars || '') + ' 字' : ''}</span></h2>
      ${blocks.map(b => `<p class="${b.type}">${inline(b.text)}</p>`).join('')}</div>
    ${sc && sc.alt ? `<div class="card md"><h2>备选说法</h2>${md(sc.alt)}</div>` : ''}
    ${sc && sc.visual ? `<details class="card md"><summary>画面提示（剪辑用）</summary>${md(sc.visual)}</details>` : ''}
    ${t.planTitle ? `<div class="small muted" style="margin:0 2px 12px">排期表原题：${esc(t.planTitle)}</div>` : ''}
    <div class="card"><h2>这条的录制记录 <span class="n">${ms.filter(m => !m.void).length} 次</span></h2>
      <div class="marks">${ms.map(markRow).join('') || '<div class="empty">还没录过。点「开录」会记下时间，回到电脑按这个时间把视频归到这条。</div>'}</div></div>
  </div>`;
}
function markRow(m) {
  const st = m.void ? '不算' : m.n ? `已进电脑 ${m.n} 段` : '等插线拉视频';
  const dur = m.t1 ? ` · ${fmtSec(m.t1 - m.t0)}` : '';
  return `<div class="mrow ${m.void ? 'void' : ''}"><div class="tm">${md2(dayOf(m.t0))} ${hm(m.t0)}</div>
    <div class="grow"><div>${esc(m.label || m.id)} <span class="muted small">${esc(m.id)}</span></div>
    <div class="small muted">${esc(m.dev || '')} · ${m.how === 'web' ? '网页录' : '相机录'}${dur} · ${m.up ? '' : '记录待传 · '}${st}</div></div>
    ${m.void ? '' : `<button class="btn sm" data-act="mfix" data-mk="${esc(m.mk)}">改</button>`}</div>`;
}

// ---------- 开录（用系统相机） ----------
A.pend = LS.get('pend', null);
if (A.pend && nowSec() - A.pend.t0 > 6 * 3600) { A.pend = null; LS.del('pend'); }
let pendTimer = null;
async function recWithCamera(t) {
  if (A.pend) return showPend();
  const m = await startMark(t, 'cam');
  A.pend = m; LS.set('pend', m);
  showPend();
  const sc = LS.get('shortcut', '');
  if (sc) setTimeout(() => { location.href = 'shortcuts://run-shortcut?name=' + encodeURIComponent(sc); }, 300);
}
function showPend() {
  const p = A.pend; if (!p) return;
  const t = M.byId[p.id];
  const sc = LS.get('shortcut', '');
  const sh = $('#sheet');
  sh.innerHTML = `<div class="box">
    <h3><span class="recdot"></span>${esc(t ? coverOf(t) : p.id)} <span class="muted small">${esc(p.id)}</span></h3>
    <div class="small muted">${hm(p.t0)} 记下开录 · 已经</div>
    <div class="big-time" id="pend-t">${fmtSec(nowSec() - p.t0)}</div>
    <ol class="steps">
      <li>${isIPad() ? '这台平板当提词器：点「去提词」开始滚屏；用手机的相机录。' : '按手机侧面的<b>相机控制键</b>（或锁屏右下角的相机）打开相机，切到「视频」录。'}</li>
      <li>同一条录几遍都行，全录完再回到这里点「录完了」。</li>
    </ol>
    <div class="btns" style="margin-bottom:8px">
      ${sc ? `<a class="btn" href="shortcuts://run-shortcut?name=${encodeURIComponent(sc)}">打开相机</a>` : ''}
      <a class="btn gold" href="#p/${esc(p.id)}" data-act="pendp">去提词</a>
    </div>
    <div class="btns"><button class="btn" data-act="pendvoid">这次不算</button><button class="btn red" data-act="penddone">■ 录完了</button></div>
  </div>`;
  sh.classList.remove('hidden');
  clearInterval(pendTimer);
  pendTimer = setInterval(() => { const x = $('#pend-t'); if (!x || !A.pend) return clearInterval(pendTimer); x.textContent = fmtSec(nowSec() - A.pend.t0); }, 1000);
}
function closeSheet() { $('#sheet').classList.add('hidden'); $('#sheet').innerHTML = ''; clearInterval(pendTimer); }
async function pendFinish(kind) {
  const p = A.pend; if (!p) return closeSheet();
  if (kind === 'void') await voidMark(p.mk); else await endMark(p.mk);
  A.pend = null; LS.del('pend'); closeSheet();
  toast(kind === 'void' ? '这次不算，已作废' : `记下了：${hm(p.t0)}–${hm(nowSec())} 录的归到 ${p.id}`, 'ok');
  render();
}

// ---------- 提词页 ----------
function pagePrompt(el) {
  const t = M.byId[route.arg];
  if (!t) { location.hash = 'today'; return; }
  const live = A.pend && A.pend.id === t.id;
  el.innerHTML = `<div class="pr">
    <div class="pr-top"><a class="x" href="#t/${esc(t.id)}">✕</a><div class="ttl">${whoTags(t)}${esc(t.id)} · ${esc(coverOf(t))}</div><span class="left" id="p-left"></span></div>
    <div class="prompter ${P.mirror ? 'mirror' : ''}" id="prompter"><div class="face hidden"></div><div class="readline"></div><div class="fade-top"></div><div class="fade-bot"></div><div class="prompter-inner"></div><div class="pst"></div></div>
    <div class="pr-bar">
      <div class="r">
        <button class="btn" id="pplay" style="flex:1">▶ 滚屏</button>
        <button class="btn" id="ptop">⟲</button>
        ${live ? `<button class="btn red" id="pdone" style="flex:1.3">■ 录完了</button>` : `<button class="btn red" id="prec" style="flex:1.3">● 开录并滚屏</button>`}
        <button class="btn" id="pmore">⋯</button>
      </div>
      <div class="more ${LS.get('pMore', false) ? '' : 'hidden'}" id="more1">${promptSettings('p')}</div>
    </div></div>`;
  const pr = PR.p = new Prompter($('#prompter'));
  pr.setBlocks(promptBlocks(t)); applyFace(pr.box);
  const btn = $('#pplay');
  pr.onchange = () => { btn.textContent = pr.playing ? '❚❚ 暂停' : '▶ 滚屏'; voiceStat(pr); };
  pr.onvoice = () => voiceStat(pr);
  pr.ontick = () => { const x = $('#p-left'); if (x) x.textContent = `剩 ${fmtSec(pr.left())}`; };
  const go = async () => { if (pr.playing) return pr.pause(); primeGate(pr); if (pr.v <= 0.01) await countdown($('#prompter')); await startPlay(pr); };
  pr.ontap = go;
  btn.addEventListener('click', go);
  $('#ptop').addEventListener('click', () => { pr.pause(); pr.seek(0); });
  const rec = $('#prec');
  if (rec) rec.addEventListener('click', async () => {
    primeGate(pr);
    const m = await startMark(t, 'cam'); A.pend = m; LS.set('pend', m);
    rec.outerHTML = `<button class="btn red" id="pdone" style="flex:1.3">■ 录完了</button>`;
    bindDone();
    pr.pause(); pr.seek(0); await countdown($('#prompter')); await startPlay(pr);
    toast(`${hm(m.t0)} 记下开录 ${t.id}`, 'ok');
  });
  const bindDone = () => { const d = $('#pdone'); if (d) d.addEventListener('click', async () => { pr.pause(); await pendFinish('done'); }); };
  bindDone();
  $('#pmore').addEventListener('click', () => { const on = !LS.get('pMore', false); LS.set('pMore', on); $('#more1').classList.toggle('hidden', !on); requestAnimationFrame(() => pr.relayout()); });
  bindPromptSettings($('#more1'), pr, 'p');
  wake(true);
}

// ---------- 边看边录（网页里用摄像头录；提词贴在屏幕最上面、靠近前置摄像头，字不会录进视频） ----------
const C = { seq: 0, stoppedAt: 0, frames: 0, f0: 0, fps: 0, w: 0, h: 0, diag: [], narrow: false, stream: null, out: null, rec: null, chunks: [], facing: LS.get('facing', 'user'), mark: null, t0: 0, timer: null, blob: null, url: '', bps: 10e6, land: null, rotT: 0 };
function pickMime() {
  if (!window.MediaRecorder) return null;
  for (const m of ['video/mp4;codecs=avc1.640028,mp4a.40.2', 'video/mp4;codecs=avc1,mp4a.40.2', 'video/mp4', 'video/webm;codecs=vp9,opus', 'video/webm'])
    if (MediaRecorder.isTypeSupported(m)) return m;
  return '';
}
function stopStream() {
  pipeStop();
  if (C.stream) { C.stream.getTracks().forEach(x => x.stop()); C.stream = null; C.stoppedAt = Date.now(); }
  C.out = null;
  const v = $('#live'); if (v && v.srcObject) v.srcObject = null;
}
// 网页里裁画面：相机给的方向/比例和你选的不一样（比如要竖屏它给横的），或者要 2 倍但镜头不让网页调焦距，
// 就把摄像头画面中间那块画到一张画布上，录的是画布（最长边 1920，720p 档 1280）。
const CP = { cv: null, raf: 0, vfc: 0, track: null };
function pipeStop() {
  const v = $('#live');
  if (CP.vfc && v && v.cancelVideoFrameCallback) v.cancelVideoFrameCallback(CP.vfc);
  if (CP.raf) cancelAnimationFrame(CP.raf);
  if (CP.track) CP.track.stop();
  if (CP.cv) CP.cv.remove();
  if (v) v.classList.remove('src');
  CP.cv = null; CP.raf = 0; CP.vfc = 0; CP.track = null;
}
function pipeStart(v, aspect, dz, cap) {
  if (!HTMLCanvasElement.prototype.captureStream) return null;
  const box = () => {   // 每一帧按当前画面大小算：取中间、按比例、再按 2 倍缩小一半
    const vw = v.videoWidth, vh = v.videoHeight; if (!vw || !vh) return null;
    let cw = vw, ch = vh; if (vw / vh > aspect) cw = vh * aspect; else ch = vw / aspect;
    cw /= dz; ch /= dz; return { sx: (vw - cw) / 2, sy: (vh - ch) / 2, cw, ch };
  };
  const b0 = box(); if (!b0) return null;
  const k = Math.min(1, cap / Math.max(b0.cw, b0.ch));
  const cv = document.createElement('canvas');
  cv.width = Math.round(b0.cw * k / 2) * 2; cv.height = Math.round(b0.ch * k / 2) * 2;
  cv.className = 'live' + (v.classList.contains('mirror') ? ' mirror' : '');
  const ctx = cv.getContext('2d');
  const draw = () => { const b = box(); if (b) try { ctx.drawImage(v, b.sx, b.sy, b.cw, b.ch, 0, 0, cv.width, cv.height); } catch (e) { } };
  draw();
  // 摄像头每来一帧画一次（同时数帧，录完报帧率）；有的手机原画面藏起来就不报新帧，那就跟着屏幕刷新画
  let last = 0;
  if (v.requestVideoFrameCallback) { const f = () => { last = performance.now(); C.frames++; draw(); CP.vfc = v.requestVideoFrameCallback(f); }; CP.vfc = v.requestVideoFrameCallback(f); }
  const g = () => { if (performance.now() - last > 150) draw(); CP.raf = requestAnimationFrame(g); }; CP.raf = requestAnimationFrame(g);
  let tr = null; try { tr = cv.captureStream(30).getVideoTracks()[0]; } catch (e) { }
  if (!tr) { if (CP.vfc && v.cancelVideoFrameCallback) v.cancelVideoFrameCallback(CP.vfc); cancelAnimationFrame(CP.raf); CP.vfc = 0; CP.raf = 0; return null; }
  v.after(cv); v.classList.add('src');
  CP.cv = cv; CP.track = tr;
  return { track: tr, w: cv.width, h: cv.height };
}
const waitMeta = v => new Promise(res => { if (v.videoWidth) return res(); const t = setTimeout(res, 3000); v.addEventListener('loadedmetadata', () => { clearTimeout(t); setTimeout(res, 50); }, { once: true }); });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const camRecording = () => !!(C.rec && C.rec.state === 'recording');
function camClose() {
  C.seq++;   // 还在开的摄像头作废
  if (camRecording()) { try { C.rec.stop(); } catch (e) { } }
  clearInterval(C.timer); stopStream();
  window.removeEventListener('resize', camRotate);
}
function camRotate() {   // 转了屏（横竖换了）：没在录就按新方向重开摄像头
  clearTimeout(C.rotT);
  C.rotT = setTimeout(() => { if (route.name === 'cam' && !camRecording() && (innerWidth > innerHeight) !== C.land) openCam().catch(camErr); }, 700);
}
const camSay = t => { const x = $('#caminfo'); if (x) x.textContent = t; };
// 向摄像头要画面。iPhone 17 的前置（方形传感器）竖着拿也只给网页横画面，网页再裁成竖的就只剩中间一窄条、像放大了。
// 所以要竖屏却拿到横的时，再试「方形」「4:3」，挑最高（竖着最宽）的那种再裁；挑中的记在这台设备上，下次直接用。
// iPhone 上反复关了又开摄像头，新画面常常出不来、网页就卡住（WebKit 的老毛病）。所以：
//   试画面只在同一路摄像头上改尺寸（applyConstraints），不再关了重开；
//   真要重开（换前后、换横竖）时先空 0.6 秒；每一步都有时限，画面没出来就重开一次，再不行就说清楚怎么办。
const camAudio = { echoCancellation: false, noiseSuppression: false, autoGainControl: false };
const camKey = vert => `${C.facing}-${vert ? 'v' : 'h'}-${LS.get('camQ', '4k')}-${innerWidth > innerHeight ? 'l' : 'p'}`;
// 等画面真的出来（有尺寸、开始走帧），最多 ms 毫秒；出来了返回 true
function camFrames(v, ms) {
  return new Promise(res => {
    let done = false;
    const fin = ok => { if (!done) { done = true; clearTimeout(t); res(ok); } };
    const t = setTimeout(() => fin(!!v.videoWidth && v.readyState >= 2), ms);
    if (v.requestVideoFrameCallback) { v.requestVideoFrameCallback(() => fin(true)); return; }
    const chk = () => { if (done) return; if (v.videoWidth && v.readyState >= 2) fin(true); else setTimeout(chk, 100); };
    chk();
  });
}
// 打开摄像头（会先关掉旧的）。返回画面尺寸；这次打开已经作废（换了别的设置、离开了页面）返回 null
async function camGet(req, my) {
  for (let n = 0; n < 2; n++) {
    stopStream();
    const gap = (n ? 1200 : 600) - (Date.now() - C.stoppedAt); if (gap > 0) await sleep(gap);
    if (my !== C.seq || !$('#live')) return null;
    const slow = setTimeout(() => { if (my === C.seq) camSay('摄像头还没反应…第一次会问能不能用相机和麦克风，点「允许」；一直这样就在 Safari 里把这个网页划掉重开'); }, 6000);
    let s;
    try { s = await navigator.mediaDevices.getUserMedia({ video: Object.assign({ facingMode: C.facing, frameRate: { ideal: 30 } }, req), audio: camAudio }); }
    catch (err) { if (my !== C.seq) return null; throw err; }
    finally { clearTimeout(slow); }
    const v = $('#live');
    if (my !== C.seq || !v) { s.getTracks().forEach(x => x.stop()); return null; }
    C.stream = s; v.srcObject = s; v.play().catch(() => { });
    if (await camFrames(v, 4000)) return { w: v.videoWidth, h: v.videoHeight };
    if (my !== C.seq) return null;
    camSay('摄像头开了但没画面，正在重开一次…');
  }
  stopStream();
  throw new Error('开了两次都没有画面。请在 Safari 里把这个网页划掉（或关掉 Safari）再打开');
}
// 不关摄像头，只让它换一种尺寸（试方形、4:3 用）。换不了返回 null
async function camResize(req, my) {
  const v = $('#live'), tr = C.stream && C.stream.getVideoTracks()[0];
  if (!v || !tr || !tr.applyConstraints) return null;
  const old = v.videoWidth + 'x' + v.videoHeight;
  try { await Promise.race([tr.applyConstraints(Object.assign({ frameRate: { ideal: 30 } }, req)), sleep(4000).then(() => { throw new Error('慢'); })]); }
  catch (e) { return null; }
  if (my !== C.seq) return null;
  const s = tr.getSettings ? tr.getSettings() : {};
  const same = s.width && s.height && (s.width + 'x' + s.height === old || s.height + 'x' + s.width === old);
  if (!same) await new Promise(res => { const t = setTimeout(res, 1500); v.addEventListener('resize', () => { clearTimeout(t); setTimeout(res, 80); }, { once: true }); });
  await camFrames(v, 1500);
  return v.videoWidth ? { w: v.videoWidth, h: v.videoHeight } : null;
}
async function openCam() {
  const my = ++C.seq;
  pipeStop();
  const q = LS.get('camQ', '4k');
  const long = q === '720' ? 1280 : q === '1080' ? 1920 : 3840, short = q === '720' ? 720 : q === '1080' ? 1080 : 2160;
  const vert = LS.get('camOri', 'v') === 'v', zoom = +LS.get('camZoom', 1) || 1, aspect = vert ? 9 / 16 : 16 / 9;
  C.land = innerWidth > innerHeight;
  // 打分：要竖屏看「高/宽」，要横屏看「宽/高」，越大越好（到 16:9 就封顶）；裁出来太小（长边不到 960）的不要
  const floor = q === '720' ? 640 : 960;
  const score = d => {
    if (!d || !d.w || !d.h) return -1;
    const longSide = vert ? Math.min(d.h, d.w * 16 / 9) : Math.min(d.w, d.h * 16 / 9);
    return longSide < floor ? 0 : Math.min(16 / 9, vert ? d.h / d.w : d.w / d.h);
  };
  const fits = LS.get('camFit2', {}), key = camKey(vert), fit = fits[key];
  const first = fit || { width: { ideal: vert ? short : long }, height: { ideal: vert ? long : short }, aspectRatio: { ideal: aspect } };
  const tell = (r, d) => `要 ${r.width.ideal}×${r.height.ideal}${r.aspectRatio ? '（比例 ' + (+r.aspectRatio.ideal).toFixed(2) + '）' : ''} → ${d ? '给 ' + d.w + '×' + d.h : '换不了'}`;
  camSay('正在打开摄像头…');
  C.diag = [];
  let cur = { req: first, d: await camGet(first, my) }; if (!cur.d) return;
  C.diag.push(tell(first, cur.d));
  if (!fit) {
    let best = cur;
    if (score(cur.d) < 16 / 9 * 0.99) {
      const sq = q === '720' ? 960 : 1920, tq = q === '720' ? [1280, 960] : [1920, 1440];
      const tries = [[sq, sq, 1], [tq[0], tq[1], 4 / 3], [tq[1], tq[0], 3 / 4], [1440, 1080, 4 / 3], [1080, 1440, 3 / 4]];   // 方形、4:3、3:4
      const t0 = Date.now();
      for (let i = 0; i < tries.length && Date.now() - t0 < 15000; i++) {
        const [w, h, ar] = tries[i];
        camSay(`相机给的画面是横的，正在找竖着最宽的画面（第 ${i + 1}/${tries.length} 种，只有第一次要试）…`);
        const req = { width: { ideal: w }, height: { ideal: h }, aspectRatio: { ideal: ar } };
        const d = await camResize(req, my);
        if (my !== C.seq) return;
        C.diag.push(tell(req, d));
        if (!d) continue;
        cur = { req, d };
        if (score(d) > score(best.d) + 0.01) best = cur;
        if (score(best.d) >= 16 / 9 * 0.99) break;
      }
      if (best !== cur) { const d = await camResize(best.req, my); if (my !== C.seq) return; cur = { req: best.req, d: d || cur.d }; }
    }
    fits[key] = best.req; LS.set('camFit2', fits);
  }
  if (my !== C.seq) return;
  C.narrow = vert ? cur.d.w > cur.d.h * 1.03 : cur.d.h > cur.d.w * 1.03;   // 找完了还是横的（要竖屏时）
  if (PR.p && PR.p.gate) PR.p.gate.unhook();   // 换了摄像头：下次滚屏重新接上新的麦克风
  const v = $('#live'); if (!v) return stopStream();
  v.classList.toggle('mirror', C.facing === 'user');
  const tr = C.stream.getVideoTracks()[0];
  // 2 倍：镜头肯让网页调焦距就用镜头（画质不掉），不肯就网页里裁
  let lens = false;
  try {
    const caps = tr && tr.getCapabilities ? tr.getCapabilities() : {};
    if (caps.zoom && caps.zoom.max >= 2) { lens = true; if (zoom !== 1) await Promise.race([tr.applyConstraints(Object.assign({ frameRate: { ideal: 30 } }, cur.req, { advanced: [{ zoom: Math.max(caps.zoom.min || 1, Math.min(caps.zoom.max, zoom)) }] })), sleep(3000)]); }
  } catch (e) { lens = false; }
  await waitMeta(v);
  if (my !== C.seq) return;
  const vw = v.videoWidth || 0, vh = v.videoHeight || 0;
  const off = vw && vh ? Math.abs(vw / vh - aspect) / aspect : 0;   // 相机给的比例和要的差多少
  let w = vw, h = vh, how = '';
  C.out = C.stream;
  if (off > 0.03 || (zoom > 1 && !lens)) {
    const p = pipeStart(v, aspect, lens ? 1 : zoom, q === '720' ? 1280 : 1920);
    if (p) { C.out = new MediaStream([p.track, ...C.stream.getAudioTracks()]); w = p.w; h = p.h; const shape = vh > vw * 1.03 ? '竖' : vw > vh * 1.03 ? '横' : '方'; how = shape !== (vert ? '竖' : '横') ? `相机给的是 ${vw}×${vh}（${shape}的），网页裁成${vert ? '竖' : '横'}的` : zoom > 1 && !lens ? '2 倍是网页裁的' : '网页按比例裁过'; if (zoom > 1 && !lens && !how.startsWith('2')) how += '，2 倍也是网页裁的'; }
    else how = '这个浏览器裁不了画面，按相机给的录';
  }
  C.w = w; C.h = h;
  const px = (w || 1080) * (h || 1920);
  C.bps = px >= 3840 * 2160 * 0.9 ? 24e6 : px >= 1920 * 1080 * 0.9 ? 10e6 : 5e6;
  const s = tr && tr.getSettings ? tr.getSettings() : {};
  try {
    const cp = tr && tr.getCapabilities ? tr.getCapabilities() : {};
    const rg = x => x && x.max ? `${x.min != null ? +(+x.min).toFixed(2) : '?'}–${+(+x.max).toFixed(2)}` : '没说';
    C.diag.push(`相机说能给：宽 ${rg(cp.width)}，高 ${rg(cp.height)}，比例 ${rg(cp.aspectRatio)}，焦距 ${rg(cp.zoom)}`);
  } catch (e) { }
  const dg = $('#camdiag'); if (dg) dg.textContent = '相机信息（发我截图用）：' + C.diag.join('；') + `；网页版本 ${APP_V}`;
  const less = q === '4k' && !CP.cv && Math.max(s.width || vw, s.height || vh) < 3800 ? '（这台设备网页里最高只给到这些）' : '';
  const info = $('#caminfo');
  if (info) info.textContent = `${w || '?'}×${h || '?'} ${vert ? '竖屏' : '横屏'}${s.frameRate ? ' ' + Math.round(s.frameRate) + ' 帧' : ''}${zoom > 1 ? ' 2×' + (lens ? '（镜头）' : '') : ''} · ${C.facing === 'user' ? '前置' : '后置'}${less}${how ? ' · ' + how : ''}${C.narrow ? ' · iPhone 只给网页横画面，竖着只能裁中间；要更宽请选横屏，或用相机 App 录' : ''} · 字只在屏幕上，不会录进视频 · 网页 ${APP_V}`;
}
function pageCam(el) {
  const t = M.byId[route.arg];
  if (!t) { location.hash = 'today'; return; }
  const mime = pickMime();
  el.innerHTML = `<div class="cam">
    <video class="live" id="live" playsinline muted autoplay></video>
    <div class="prompter" id="prompter"><div class="face hidden"></div><div class="readline"></div><div class="fade-top"></div><div class="fade-bot"></div><div class="prompter-inner"></div><div class="pst"></div></div>
    <div class="pr-bar">
      <div class="r"><a class="x" href="#t/${esc(t.id)}">✕</a><div class="ttl">${whoTags(t)}${esc(t.id)} · ${esc(coverOf(t))}</div><span class="left" id="ctime">0:00</span></div>
      <div class="more ${LS.get('camMore', false) ? '' : 'hidden'}" id="cmore">${promptSettings('cam')}<div class="small" id="camdiag" style="color:#8b919c;line-height:1.5"></div><button class="btn sm" id="camrefit">重新找最宽的画面</button></div>
      <div class="r camopts"><div class="seg" id="cori">${[['v', '竖屏'], ['h', '横屏']].map(([v, l]) => `<button data-v="${v}" class="${LS.get('camOri', 'v') === v ? 'on' : ''}">${l}</button>`).join('')}</div>
        <div class="seg" id="czoom">${[['1', '1×'], ['2', '2×']].map(([v, l]) => `<button data-v="${v}" class="${String(LS.get('camZoom', 1)) === v ? 'on' : ''}">${l}</button>`).join('')}</div></div>
      <div class="r shootrow">
        <div class="side"><button class="btn" id="cflip">⟲ ${C.facing === 'user' ? '后置' : '前置'}</button><button class="btn" id="cmorebtn">⋯</button></div>
        <button class="shoot" id="cshoot" aria-label="开始录"></button>
        <div class="side right"><button class="btn" id="cplay">▶ 滚屏</button></div>
      </div>
      <div class="info" id="caminfo" style="text-align:center">正在打开摄像头…</div>
    </div></div>`;
  if (mime === null || !navigator.mediaDevices) { $('#caminfo').textContent = '这个浏览器不能在网页里录像，请用「开录·用相机」'; return; }
  const pr = PR.p = new Prompter($('#prompter'), { fontKey: 'camFont', strip: () => true });
  pr.setBlocks(promptBlocks(t)); applyFace(pr.box);
  pr.onchange = () => { $('#cplay').textContent = pr.playing ? '❚❚ 暂停' : '▶ 滚屏'; voiceStat(pr); };
  pr.onvoice = () => voiceStat(pr);
  const go = async () => { if (pr.playing) return pr.pause(); primeGate(pr); await startPlay(pr, C.stream); };
  pr.ontap = go;
  $('#cplay').addEventListener('click', go);
  bindPromptSettings($('#cmore'), pr, 'cam', () => C.stream);
  $('#cmorebtn').addEventListener('click', () => { const on = !LS.get('camMore', false); LS.set('camMore', on); $('#cmore').classList.toggle('hidden', !on); });
  $('#cflip').addEventListener('click', async () => {
    if (camRecording()) return toast('正在录，先停下', 'err');
    C.facing = C.facing === 'user' ? 'environment' : 'user'; LS.set('facing', C.facing);
    $('#cflip').textContent = '⟲ ' + (C.facing === 'user' ? '后置' : '前置');
    try { await openCam(); } catch (err) { camErr(err); }
  });
  $('#cshoot').addEventListener('click', async () => {
    if (camRecording()) return camStop(t);
    if (!C.stream) return toast('摄像头还没打开', 'err');
    primeGate(pr);
    pr.pause(); pr.seek(0);
    $('#cmore').classList.add('hidden');   // 录的时候把设置收起来，少挡画面
    await countdown($('.cam'));
    C.chunks = [];
    try {
      C.rec = new MediaRecorder(C.out || C.stream, Object.assign(mime ? { mimeType: mime } : {}, { videoBitsPerSecond: C.bps, audioBitsPerSecond: 160000 }));
    } catch (err) { return toast('开不了录像：' + err.message, 'err'); }
    C.rec.ondataavailable = e => { if (e.data && e.data.size) C.chunks.push(e.data); };
    C.rec.onstop = () => camReview(t);
    C.rec.start(1000);
    camCount();
    C.mark = await startMark(t, 'web');
    C.t0 = Date.now();
    $('#cshoot').classList.add('stop');
    clearInterval(C.timer); C.timer = setInterval(() => { const x = $('#ctime'); if (x) x.innerHTML = `<span class="recdot"></span>${fmtSec((Date.now() - C.t0) / 1000)}`; }, 500);
    await startPlay(pr, C.stream);
  });
  const camOpt = (id, key, conv) => $('#' + id).addEventListener('click', e => {
    const b = e.target.closest('button[data-v]'); if (!b) return;
    if (camRecording()) return toast('正在录，停下来再换', 'err');
    LS.set(key, conv(b.dataset.v)); $$('#' + id + ' button').forEach(x => x.classList.toggle('on', x === b));
    openCam().catch(camErr);
  });
  $('#camrefit').addEventListener('click', () => { if (camRecording()) return; LS.set('camFit2', {}); openCam().catch(camErr); });
  camOpt('cori', 'camOri', v => v);
  camOpt('czoom', 'camZoom', v => +v);
  window.addEventListener('resize', camRotate);
  openCam().catch(camErr);
  wake(true);
}
function camCount() {   // 数录像时摄像头每秒来几帧（裁画面时画布那边已经在数）
  C.frames = 0; C.f0 = Date.now(); const v = $('#live');
  if (CP.cv || !v || !v.requestVideoFrameCallback) return;
  const f = () => { if (!camRecording()) return; C.frames++; v.requestVideoFrameCallback(f); };
  v.requestVideoFrameCallback(f);
}
function camErr(err) {
  const x = $('#caminfo');
  const why = err && err.name === 'NotAllowedError' ? '没给摄像头和麦克风权限：Safari 地址栏左边「大小」→ 网站设置 → 相机、麦克风选允许' : '摄像头打不开：' + (err && err.message || err);
  if (x) x.textContent = why; else toast(why, 'err');
}
async function camStop() {
  clearInterval(C.timer);
  const secs = (Date.now() - (C.f0 || C.t0)) / 1000; C.fps = C.frames && secs > 1 ? Math.round(C.frames / secs) : 0;
  if (PR.p) PR.p.pause();
  if (C.mark) { await endMark(C.mark.mk); }
  try { C.rec.stop(); } catch (e) { }
  const b = $('#cshoot'); if (b) b.classList.remove('stop');
  const m = $('#cmore'); if (m) m.classList.toggle('hidden', !LS.get('camMore', false));
}
function camReview(t) {
  const type = (C.rec && C.rec.mimeType) || (C.chunks[0] && C.chunks[0].type) || 'video/mp4';
  C.blob = new Blob(C.chunks, { type }); C.chunks = [];
  if (C.url) URL.revokeObjectURL(C.url);
  C.url = URL.createObjectURL(C.blob);
  const mk = C.mark && C.mark.mk;
  const ext = /mp4/.test(type) ? 'mp4' : 'webm';
  const d = new Date(); const name = `${t.id}_${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}.${ext}`;
  const box = document.createElement('div'); box.className = 'review';
  box.innerHTML = `<div class="row" style="border:0;color:#fff"><b>${esc(coverOf(t))}</b><span class="muted small">${C.w && C.h ? C.w + '×' + C.h + ' · ' : ''}${C.fps ? '每秒 ' + C.fps + ' 帧 · ' : ''}${(C.blob.size / 1e6).toFixed(0)} MB · ${fmtSec((Date.now() - C.t0) / 1000)}</span></div>
    <video src="${C.url}" controls playsinline></video>
    <div class="btns"><button class="btn gold" id="rsave">存到相册</button></div>
    <div class="btns"><button class="btn" id="rredo">重录</button><button class="btn" id="rdrop">不要了</button></div>
    <div class="small" style="color:#9aa">存好以后，回去插线时会和相机录的一样拉到电脑上，按时间归到 ${esc(t.id)}。</div>`;
  document.body.appendChild(box);
  const done = () => { box.remove(); if (C.url) { URL.revokeObjectURL(C.url); C.url = ''; } C.blob = null; C.mark = null; };
  $('#rsave', box).addEventListener('click', async () => {
    const file = new File([C.blob], name, { type });
    try {
      if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], title: name }); toast('在弹出来的菜单里选「存储视频」就进相册了', 'ok'); }
      else { const a = document.createElement('a'); a.href = C.url; a.download = name; a.click(); toast('已下载到「文件」App 的下载里', 'ok'); }
    } catch (err) { if (err.name !== 'AbortError') toast('没存成：' + err.message, 'err'); }
  });
  $('#rredo', box).addEventListener('click', async () => { if (mk) await voidMark(mk); done(); toast('上一遍作废了，可以再录', 'ok'); });
  $('#rdrop', box).addEventListener('click', async () => { if (!confirm('这一遍不要了？（视频没存的话就没了）')) return; if (mk) await voidMark(mk); done(); location.hash = 't/' + t.id; });
}

// ---------- 记录 ----------
function pageLog(el) {
  const ms = marksAll();
  const byDay = {};
  ms.forEach(m => { (byDay[dayOf(m.t0)] = byDay[dayOf(m.t0)] || []).push(m); });
  const gh = A.data && A.data.gh;
  const n = pendCount();
  el.innerHTML = topBar('开录记录', `${ms.filter(m => !m.void).length} 次 · ${n ? n + ' 件待传' : '都传到电脑了'}`) + `<div class="wrap">
    ${!gh || !gh.token ? `<div class="note">这些记录只存在这台${esc(devName())}上，给自己看。回家插线后，电脑听视频内容认是哪一条。（想让开录时间也传回电脑，在电脑工作台「手机看稿」页打开「开录传回电脑」。）</div>` : ''}
    ${A.pushErr ? `<div class="note">${esc(A.pushErr)}</div>` : ''}
    ${n && gh && gh.token ? `<button class="btn block" data-act="push" style="margin-bottom:12px">现在传 ${n} 件到电脑</button>` : ''}
    ${Object.keys(byDay).sort().reverse().map(d => `<div class="card"><h2>${md2(d)} 周${wd(d)} <span class="n">${byDay[d].filter(m => !m.void).length} 次</span></h2><div class="marks">${byDay[d].map(markRow).join('')}</div></div>`).join('') || '<div class="card"><div class="empty">还没有。打开一条，点「开录」就会记在这里。</div></div>'}
    <div class="small muted" style="padding:0 4px">「已进电脑」= Mac 已经按时间（或听内容）把视频归到这条了。「等插线拉视频」= 记录到了电脑，视频还在手机上：用线插到 Mac、解锁一下就自动拉。</div>
  </div>`;
}
function pickTopic(title, cb) {
  const d = today();
  const near = allItems().filter(t => t.eff && t.eff >= addDays(d, -21) && t.eff <= addDays(d, 14)).sort((a, b) => (a.eff < b.eff ? -1 : 1));
  const sh = $('#sheet');
  sh.innerHTML = `<div class="box"><h3>${esc(title)}</h3><input class="search" id="pk-q" placeholder="搜编号或封面字">
    <div class="pick" id="pk-list"></div><div class="btns"><button class="btn" data-act="sheetclose">取消</button></div></div>`;
  sh.classList.remove('hidden');
  const draw = () => {
    const q = $('#pk-q').value.trim().toLowerCase();
    const xs = (q ? allItems().filter(t => [t.id, t.cover, t.title].join(' ').toLowerCase().includes(q)) : near).slice(0, 60);
    $('#pk-list').innerHTML = xs.map(t => `<div class="row" data-pick="${esc(t.id)}"><div class="d">${t.eff ? `<b>${md2(t.eff)}</b>` : '<b>备用</b>'}</div><div class="m"><div class="c">${esc(coverOf(t))}${whoTags(t)}</div><div class="t">${esc(t.id)} · ${esc(t.title || '')}</div></div></div>`).join('');
  };
  $('#pk-q').addEventListener('input', draw);
  $('#pk-list').addEventListener('click', e => { const r = e.target.closest('[data-pick]'); if (!r) return; closeSheet(); cb(M.byId[r.dataset.pick]); });
  draw();
}
function fixSheet(mk) {
  const m = marksAll().find(x => x.mk === mk); if (!m) return;
  const sh = $('#sheet');
  sh.innerHTML = `<div class="box"><h3>${md2(dayOf(m.t0))} ${hm(m.t0)} 这次开录</h3><div class="small muted">现在记的是 ${esc(m.label || m.id)}（${esc(m.id)}）</div>
    <div class="btns" style="margin-top:14px"><button class="btn" data-act="mvoid" data-mk="${esc(mk)}">这次不算</button><button class="btn pri" data-act="mre" data-mk="${esc(mk)}">其实录的是别的题</button></div>
    <div class="btns" style="margin-top:8px"><button class="btn" data-act="sheetclose">取消</button></div></div>`;
  sh.classList.remove('hidden');
}

// ---------- 设置 ----------
function pageSet(el) {
  const gh = (A.data && A.data.gh) || {};
  const shoot = A.data && A.data.shoot;
  el.innerHTML = topBar('设置', '') + `<div class="wrap">
    <div class="card"><h2>数据</h2>
      <div class="small">电脑上更新于 ${esc(A.data && A.data.gen || '')}，${A.offline ? '现在没网，用的是存在这台设备上的一份' : '取自 ' + esc(A.via)}。</div>
      <div class="small muted">开录记录：${gh.token ? '会自动传回电脑' + (pendCount() ? `，还有 ${pendCount()} 件没传` : '') : '只存在这台设备上（电脑那边没打开「开录传回电脑」）'}。</div>
      <div class="btns" style="display:flex;gap:8px;margin:10px 0 4px"><button class="btn sm" data-act="refresh">立即刷新</button></div></div>
    <div class="card"><h2>这台设备</h2>
      <label class="small">名字（记录里分得清是手机还是平板录的）<input class="search" id="s-dev" value="${esc(devName())}"></label>
      <label class="small">打开相机的快捷指令名（可选）<input class="search" id="s-sc" placeholder="比如：口播开相机" value="${esc(LS.get('shortcut', ''))}"></label>
      <div class="small muted">填了以后点「开录·用相机」会顺手跑这个快捷指令。快捷指令里只放一个动作「打开相机」，模式选「视频」。不填也行：按手机侧面的相机控制键一样。</div></div>
    <div class="card"><h2>边看边录</h2>
      <div class="seg" style="margin-top:4px">${[['4k', '4K（设备给多少用多少）'], ['1080', '1080p'], ['720', '720p（省空间）']].map(([k, l]) => `<button data-q="${k}" class="${LS.get('camQ', '4k') === k ? 'on' : ''}">${l}</button>`).join('')}</div>
      <div class="small muted">网页里直接录：提词贴在屏幕最上面、靠近前置摄像头，露几行、宽多宽、说话才滚、听众头像都在录制页「⋯」里调。4K 开不开得出来看设备，录制页最下面会写实际画质。字只在屏幕上，不会录进视频。</div></div>
    ${shoot ? `<details class="card md"><summary>拍摄要求（每次开拍前看一眼）</summary>${md(shoot)}</details>` : ''}
    <div class="card"><h2>退出</h2><div class="small muted">删掉这台设备上存的看稿密码和文案（开录记录没传完的也会丢）。</div>
      <button class="btn sm" data-act="logout" style="margin-top:8px">退出并清掉</button></div>
    <div class="small muted" style="text-align:center;margin:10px 0">口播看稿 · 运营台手机版 v1（2026-12-07）</div>
  </div>`;
  $('#s-dev').addEventListener('change', e => { LS.set('dev', e.target.value.trim()); toast('记下了', 'ok'); });
  $('#s-sc').addEventListener('change', e => { LS.set('shortcut', e.target.value.trim()); toast('记下了', 'ok'); });
  $$('[data-q]', el).forEach(b => b.addEventListener('click', () => { LS.set('camQ', b.dataset.q); $$('[data-q]', el).forEach(x => x.classList.toggle('on', x === b)); }));
}

// ---------- 小窗提词（配手机自带相机录） ----------
// iPhone 网页叠不到相机上，只有「画中画小窗」能浮在相机上面。网页在手机上把稿子现做成一段匀速滚动的字幕视频
// （文字不出手机），放进画中画；相机录的是镜头，小窗不会录进去。说话才滚做不到（相机打开时网页在后台），
// 只能匀速：开始前调好语速，小窗上可以暂停、退 15 秒。录像用相机自己的：30 帧、4K、人像、电影模式都在。
const PIP = { W: 960, H: 720, fps: 30, v: null, url: '', key: '', secs: 0, seq: 0 };
const pipCan = () => !!(window.VideoEncoder && window.VideoFrame);
const pipLead = () => +LS.get('pipLead', 3);
const BB = (...xs) => { let n = 0; for (const x of xs) n += x.length; const o = new Uint8Array(n); let p = 0; for (const x of xs) { o.set(x, p); p += x.length; } return o; };
const U8 = (...a) => new Uint8Array(a);
const U16 = n => U8(n >> 8 & 255, n & 255);
const U32 = n => U8(n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255);
// 一段话拆成能折行的小块：中文一个字一块，英文一个词（带后面的空格）一块；**粗体** 和 〔标记〕 换颜色
function pipTokens(text) {
  const out = []; let bold = false, mark = false;
  for (const m of String(text).matchAll(/\*\*|[A-Za-z0-9][A-Za-z0-9'’\-.,!?;:%/&)"”]*\s*|\s+|[\s\S]/gu)) {
    const s = m[0];
    if (s === '**') { bold = !bold; continue; }
    if (s === '〔') mark = true;
    out.push({ s, st: mark ? 'mark' : bold ? 'bold' : '' });
    if (s === '〕') mark = false;
  }
  return out;
}
const NOHEAD = /^[，。、；：！？）」』”’,.!?;:)\]》〕]/;
function pipWrap(ctx, toks, maxW) {
  const lines = []; let cur = [], w = 0;
  for (const tk of toks) {
    const sp = /^\s+$/.test(tk.s);
    if (sp && !cur.length) continue;
    const tw = ctx.measureText(tk.s).width, tw0 = ctx.measureText(tk.s.trimEnd()).width;
    if (w + tw0 > maxW && cur.length && !NOHEAD.test(tk.s)) { lines.push(cur); cur = []; w = 0; if (sp) continue; }
    cur.push({ s: tk.s, st: tk.st, x: w }); w += tw;
  }
  if (cur.length) lines.push(cur);
  return lines;
}
const PIP_ZH = '-apple-system, "PingFang SC", "Hiragino Sans GB", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif';
function pipLayout(ctx, blocks, lines) {
  const { W, H } = PIP, lineH = H / lines, base = lineH / LINE_H;
  const padX = Math.round(W * 0.05), maxW = W - padX * 2;
  const out = [], bl = []; let y = 0;
  blocks.forEach((b, i) => {
    const fs = Math.round(b.type === 'tr' ? base * 0.62 : base);
    const font = b.type === 'en' ? `${fs}px Georgia, "Times New Roman", serif` : `${fs}px ${PIP_ZH}`;
    ctx.font = font;
    const lh = fs * LINE_H, y0 = y;
    y += b.type === 'tr' ? 0 : fs * 0.28;
    for (const ln of pipWrap(ctx, pipTokens(b.text), maxW)) { out.push({ y, lh, fs, font, type: b.type, toks: ln, bi: i }); y += lh; }
    y += fs * 0.28;
    bl.push({ y0, y1: y });
  });
  return { lines: out, blocks: bl, padX, base };
}
// 每段按字数和语速分到时间（和提词页同一套估算：英文慢、段间停一下），读线匀速走过这一段
function pipTimeline(blocks, lay, cpm, lead) {
  const seg = []; let t = lead;
  blocks.forEach((b, i) => { const { u, pause } = units(b); const d = Math.max(0.4, (u / (BASE_CPM / 60) + pause) * BASE_CPM / cpm); seg.push({ t0: t, t1: t + d, y0: lay.blocks[i].y0, y1: lay.blocks[i].y1 }); t += d; });
  return { seg, end: t };
}
function pipY(tl, t) {
  const sg = tl.seg; if (!sg.length) return 0;
  if (t <= sg[0].t0) return sg[0].y0;
  for (const s of sg) if (t < s.t1) return s.y0 + (s.y1 - s.y0) * (t - s.t0) / (s.t1 - s.t0);
  return sg[sg.length - 1].y1;
}
function pipDraw(ctx, lay, tl, t, dur, grad) {
  const { W, H } = PIP, readY = Math.round(H * 0.3);
  ctx.globalAlpha = 1; ctx.fillStyle = '#000'; ctx.fillRect(0, 0, W, H);
  const y = pipY(tl, t), off = readY - y;
  const cb = lay.blocks.findIndex(b => y >= b.y0 && y < b.y1);
  for (const ln of lay.lines) {
    const top = ln.y + off; if (top > H || top + ln.lh < 0) continue;
    ctx.font = ln.font; ctx.globalAlpha = ln.bi === cb ? 1 : 0.42;
    const by = top + ln.lh / 2 + ln.fs * 0.36;
    for (const tk of ln.toks) {
      ctx.fillStyle = tk.st === 'bold' ? '#6fd0ff' : tk.st === 'mark' ? '#d9ccff' : ln.type === 'en' ? '#ffd65c' : ln.type === 'tr' ? '#a9b4c2' : '#f4f4f6';
      ctx.fillText(tk.s, lay.padX + tk.x, by);
    }
  }
  ctx.globalAlpha = 1;
  ctx.fillStyle = grad.top; ctx.fillRect(0, 0, W, 36);
  ctx.fillStyle = grad.bot; ctx.fillRect(0, H - 60, W, 60);
  ctx.fillStyle = 'rgba(111,208,255,.35)'; ctx.fillRect(0, readY - 1, W, 2);
  ctx.fillStyle = '#6fd0ff'; ctx.beginPath(); ctx.moveTo(6, readY - 13); ctx.lineTo(24, readY); ctx.lineTo(6, readY + 13); ctx.fill();
  const lead = tl.seg.length ? tl.seg[0].t0 : 0;
  if (t < lead) {   // 开头倒数
    const big = Math.min(150, readY - 40);   // 写在读线上面那块空地方，不压字
    ctx.font = `bold ${big}px ${PIP_ZH}`; ctx.fillStyle = '#ffd65c'; ctx.textAlign = 'right';
    ctx.fillText(String(Math.ceil(lead - t)), W - 36, readY - 24); ctx.textAlign = 'left';
  }
  if (t >= tl.end) { ctx.font = `${Math.round(lay.base)}px ${PIP_ZH}`; ctx.fillStyle = '#ffd65c'; ctx.textAlign = 'center'; ctx.fillText('— 完 —', W / 2, readY + lay.base * 1.6); ctx.textAlign = 'left'; }
  ctx.font = `28px ${PIP_ZH}`; ctx.fillStyle = '#8b919c'; ctx.textAlign = 'right';
  ctx.fillText('剩 ' + fmtSec(Math.max(0, tl.end - t)), W - 16, H - 16); ctx.textAlign = 'left';
}
// Annex B（00 00 01 分隔）拆成一个个 NAL
function pipNals(b) {
  const out = []; let i = 0, s = -1;
  while (i + 3 <= b.length) {
    if (b[i] === 0 && b[i + 1] === 0 && (b[i + 2] === 1 || (b[i + 2] === 0 && b[i + 3] === 1))) {
      const k = b[i + 2] === 1 ? 3 : 4; if (s >= 0) out.push(b.subarray(s, i)); i += k; s = i;
    } else i++;
  }
  if (s >= 0) out.push(b.subarray(s));
  return out;
}
// 拼一个最简单的 MP4：一条 H.264 视频轨，moov 在前
function pipMp4(sm, avcC, W, H, TS) {
  const s4 = s => U8(...[...s].map(c => c.charCodeAt(0)));
  const box = (t, ...xs) => { const b = BB(...xs); return BB(U32(8 + b.length), s4(t), b); };
  const full = (t, v, f, ...xs) => box(t, U8(v, f >> 16 & 255, f >> 8 & 255, f & 255), ...xs);
  const Z = n => new Uint8Array(n);
  const mx = BB(U32(0x10000), U32(0), U32(0), U32(0), U32(0x10000), U32(0), U32(0), U32(0), U32(0x40000000));
  const total = sm.reduce((a, s) => a + s.dur, 0), ms = Math.round(total * 1000 / TS);
  const runs = []; for (const s of sm) { const r = runs[runs.length - 1]; if (r && r[1] === s.dur) r[0]++; else runs.push([1, s.dur]); }
  const keys = []; sm.forEach((s, i) => { if (s.key) keys.push(i + 1); });
  const avc1 = box('avc1', Z(6), U16(1), Z(16), U16(W), U16(H), U32(0x480000), U32(0x480000), U32(0), U16(1), Z(32), U16(0x18), U16(0xffff), box('avcC', avcC));
  const moov = off => box('moov',
    full('mvhd', 0, 0, U32(0), U32(0), U32(1000), U32(ms), U32(0x10000), U16(0x100), Z(10), mx, Z(24), U32(2)),
    box('trak',
      full('tkhd', 0, 3, U32(0), U32(0), U32(1), U32(0), U32(ms), Z(8), U16(0), U16(0), U16(0), U16(0), mx, U32(W << 16), U32(H << 16)),
      box('mdia',
        full('mdhd', 0, 0, U32(0), U32(0), U32(TS), U32(total), U16(0x55c4), U16(0)),
        full('hdlr', 0, 0, U32(0), s4('vide'), Z(12), s4('VideoHandler'), U8(0)),
        box('minf',
          full('vmhd', 0, 1, Z(8)),
          box('dinf', full('dref', 0, 0, U32(1), full('url ', 0, 1))),
          box('stbl',
            full('stsd', 0, 0, U32(1), avc1),
            full('stts', 0, 0, U32(runs.length), ...runs.map(r => BB(U32(r[0]), U32(r[1])))),
            full('stss', 0, 0, U32(keys.length), ...keys.map(U32)),
            full('stsc', 0, 0, U32(1), U32(1), U32(sm.length), U32(1)),
            full('stsz', 0, 0, U32(0), U32(sm.length), ...sm.map(s => U32(s.b.length))),
            full('stco', 0, 0, U32(1), U32(off)))))));
  const ftyp = box('ftyp', s4('isom'), U32(512), s4('isom'), s4('iso2'), s4('avc1'), s4('mp41'));
  const off = ftyp.length + moov(0).length + 8, data = sm.reduce((a, s) => a + s.b.length, 0);
  return new Blob([ftyp, moov(off), U32(8 + data), s4('mdat'), ...sm.map(s => s.b)], { type: 'video/mp4' });
}
// 把稿子做成滚动字幕视频（H.264 MP4）。在手机上编码，3 分钟的稿子一般十来秒
async function pipMake(blocks, opt, prog, alive) {
  const { W, H, fps } = PIP, TS = fps * 1000;
  const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
  const ctx = cv.getContext('2d', { alpha: false }); ctx.textBaseline = 'alphabetic';
  const lay = pipLayout(ctx, blocks, opt.lines), tl = pipTimeline(blocks, lay, opt.cpm, opt.lead);
  const grad = { top: ctx.createLinearGradient(0, 0, 0, 36), bot: ctx.createLinearGradient(0, H - 60, 0, H) };
  grad.top.addColorStop(0, '#000'); grad.top.addColorStop(1, 'rgba(0,0,0,0)'); grad.bot.addColorStop(0, 'rgba(0,0,0,0)'); grad.bot.addColorStop(1, '#000');
  const dur = tl.end + 3, n = Math.ceil(dur * fps);
  let cfg = null;
  for (const c of ['avc1.42E01F', 'avc1.4D401F', 'avc1.640028']) for (const fmt of ['avc', 'annexb']) {
    if (cfg) break;
    const x = { codec: c, width: W, height: H, bitrate: 1_000_000, framerate: fps, avc: { format: fmt } };
    try { if ((await VideoEncoder.isConfigSupported(x)).supported) cfg = x; } catch (e) { }
  }
  if (!cfg) throw new Error('这个浏览器编不了 H.264 视频');
  const out = []; let desc = null, bad = null;
  const enc = new VideoEncoder({
    output: (c, meta) => {
      const d = meta && meta.decoderConfig && meta.decoderConfig.description;
      if (d && !desc) desc = new Uint8Array(ArrayBuffer.isView(d) ? d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength) : d.slice(0));
      const b = new Uint8Array(c.byteLength); c.copyTo(b); out.push({ b, ts: c.timestamp, key: c.type === 'key' });
    },
    error: e => { bad = e; },
  });
  enc.configure(cfg);
  try {
    for (let i = 0; i < n; i++) {
      if (bad) throw bad;
      if (!alive()) return null;
      pipDraw(ctx, lay, tl, i / fps, dur, grad);
      const fr = new VideoFrame(cv, { timestamp: Math.round(i * 1e6 / fps), duration: Math.round(1e6 / fps) });
      enc.encode(fr, { keyFrame: i % (fps * 2) === 0 }); fr.close();
      while (enc.encodeQueueSize > 6) await sleep(4);
      if (i % 15 === 0) { prog(i / n); await sleep(0); }
    }
    await enc.flush();
  } finally { try { enc.close(); } catch (e) { } }
  if (bad) throw bad;
  if (!out.length) throw new Error('编出来是空的');
  // 编码器给的是 Annex B：自己拼 avcC、改成长度前缀
  let avcC = desc, sm;
  if (!avcC) {
    let sps = null, pps = null;
    sm = out.map(o => {
      const parts = [];
      for (const nal of pipNals(o.b)) {
        const ty = nal[0] & 31;
        if (ty === 7) { sps = sps || nal; continue; } if (ty === 8) { pps = pps || nal; continue; } if (ty === 9) continue;
        parts.push(U32(nal.length), nal);
      }
      return Object.assign({}, o, { b: BB(...parts) });
    });
    if (!sps || !pps) throw new Error('编码器没给 SPS/PPS');
    avcC = BB(U8(1, sps[1], sps[2], sps[3], 0xff, 0xe1), U16(sps.length), sps, U8(1), U16(pps.length), pps);
  } else sm = out;
  sm.forEach((s, i) => { const nx = sm[i + 1]; s.dur = Math.max(1, Math.round(((nx ? nx.ts : s.ts + 1e6 / fps) - s.ts) * TS / 1e6)); });
  return { blob: pipMp4(sm, avcC, W, H, TS), secs: dur, frames: sm.length };
}
function pagePip(el) {
  const t = M.byId[route.arg];
  if (!t) { location.hash = 'today'; return; }
  closeSheet();   // 这页自己有「录完了」，别让别的页弹出来的那张挡着
  const seg = (id, cur, opts) => `<div class="seg" id="${id}">${opts.map(([v, l]) => `<button data-v="${v}" class="${String(cur) === v ? 'on' : ''}">${l}</button>`).join('')}</div>`;
  el.innerHTML = topBar(`${t.id} · 小窗提词`, '', '#t/' + encodeURIComponent(t.id)) + `<div class="wrap pip">
    <div class="small muted" style="margin:2px 2px 10px">用手机自带的相机录（30 帧、4K、人像和电影模式都能用），稿子在画中画小窗里滚，浮在相机上面，不会录进视频。</div>
    <div class="pipbox" id="pipbox"><div class="pipwait" id="pipwait">正在准备…</div></div>
    <div class="row2"><button class="btn gold big" id="pipgo" disabled>⧉ 开小窗</button></div>
    <div id="pippend"></div>
    <div class="card"><div class="more" id="pipset">
      <div class="r"><label>语速 <input type="range" min="150" max="380" step="5" value="${P.cpm}" id="scpm"><span class="v" id="scpm-v">${P.cpm}</span></label></div>
      <div class="r"><label>行数 <input type="range" min="3" max="10" step="1" value="${P.lines}" id="slines"><span class="v" id="slines-v">${P.lines}</span></label></div>
      <div class="r"><span class="lab">开头倒数</span>${seg('slead', pipLead(), [['0', '不要'], ['3', '3 秒'], ['5', '5 秒'], ['8', '8 秒']])}</div>
      <div class="small muted">改了会自动重做小窗视频。语速按你平时说话调，和提词页是同一个。</div></div></div>
    <ol class="steps card">
      <li>点「开小窗」。小窗浮起来后，上滑回桌面，打开相机，切到「视频」。</li>
      <li>把小窗拖到屏幕最上面、靠近前置镜头；两根手指捏开能放大。</li>
      <li>先按相机的录像键，再点一下小窗、按 ▶，开头有倒数。小窗上能暂停、退 15 秒。</li>
      <li>录完回到这里点「录完了」，视频照常隔空投送或插线进电脑，按时间归到这条。</li>
    </ol></div>`;
  const box = $('#pipbox'), go = $('#pipgo'), wait = $('#pipwait');
  if (!pipCan()) { wait.textContent = '这台设备的浏览器做不了小窗视频（iPhone 要 iOS 17 以上的 Safari）。可以用「提词」页，或「开录·用相机」。'; return; }
  const blocks = promptBlocks(t);
  const make = async () => {
    const key = JSON.stringify([t.id, P.cpm, P.lines, pipLead(), blocks.map(b => b.text).join('\n').length, A.data && A.data.gen]);
    if (PIP.key === key && PIP.v) return show();
    const my = ++PIP.seq; go.disabled = true;
    if (PIP.v) { PIP.v.remove(); } box.innerHTML = ''; box.appendChild(wait); wait.textContent = '正在把稿子做成小窗视频… 0%';
    try {
      const r = await pipMake(blocks, { cpm: P.cpm, lines: P.lines, lead: pipLead() }, f => { if (my === PIP.seq) wait.textContent = `正在把稿子做成小窗视频… ${Math.round(f * 100)}%`; }, () => my === PIP.seq && route.name === 'pip');
      if (!r || my !== PIP.seq) return;
      if (PIP.url) URL.revokeObjectURL(PIP.url);
      PIP.url = URL.createObjectURL(r.blob); PIP.key = key; PIP.secs = r.secs;
      const v = document.createElement('video');
      v.className = 'pipv'; v.muted = true; v.playsInline = true; v.controls = true; v.preload = 'auto';
      v.setAttribute('playsinline', ''); v.setAttribute('muted', ''); v.setAttribute('autopictureinpicture', '');
      v.src = PIP.url; PIP.v = v;
      show();
    } catch (err) { if (my === PIP.seq) wait.textContent = '小窗视频没做成：' + (err && err.message || err); }
  };
  const show = () => {
    const v = PIP.v; if (!v || route.name !== 'pip') return;
    box.innerHTML = ''; box.appendChild(v);
    const cap = document.createElement('div'); cap.className = 'small muted'; cap.style.marginTop = '6px';
    cap.textContent = `做好了：${fmtSec(PIP.secs)} · 每秒 30 帧 · 语速 ${P.cpm} · ${P.lines} 行`;
    box.appendChild(cap);
    go.disabled = false;
  };
  let tm = 0; const later = () => { clearTimeout(tm); tm = setTimeout(make, 700); };
  const root = $('#pipset');
  $('#scpm', root).addEventListener('input', e => { P.cpm = +e.target.value; LS.set('cpm', P.cpm); $('#scpm-v', root).textContent = P.cpm; later(); });
  $('#slines', root).addEventListener('input', e => { P.lines = +e.target.value; LS.set('pLines', P.lines); $('#slines-v', root).textContent = P.lines; later(); });
  $('#slead', root).addEventListener('click', e => { const b = e.target.closest('button[data-v]'); if (!b) return; LS.set('pipLead', +b.dataset.v); $$('#slead button').forEach(x => x.classList.toggle('on', x === b)); later(); });
  go.addEventListener('click', async () => {
    const v = PIP.v; if (!v) return;
    try {   // 要在点按钮的这一下里直接开，iPhone 才肯
      if (document.pictureInPictureElement !== v) {
        if (v.requestPictureInPicture) await v.requestPictureInPicture();
        else if (v.webkitSupportsPresentationMode && v.webkitSupportsPresentationMode('picture-in-picture')) v.webkitSetPresentationMode('picture-in-picture');
        else throw new Error('这个浏览器开不了画中画');
      }
    } catch (err) { return toast('小窗开不了：' + (err && err.message || err), 'err'); }
    if (!A.pend) { const m = await startMark(t, 'cam'); A.pend = m; LS.set('pend', m); }
    pend();
    const sc = LS.get('shortcut', '');
    if (sc) setTimeout(() => { location.href = 'shortcuts://run-shortcut?name=' + encodeURIComponent(sc); }, 600);
  });
  const pend = () => {
    const x = $('#pippend'); if (!x) return;
    const p = A.pend;
    x.innerHTML = p ? `<div class="card"><div class="small muted">${hm(p.t0)} 记下开录 ${esc(p.id)}${p.id !== t.id ? '（不是这条）' : ''}，录完点这里：</div>
      <div class="btns" style="margin-top:8px"><button class="btn" id="pipvoid">这次不算</button><button class="btn red" id="pipdone">■ 录完了</button></div></div>` : '';
    const fin = async kind => {
      const q = A.pend; if (!q) return pend();
      if (kind === 'void') await voidMark(q.mk); else await endMark(q.mk);
      A.pend = null; LS.del('pend'); updatePendBadge(); pend();
      toast(kind === 'void' ? '这次不算，已作废' : `记下了：${hm(q.t0)}–${hm(nowSec())} 录的归到 ${q.id}`, 'ok');
    };
    if (p) { $('#pipvoid').addEventListener('click', () => fin('void')); $('#pipdone').addEventListener('click', () => fin('done')); }
  };
  pend();
  make();
}

// ---------- 点击 ----------
const ACT = {
  rec: (e, d) => { const t = M.byId[d.id]; if (t) recWithCamera(t); },
  penddone: () => pendFinish('done'),
  pendvoid: () => pendFinish('void'),
  pendp: () => closeSheet(),
  sheetclose: () => closeSheet(),
  push: () => pushEvents().then(() => render()),
  refresh: () => refresh().then(() => toast(A.offline ? '没网，刷新不了' : '已是最新', A.offline ? 'err' : 'ok')),
  mfix: (e, d) => fixSheet(d.mk),
  mvoid: async (e, d) => { closeSheet(); await voidMark(d.mk); toast('这次不算了', 'ok'); render(); },
  mre: (e, d) => { closeSheet(); pickTopic('其实录的是哪条？', async t => { if (!t) return; await fixMark(d.mk, t); toast(`改成 ${t.id} 了`, 'ok'); render(); }); },
  logout: async () => {
    const willLose = pendCount() && A.data && A.data.gh && A.data.gh.token;
    if (willLose && !confirm(`还有 ${pendCount()} 件开录记录没传到电脑，退出就丢了。确定？`)) return;
    if (!willLose && !confirm('退出并删掉这台设备上的密码和文案？')) return;
    await KV.del('keys'); await KV.del('env'); await KV.del('events'); LS.del('pend');
    A.K = null; A.data = null; A.events = []; A.pend = null; A.needPw = true; render();
  },
};
document.addEventListener('click', e => {
  const el = e.target.closest('[data-act]');
  if (!el) { if (e.target.id === 'sheet' && !A.pend) closeSheet(); return; }
  const f = ACT[el.dataset.act];
  if (!f) return;
  if (el.tagName !== 'A') e.preventDefault();
  f(e, el.dataset);
});

boot();
