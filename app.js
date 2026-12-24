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
const harmony = () => /OpenHarmony|HarmonyOS|HuaweiBrowser|HUAWEI/i.test(navigator.userAgent) || LS.get('pura', false);
const devName = () => LS.get('dev', '') || (isIPad() ? 'iPad' : /iPhone/.test(navigator.userAgent) ? 'iPhone' :
  LS.get('pura', false) || /Pura\s*80\s*Ultra/i.test(navigator.userAgent) ? 'Pura 80 Ultra' : harmony() ? '鸿蒙手机' : '手机');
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
      await new Promise((res, rej) => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = res; t.onerror = t.onabort = () => rej(t.error); });
      LS.del('kv.' + k); return true;
    } catch (e) {
      LS.set('kv.' + k, v);
      return JSON.stringify(LS.get('kv.' + k)) === JSON.stringify(v);
    }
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
const M = { topics: [], byId: {}, days: {}, scripts: {}, files: {}, state: { topics: {} }, cfg: {} };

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
  return { env: await r.json(), via: '网页', cached: r.headers.get('X-KB-Cache') === '1' };
}

function pinned() {
  return ['cam', 'p', 'pip'].includes(route.name) || C.busy || A.editing ||
    (document.activeElement?.id !== 'pw' && /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || '')) || !$('#sheet').classList.contains('hidden');
}
function newer(a, b) {
  if (!b) return true;
  if (a.rev || b.rev) return (a.rev || 0) > (b.rev || 0);
  return (a.gen || '') > (b.gen || '');
}
async function acceptBundle(got) {
  const d = await openEnv(got.env, A.K);
  if (!newer(d, A.next?.data || A.data)) return false;
  if (A.data && pinned()) {
    A.next = { data: d, env: got.env };
    if (!$('#new-version')) {
      const tip = document.createElement('div');
      tip.id = 'new-version'; tip.textContent = '电脑有更新，退出当前页后切换';
      document.body.appendChild(tip);
    }
    return false;
  }
  A.next = null; A.env = got.env; A.data = d;
  build();
  await KV.set('env', got.env);
  return true;
}
async function refresh(quiet) {
  const seq = A.request = (A.request || 0) + 1;
  let changed = false;
  try {
    const got = await fetchEnv();
    if (seq !== A.request) return;
    A.offline = !!got.cached || navigator.onLine === false;
    if (!A.K || got.env.salt !== A.K.salt) {
      if (!got.cached || !A.data) {
        A.env = got.env; A.saltChanged = !!A.K; A.needPw = true;
        if (A.saltChanged && pinned()) toast('当前稿已固定，退出后请重新解锁', 'err');
      }
    } else {
      changed = await acceptBundle(got);
      A.via = got.via; A.fetchedAt = Date.now();
    }
  } catch { if (seq === A.request) A.offline = true; }
  if (seq !== A.request) return;
  pushEvents();
  if ((!quiet || A.needPw || changed) && (!A.data || !pinned())) {
    const y = window.scrollY;
    render(); window.scrollTo(0, y);
  } else renderTop();
}

const APP_V = '12-21b';   // 和 sw.js 的 V 一起改，页面上显示，方便看手机是不是新版
async function boot() {
  if ('serviceWorker' in navigator) {
    // 新版装好接手时自动刷新一次（在边看边录页、正在滚稿就不刷，下次打开再换）
    const had = !!navigator.serviceWorker.controller; let reloading = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (!had || reloading || pinned() || unsaved.size) return;
      reloading = true; location.reload();
    });
    navigator.serviceWorker.register('sw.js').then(r => r && r.update && r.update()).catch(() => { });
  }
  try { navigator.storage && navigator.storage.persist && navigator.storage.persist(); } catch (e) { }
  if (harmony() && !LS.get('dev', '')) {
    try {
      const hint = await navigator.userAgentData?.getHighEntropyValues?.(['model']);
      if (/Pura\s*80\s*Ultra/i.test(hint?.model || '')) LS.set('pura', true);
    } catch {}
  }
  await listTakes();
  const fallback = LS.get('kv.events');
  A.events = fallback || (await KV.get('events')) || [];
  A.storedIds = new Set(fallback ? [] : A.events.map(eventId));
  A.keyRec = await KV.get('keys');
  if (A.keyRec) { try { A.K = await importKeys(A.keyRec); } catch (e) { A.K = null; } }
  const cached = await KV.get('env');
  if (A.K && cached) {
    try { A.data = await openEnv(cached, A.K); A.env = cached; A.via = '本机存的'; A.offline = true; build(); } catch (e) { }
  }
  if (!A.data && !A.K) A.needPw = true;
  render();
  refresh(true).then(() => resumeTransfers());
  setInterval(() => { if (document.visibilityState === 'visible') refresh(true); }, 5 * 60 * 1000);
  const checkDay = () => {
    if (!document.hidden && A.data && !A.needPw && M.asOf !== today() && !pinned()) render();
  };
  setInterval(() => { checkDay(); pushEvents(); }, 60 * 1000);
  window.addEventListener('online', () => { refresh(true); resumeTransfers(); });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible') return;
    checkDay(); resumeTransfers();
    if (route.name === 'p' || route.name === 'cam') wake(true);
    if (route.name === 'cam') resumePreview();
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
  M.scripts = d.scripts || {}; M.files = d.files || {}; M.cfg = d.cfg || {};
  const receipts = new Set(d.seen || []), conflicts = new Set(d.conflicts || []);
  const left = A.events.filter(e => !receipts.has(eventId(e)));
  if (left.length !== A.events.length) { A.events = left; saveEvents(); }
  M.state = { topics: { ...d.state?.topics } };
  for (const e of A.events) {
    if (conflicts.has(eventId(e))) e.conflict = true;
    if (e.ev === 'edit') M.state.topics[e.id] = { ...M.state.topics[e.id], [e.key]: e.value };
  }
  M.topics = (d.topics || []).map(t => ({ ...t }));
  M.byId = {}; M.days = {};
  M.topics.forEach(t => {
    M.byId[t.id] = t;
    const o = (M.state.topics || {})[t.id];
    t.eff = o && o.date !== undefined ? o.date : (t.date || '');
    const m = M.scripts[t.id] && M.scripts[t.id].meta;
    if (m && m.title && m.title !== t.title) { t.planTitle = t.title; t.title = m.title; }
    if (m && m.cover && m.cover !== t.cover) { t.planCover = t.cover; t.cover = m.cover; }
  });
  M.asOf = today();
  for (const t of M.topics) {
    t.planned = t.eff;
    const scheduled = M.state.topics[t.id]?.scheduled;
    if (t.eff && t.eff < M.asOf && !isPub(t) && !Object.values(scheduled || {}).some(Boolean)) t.eff = M.asOf;
  }
  const mk = date => (M.days[date] = M.days[date] || { date, node: null, mains: [] });
  (d.days || []).forEach(x => { mk(x.date).node = x.node; });
  M.topics.forEach(t => { if (t.eff) mk(t.eff).mains.push(t); });
}
const ov = id => (M.state.topics || {})[id] || {};
const fi = t => M.files[t.id] || { raw: 0, final: 0, cleaned: false };
const isRec = t => ov(t.id).rec ?? (fi(t).raw > 0 || !!fi(t).cleaned);
const isEdit = t => ov(t.id).edit ?? (fi(t).final > 0);
const platsOf = t => withAdded(t.platforms && t.platforms.length ? t.platforms : M.cfg.platforms || []);
function pubFor(t, p) {
  const o = ov(t.id), dates = o.pub || {};
  const from = !dates[p] && p === '今日头条' && M.cfg.douyin_toutiao !== false && platsOf(t).includes('抖音') ? '抖音' : p;
  return { date: dates[from], sched: o.scheduled?.[from], follow: from !== p };
}
const isPub = t => { const ps = platsOf(t); return ps.length > 0 && ps.every(x => pubFor(t, x).date); };
function hasScript(t) {
  return !!M.scripts[t.id];
}
const coverOf = t => t.cover || t.title || t.id;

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
      m[e.mk].mac = false;
      if (e.ev === 'end') m[e.mk].t1 = e.t;
      if (e.ev === 'void') m[e.mk].void = true;
      if (e.ev === 'fix') { m[e.mk].id = e.id; m[e.mk].label = e.label; }
      if (!e.up) m[e.mk].up = 0;
    }
  }
  return Object.values(m).sort((a, b) => b.t0 - a.t0);
}
const marksOf = t => marksAll().filter(x => x.id === t.id && !x.void);
const phoneRec = t => marksOf(t).some(m => m.t1 || m.n);
const eventId = e => e.ts + '-' + e.r;
const pendCount = () => A.events.length;
const remoteValue = (id, key) => A.data?.state?.topics?.[id]?.[key] ?? null;
function syncLine() {
  const c = A.events.filter(e => e.conflict).length, n = A.events.filter(e => !e.up && !e.conflict).length;
  const sent = pendCount() - n - c;
  if (A.storageError) return '本机保存失败，请勿关闭';
  return [c && `${c} 项冲突待核对`, n && (A.data?.gh?.token ? `${n} 项待发送` : `${n} 项仅在本机`),
    sent && `${sent} 项已发送，等电脑确认`].filter(Boolean).join(' · ') || '没有待同步操作';
}

async function saveEvents() {
  // 扫码会另开窗口。读和写在同一个事务里，只更新本页实际增删的操作。
  const rows = A.events.map(e => ({ ...e })), known = A.storedIds || new Set();
  const next = new Set(rows.map(eventId));
  A.storedIds = next;
  let ok = false;
  try {
    await takeDB(kv => {
      const read = kv.get('events');
      read.onsuccess = () => {
        const saved = new Map((read.result || []).map(e => [eventId(e), e]));
        for (const id of known) if (!next.has(id)) saved.delete(id);
        for (const e of rows) {
          const id = eventId(e), old = saved.get(id);
          if (old) { e.up ||= old.up; if (old.conflict) e.conflict = true; }
          if (old || !known.has(id)) saved.set(id, e);
        }
        kv.put([...saved.values()].sort((a, b) => a.ts - b.ts), 'events');
      };
    });
    LS.del('kv.events'); ok = true;
  } catch {
    A.storedIds = new Set();
    LS.set('kv.events', rows); ok = JSON.stringify(rows) === JSON.stringify(LS.get('kv.events'));
  }
  A.storageError = !ok;
  if (!ok) toast('手机空间不足，操作尚未保存，请勿关闭', 'err');
  updatePendBadge();
  return ok;
}
function enqueue(ev) {
  ev.ts = Math.max(Date.now(), (A.events.at(-1)?.ts || 0) + 1);
  ev.r = crypto.getRandomValues(new Uint32Array(1))[0].toString(36); ev.up = 0;
  A.events.push(ev);
}
async function addEvent(ev) {
  enqueue(ev);
  if (await saveEvents()) pushEvents();
}
function outgoing(e) {
  const { up, conflict, ...payload } = e;
  return payload;
}
function newMk() { return `take-${Date.now()}-${crypto.getRandomValues(new Uint32Array(1))[0].toString(16)}`; }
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
  if (!gh || !gh.token || !gh.repo || !A.K || A.needPw || A.pushing) { updatePendBadge(); return; }
  if (!A.events.some(e => !e.up && !e.conflict)) { A.pushErr = ''; updatePendBadge(); return; }
  A.pushing = true;
  try {
    for (const e of A.events) {
      if (e.up || e.conflict) continue;
      if (!A.K || A.needPw || A.data?.gh?.token !== gh.token) break;
      const env = await seal(outgoing(e), A.K);
      const r = await fetch(`https://api.github.com/repos/${gh.repo}/contents/m/${e.ts}-${e.r}.json`, {
        method: 'PUT', headers: { Authorization: 'Bearer ' + gh.token, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: 'm', branch: 'marks', content: B64.enc(TE.encode(JSON.stringify(env))) }) });
      if (r.ok) { e.up = Date.now(); A.pushErr = ''; await saveEvents(); }
      else { A.pushErr = r.status === 401 ? 'GitHub 密钥失效了：在电脑的「手机看稿」里重新贴一个' : r.status === 404 ? '仓库里还没有 marks 分支，或者密钥没选这个仓库' : 'GitHub 返回 ' + r.status; break; }
    }
  } catch (err) { A.pushErr = '发送中断，已保留待传操作'; }
  finally { A.pushing = false; updatePendBadge(); if (route.name === 'log') render(); }
}
function updatePendBadge() {
  const n = pendCount(), b = $('#tab-pend');
  $$('[data-sync-status]').forEach(el => { el.textContent = syncLine(); });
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
// 选中的正文用于提词，展开对照不改变选择。
function readingScript(id) {
  const main = M.scripts[id], g = main?.drafts?.find(x => x.rev === ov(id).scriptRev);
  return g ? { ...main, ...g, meta: { ...main.meta, tips: g.tips, est_seconds: null } } : main;
}
function readingLabel(id) {
  const sc = readingScript(id);
  return sc?.drafts ? sc.name + ' · ' : '';
}
// 读过的那版还在不在：换选别的版本不算正文更新
const bodyChanged = (id, rev) => !!rev && ![M.scripts[id], ...(M.scripts[id]?.drafts || [])].some(x => x?.rev === rev);
// 一份稿拆成开场、每句英文（带后面的讲解）和收尾，两版段数不一样也能对上
function draftParts(body) {
  const p = body.split('\n\n### ')[0].split('\n\n'), say = [];
  const isLine = x => x.includes('\n（');
  const first = p.findIndex(isLine);
  if (first < 0) return [['全文', p.join('\n')]];
  for (const x of p.slice(first, -2)) isLine(x) ? say.push([x]) : say[say.length - 1].push(x);
  return [['第一句', p[0]], ['这期教什么', p[1]], ['结尾预告', p[2]], ['场景引入', p.slice(3, first).join('\n')],
    ...say.map((x, i) => [`第 ${i + 1} 句英文`, x.join('\n')]), ['收尾', p[p.length - 2]]];
}
function draftDiff(a, b) {
  const x = new Map(draftParts(a.body)), y = new Map(draftParts(b.body));
  const side = (v, text) => `<p><b>${esc(v.name)}</b>${text ? inline(text) : '（没有这段）'}</p>`;
  return [...new Set([...x.keys(), ...y.keys()])].filter(k => x.get(k) !== y.get(k))
    .sort((m, n) => (m === '收尾') - (n === '收尾'))
    .map(k => `<div class="draft-pair"><strong>${k}</strong>${side(a, x.get(k))}${side(b, y.get(k))}</div>`).join('');
}
function scriptChoices(t, sc) {
  if (!sc?.drafts) return '';
  const main = M.scripts[t.id], drafts = main.drafts;
  const pick = v => `<button data-act="choose-script" data-id="${esc(t.id)}" data-rev="${esc(v.rev)}" aria-pressed="${v.rev === sc.rev}">${esc(v.name)}</button>`;
  return `<div class="drafts">
    <div class="draft-pick" role="group" aria-label="选择录制稿">${[main, ...drafts].map(pick).join('')}</div>
    <div class="draft-hint">提词跟随所选版本${sc.source ? ' · ' + esc(sc.source) : ''}</div>
    ${drafts.map(v => `<details><summary>对照 ${esc(main.name)} 和 ${esc(v.name)}</summary>${draftDiff(main, v)}</details>`).join('')}
    ${drafts.filter(v => v.earlier).map(v => `<details><summary>查看 ${esc(v.name)} 早期完整试写稿</summary><div class="draft-original">${inline(v.earlier)}</div></details>`).join('')}
  </div>`;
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
  const sc = readingScript(t.id);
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
  seg('sq', v => { LS.set('camQ', v); if (!C.busy) openCam().catch(camErr); });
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
    if (box.classList.contains('cam')) {
      const cancel = document.createElement('button');
      cancel.className = 'btn cancel-count'; cancel.textContent = '取消倒数';
      cancel.onclick = () => { C.seq++; C.busy = ''; el.remove(); res(); };
      el.appendChild(cancel);
    }
    const tick = () => { if (n <= 0) { el.remove(); return res(); } let number = el.querySelector('span');
      if (!number) { number = document.createElement('span'); el.appendChild(number); }
      number.textContent = n--; setTimeout(tick, 1000); };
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
  window.duo?.close();
  if (prev.name === 'p' || prev.name === 'cam') { wake(false); if (PR.p) { PR.p.destroy(); PR.p = null; } }
  if (prev.name === 'cam') camClose();
  if (prev.name === 'pip') clearPip();
}
function render() {
  if (A.data && M.asOf !== today()) build();
  const prev = route; route = parseRoute();
  if (prev.name !== route.name || prev.arg !== route.arg) {
    clearTimeout(shortcutTimer);
    leaving(prev);
    if (A.next && !A.needPw && !A.editing) {
      A.data = A.next.data; A.env = A.next.env; A.next = null;
      $('#new-version')?.remove(); build(); KV.set('env', A.env);
    }
  }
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
  pendBadge();
}
function topBar(title, sub, back) {
  return `<div class="top">${back ? `<a class="back" href="${back}">‹</a>` : ''}<div style="flex:1;min-width:0"><h1>${esc(title)}</h1>${sub ? `<div class="sub" id="top-sub">${sub}</div>` : ''}</div></div>`;
}
function dataLine() {
  const gen = A.data && A.data.gen ? A.data.gen.slice(5, 16) : '';
  return `<span class="dot ${A.offline ? 'off' : ''}"></span>${A.offline ? '没网，用的是存在手机上的' : '已读取同步包'} · 电脑上更新于 ${esc(gen)}`;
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
    ${!standalone() && /iPhone|iPad/.test(navigator.userAgent) ? '<p class="small">打开后建议点 Safari 下方的「分享」→「添加到主屏幕」：以后从桌面点开，没网也能看，未导出的视频仍请及时保存。</p>' : ''}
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
      build(); render(); pushEvents(); resumeTransfers();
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
  const sc = t && M.scripts[t.id];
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
  if (ov(t.id).retake) c.push('<span class="chip ph">要重录</span>');
  if (isPub(t)) c.push(platsOf(t).some(x => pubFor(t, x).sched) ? '<span class="chip ph">含定时</span>' : '<span class="chip ok">已发</span>');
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

// ---------- 看稿 ----------
function pageToday(el) {
  const scripts = M.topics.filter(t => hasScript(t) && !isPub(t) && !isRec(t) && !phoneRec(t))
    .sort((a, b) => (a.planned || '9999').localeCompare(b.planned || '9999'));
  const waiting = marksAll().filter(m => m.t1 && !m.void && !m.n && M.byId[m.id] && !isRec(M.byId[m.id]));
  const main = scripts[0];
  el.innerHTML = topBar('看稿', dataLine()) + `<div class="wrap">
    ${recoverCard()}
    <a class="card sync-link" href="#log">${A.data.gh?.token ? '双向同步' : '同一 Wi-Fi 扫码同步'} · <span data-sync-status>${syncLine()}</span> ›</a>
    ${main ? `<div class="today-big">
      <div class="k">选稿录制</div>
      <a href="#t/${esc(main.id)}" data-list="today" class="row-link"><div class="c">${esc(coverOf(main))}</div><div class="t">${esc(main.title || '')}</div></a>
      <div class="chips" style="margin-top:6px"><span class="chip">${esc(main.id)}</span>${chips(main)}</div>
      <div class="btns"><a class="btn gold" href="#cam/${esc(main.id)}">◎ 边看边录</a><a class="btn ghost" href="#pip/${esc(main.id)}">⧉ 小窗提词</a><a class="btn ghost" href="#p/${esc(main.id)}">▶ 提词</a><button class="btn ghost" data-act="rec" data-id="${esc(main.id)}">● 系统相机</button><a class="btn ghost" href="#t/${esc(main.id)}">文案</a></div>
    </div>` : ''}
    ${waiting.length ? `<div class="card"><h2>手机上录了、还没进电脑 <span class="n">${waiting.length} 次</span></h2>
      ${waiting.slice(0, 8).map(m => `<div class="row"><div class="d"><b>${md2(dayOf(m.t0))}</b>${hm(m.t0)}</div><div class="m"><div class="c">${esc(m.label || m.id)}</div><div class="t">${esc(m.dev || '')} · ${m.how === 'web' ? '网页里录的' : '相机录的'} · ${m.mac ? '记录已进电脑' : m.up ? '等电脑确认' : '记录仅在本机'}</div></div></div>`).join('')}
      <div class="small muted" style="padding:6px 2px 2px">视频单独传。相册原片可插线，文件里的录像请用工作台同一 Wi-Fi 传片。</div></div>` : ''}
    <div class="card"><h2>其他文案</h2>
      ${scripts.slice(1, 9).map(t => row(t, 'today')).join('')}
      <a class="btn sm block" href="#all">去全部题目选稿</a>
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
    let xs = M.topics.filter(t => {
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

const fieldNames = { note: '备注', date: '排期', retake: '重录', bestTake: '最佳遍次', readRev: '已读版本', scriptRev: '录制稿' };
function syncTopic(t, sc) {
  const o = ov(t.id);
  const pub = platsOf(t).map(p => {
    const a = pubFor(t, p);
    return a.date ? esc(p + (a.follow ? ' 随抖音' : '') + (a.sched ? ' 定时 ' + a.sched.replace('T', ' ') : ' 已登记 ' + a.date)) : '';
  }).filter(Boolean);
  return `<div class="card sync-topic"><h2>拍摄进度 <span class="n">${sc?.rev ? o.readRev === sc.rev ? '这版已读' : bodyChanged(t.id, o.readRev) ? '正文已更新' : '未标已读' : ''}</span></h2>
    <div class="small">${o.retake ? '需要重录 · ' : ''}${o.bestTake ? '已选最佳遍次 · ' : ''}${fi(t).raw} 段在电脑</div>
    ${o.note ? `<p class="sync-note">${esc(o.note)}</p>` : ''}
    ${pub.length ? `<div class="small muted">${pub.join(' · ')}</div>` : ''}
    <div class="sync-actions">
      <button class="btn sm" data-act="edit-progress" data-id="${esc(t.id)}">备注与拍摄安排</button>
      ${sc?.rev && o.readRev !== sc.rev ? `<button class="btn sm" data-act="read" data-id="${esc(t.id)}">标记这版已读</button>` : ''}
    </div><a class="small muted" href="#log" data-sync-status>${syncLine()}</a></div>`;
}
function editProgress(id) {
  const t = M.byId[id], o = ov(id), takes = new Map();
  for (const m of marksOf(t)) if (m.t1) takes.set(m.mk, `手机 · ${md2(dayOf(m.t0))} ${hm(m.t0)}`);
  for (const [i, f] of (fi(t).takes || []).entries()) takes.set(f.mk, `电脑第 ${i + 1} 段 · ${md2(dayOf(f.mtime))} ${hm(f.mtime)}`);
  if (o.bestTake && !takes.has(o.bestTake)) takes.set(o.bestTake, '之前选择的遍次（请核对）');
  const sh = $('#sheet');
  sh.innerHTML = `<div class="box sync-form"><h3>${esc(id)} · 拍摄安排</h3>
    <label>排期（清空改回备用）<input id="sync-date" type="date" value="${esc(t.eff)}"></label>
    <label>备注或改稿建议<textarea id="sync-note" rows="4" maxlength="8000">${esc(o.note || '')}</textarea></label>
    <label>最佳遍次<select id="sync-best"><option value="">暂不指定</option>${[...takes].map(([mk, label]) =>
      `<option value="${esc(mk)}" ${mk === o.bestTake ? 'selected' : ''}>${esc(label)}</option>`).join('')}</select></label>
    <label><input type="checkbox" id="sync-retake" ${o.retake ? 'checked' : ''}> 需要重录</label>
    <div class="small muted">${A.data.gh?.token ? '联网后发送，以电脑回执为准。' : '保存在此设备，在电脑「手机看稿」扫码同步。'} 原片另传。</div>
    <div class="btns"><button class="btn" data-act="sheetclose">取消</button><button class="btn pri" id="sync-ok">保存</button></div></div>`;
  sh.classList.remove('hidden');
  $('#sync-ok').onclick = async () => {
    const patch = {};
    if ($('#sync-date') && $('#sync-date').value !== t.eff) patch.date = $('#sync-date').value;
    if ($('#sync-note').value !== (o.note || '')) patch.note = $('#sync-note').value;
    if ($('#sync-best').value !== (o.bestTake || '')) patch.bestTake = $('#sync-best').value;
    if ($('#sync-retake').checked !== !!o.retake) patch.retake = $('#sync-retake').checked;
    if (await editFields(t, patch)) { closeSheet(); render(); }
  };
}
async function editFields(t, patch) {
  for (const key of Object.keys(patch)) {
    if (A.events.some(e => e.ev === 'edit' && e.id === t.id && e.key === key && e.conflict)) {
      toast('这项有两份修改，请先到「记录」核对', 'err'); return false;
    }
  }
  for (const [key, value] of Object.entries(patch)) {
    const base = ov(t.id)[key] ?? null;
    if (base !== value) enqueue({ ev: 'edit', id: t.id, key, base, value, planDate: t.date || '' });
  }
  const saved = await saveEvents();
  if (saved) { build(); pushEvents(); toast(A.data.gh?.token ? '已暂存，等待电脑确认' : '已存本机，等待扫码同步', 'ok'); }
  return saved;
}
function syncConflicts() {
  return A.events.filter(e => e.conflict).map(e => {
    const sc = M.scripts[e.id];
    const text = v => e.key === 'scriptRev' && v
      ? [sc, ...(sc?.drafts || [])].find(x => x?.rev === v)?.name || '旧版稿件'
      : v === true ? '需要' : v === false ? '不需要' : v || '未设置';
    return `<div class="card sync-topic"><h2>${esc(e.id)} · ${esc(fieldNames[e.key])}有冲突</h2>
      <p class="sync-note">本机　${esc(text(e.value))}</p><p class="sync-note">电脑　${esc(text(remoteValue(e.id, e.key)))}</p>
      <div class="sync-actions"><button class="btn" data-act="resolve" data-key="${eventId(e)}">用电脑的</button>
      ${e.key === 'readRev' ? '' : `<button class="btn" data-act="resolve" data-local="1" data-key="${eventId(e)}">用本机的</button>`}</div></div>`;
  }).join('');
}
async function resolveMobile(d) {
  const e = A.events.find(x => eventId(x) === d.key && x.conflict);
  if (!e || !confirm('确认保留所选版本？')) return;
  A.events = A.events.filter(x => x !== e);
  if (d.local) enqueue({ ev: 'edit', id: e.id, key: e.key, base: remoteValue(e.id, e.key), value: e.value, planDate: M.byId[e.id]?.date || '' });
  await saveEvents(); build(); render(); pushEvents();
}

// ---------- 一条题 ----------
// 系统相机返回的文件必须由用户选定。仅此文件归到打开相机时选择的文案。
async function importCamera(t, f, status) {
  if (!f?.size || C.busy) return;
  if (!/\.(mp4|mov|m4v|webm)$/i.test(f.name)) return toast('请选择 MP4、MOV 或 WebM 原片', 'err');
  if (!confirm('将刚选的 ' + f.name + ' 归入 ' + t.id + '「' + coverOf(t) + '」？' +
    (autoDestination() ? '确认后会按自动传片设置发送到已配对的电脑。' : '可以回看后再传。'))) return;
  C.busy = 'import';
  const preview = document.createElement('video'), url = URL.createObjectURL(f);
  try {
    preview.muted = true; preview.playsInline = true; preview.preload = 'metadata'; preview.src = url;
    await waitMeta(preview);
    const duration = Number.isFinite(preview.duration) ? preview.duration : 0;
    const t1 = nowSec(), type = f.type || (/\.mov$/i.test(f.name) ? 'video/quicktime' : /\.webm$/i.test(f.name) ? 'video/webm' : 'video/mp4');
    const meta = { mk:newMk(), id:t.id, label:coverOf(t), dev:devName(), t0:t1-duration, t1, type, size:f.size,
      w:preview.videoWidth, h:preview.videoHeight, native:true };
    const take = { meta, written: Promise.resolve(), chunks: [] };
    for (let pos=0; pos<f.size; pos+=4*1024*1024) {
      status.textContent = '保存原片到本机 ' + Math.floor(pos/f.size*100) + '%，请保持页面打开';
      storeChunk(take, f.slice(pos, pos+4*1024*1024, type));
      await take.written;
      if (take.failed) break;
    }
    meta.count = take.chunks.length;
    if (!take.failed) await takeDB(kv => kv.put(meta, 'take:' + meta.mk)).catch(()=>{take.failed=true;});
    if (take.failed) unsaved.set(meta.mk,{meta,blob:f});
    await listTakes();
    status.textContent = '原片由你选择，工作台不会删除相册文件。';
    camReview(meta, f, true);
  } catch {
    C.busy = ''; status.textContent = '未能保存，请保留原片，从扫码页重新选择。';
  } finally {
    preview.removeAttribute('src'); preview.load(); URL.revokeObjectURL(url);
  }
}

function pageTopic(el) {
  const t = M.byId[route.arg];
  if (!t) { el.innerHTML = topBar('找不到这条', '', '#today') + '<div class="wrap"><div class="card"><div class="empty">电脑上可能删了或改了编号。</div></div></div>'; return; }
  const sc = readingScript(t.id);
  const meta = (sc && sc.meta) || {};
  const keys = (sc && sc.key_lines && sc.key_lines.length ? sc.key_lines : t.english) || [];
  const wrong = meta.wrong_line || (t.wrong && /[A-Za-z]{3,}/.test(t.wrong) ? t.wrong : '');
  const blocks = promptBlocks(t);
  const secs = meta.est_seconds ? +meta.est_seconds : estSeconds(blocks, P.cpm);
  const ms = marksAll().filter(m => m.id === t.id);
  const back = '#' + LS.get('lastList', 'today');
  el.innerHTML = topBar(`${t.id}${t.eff ? ' · ' + md2(t.eff) + ' 周' + wd(t.eff) : ' · 备用'}`, '', back) + `<div class="wrap">
    <div class="head"><h1>${esc(t.title || coverOf(t))}${whoTags(t, true)}</h1>
      <span class="cover">封面：${esc(coverOf(t))}${meta.cover_sub ? ' ／ ' + esc(meta.cover_sub) : ''}</span>
      <div class="chips" style="margin-top:8px">${[t.cat, t.sub, t.level, t.material].filter(Boolean).map(x => `<span class="chip">${esc(x)}</span>`).join('')}<span class="chip">约 ${fmtSec(secs)}</span>${chips(t, true)}</div></div>
    ${scriptChoices(t, sc)}
    <div class="acts">
      <a class="btn gold" href="#cam/${esc(t.id)}"><span>◎</span>边看边录</a>
      <a class="btn" href="#pip/${esc(t.id)}"><span>⧉</span>小窗提词</a>
      <a class="btn pri" href="#p/${esc(t.id)}"><span>▶</span>提词</a>
      <button class="btn red" data-act="rec" data-id="${esc(t.id)}"><span>●</span>系统相机</button>
    </div>
    ${harmony() ? `<label class="btn block pri">用华为相机拍摄并带回原片<input hidden id="native-video" type="file" accept="video/*" capture="environment"></label>
    <p id="native-note" class="small muted">由系统打开相机或选片页，拍完确认本遍归属。用「边看边录」可以同屏提词。</p>` : ''}
    <p class="small muted">想看实时画面，选「边看边录」。用系统相机时在相机 App 里取景，网页只记时间。小窗只显示提词。</p>
    ${syncTopic(t, sc)}
    ${meta.notes ? `<div class="note">📌 录前提醒：${inline(meta.notes)}</div>` : ''}
    ${keys.length || wrong ? `<div class="keys"><div class="k">这条要教的英文</div>
      ${wrong ? `<div class="en"><span class="wrong">${esc(wrong.replace(/\*\*/g, ''))}</span> <span class="small" style="color:#ff9c9c">✗ 常见错句</span></div>` : ''}
      ${keys.map(k => `<div class="en">${inline(k)}</div>`).join('')}
      ${meta.tips ? `<div class="small" style="opacity:.8;margin-top:6px">小 tips：${inline(meta.tips)}</div>` : ''}</div>` : ''}
    <div class="card script"><h2>正文 <span class="n">${sc ? (sc.chars || '') + ' 字' : ''}</span></h2>
      ${blocks.map(b => `<p class="${b.type}">${inline(b.text)}</p>`).join('')}</div>
    ${sc && sc.alt ? `<div class="card md"><h2>备选说法</h2>${md(sc.alt)}</div>` : ''}
    ${sc && sc.visual ? `<details class="card md"><summary>画面提示（剪辑用）</summary>${md(sc.visual)}</details>` : ''}
    ${t.planTitle ? `<div class="small muted" style="margin:0 2px 12px">排期表原题：${esc(t.planTitle)}</div>` : ''}
    <div class="card"><h2>这条的录制记录 <span class="n">${ms.filter(m => !m.void).length} 次</span></h2>
      <div class="marks">${ms.map(markRow).join('') || '<div class="empty">还没录过。点「开录」会记下时间，回到电脑按这个时间把视频归到这条。</div>'}</div></div>
  </div>`;
  $('#native-video')?.addEventListener('change', e => {
    const f = e.target.files?.[0]; e.target.value = '';
    importCamera(t, f, $('#native-note'));
  });
}
function markRow(m) {
  const st = m.void ? '不算' : m.n ? `已进电脑 ${m.n} 段` : m.t1 ? '等原片进电脑' : '仅开录，未确认录完';
  const dur = m.t1 ? ` · ${fmtSec(m.t1 - m.t0)}` : '';
  return `<div class="mrow ${m.void ? 'void' : ''}"><div class="tm">${md2(dayOf(m.t0))} ${hm(m.t0)}</div>
    <div class="grow"><div>${esc(m.label || m.id)} <span class="muted small">${esc(m.id)}</span></div>
    <div class="small muted">${esc(m.dev || '')} · ${m.how === 'web' ? '网页录' : '相机录'}${dur} · ${m.mac ? '记录已确认 · ' : m.up ? '等电脑确认 · ' : '记录待传 · '}${st}</div></div>
    ${m.void ? '' : `<button class="btn sm" data-act="mfix" data-mk="${esc(m.mk)}">改</button>`}</div>`;
}

// ---------- 开录（用系统相机） ----------
A.pend = LS.get('pend', null);
if (A.pend && nowSec() - A.pend.t0 > 6 * 3600) { A.pend = null; LS.del('pend'); }
let pendTimer = null, shortcutTimer = null;
function pendBadge() {
  $('#pend-resume')?.remove();
  const top = $('.top');
  if (!A.pend || !top || route.name === 'pip') return;
  const b = document.createElement('button');
  b.id = 'pend-resume'; b.className = 'btn sm'; b.dataset.act = 'pendresume';
  b.textContent = A.pend.id + ' · 录制计时';
  top.appendChild(b);
}
function cameraShortcut(delay) {
  clearTimeout(shortcutTimer);
  const sc = harmony() ? '' : LS.get('shortcut', '');
  if (sc) shortcutTimer = setTimeout(() => {
    if (A.pend && !document.hidden) location.href = 'shortcuts://run-shortcut?name=' + encodeURIComponent(sc);
  }, delay);
}
async function recWithCamera(t) {
  if (A.pend) return showPend();
  if (A.starting) return;
  A.starting = true;
  const m = await startMark(t, 'cam').finally(() => { A.starting = false; });
  A.pend = m; LS.set('pend', m);
  pendBadge(); showPend();
  cameraShortcut(300);
}
function showPend() {
  const p = A.pend; if (!p) return;
  const t = M.byId[p.id];
  const sc = harmony() ? '' : LS.get('shortcut', '');
  const sh = $('#sheet');
  sh.innerHTML = `<div class="box">
    <button class="btn sm" style="float:right" data-act="pendhide">收起</button>
    <h3><span class="recdot"></span>${esc(t ? coverOf(t) : p.id)} <span class="muted small">${esc(p.id)}</span></h3>
    <div class="small muted">${hm(p.t0)} 开始计时 · 在相机 App 里取景和录像</div>
    <div class="big-time" id="pend-t">${fmtSec(nowSec() - p.t0)}</div>
    <ol class="steps">
      <li>${isIPad() ? '这台平板当提词器：点「去提词」开始滚屏；用手机的相机录。' : harmony() ? '打开华为相机，在「录像」拍完后返回这里。' : '按手机侧面的<b>相机控制键</b>（或锁屏右下角的相机）打开相机，切到「视频」录。'}</li>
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
function closeSheet() { clearTimeout(shortcutTimer); $('#sheet').classList.add('hidden'); $('#sheet').innerHTML = ''; clearInterval(pendTimer); }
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
    <div class="pr-top"><a class="x" href="#t/${esc(t.id)}">✕</a><div class="ttl">${readingLabel(t.id) || whoTags(t)}${esc(t.id)} · ${esc(coverOf(t))}</div><span class="left" id="p-left"></span></div>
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
  window.duo?.mount(false, t);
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
    if (A.pend) return showPend();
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
function recordingFormats() {
  if (!window.MediaRecorder) return [];
  const options = ['video/mp4;codecs=avc1.640028,mp4a.40.2', 'video/mp4;codecs=avc1,mp4a.40.2', 'video/mp4',
    'video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm'];
  return options.filter(m => MediaRecorder.isTypeSupported?.(m)).concat('');
}
function stopStream() {
  clearInterval(C.meter);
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
  const draw = () => { const b = box(); if (b) try { ctx.drawImage(v, b.sx, b.sy, b.cw, b.ch, 0, 0, cv.width, cv.height); return true; } catch (e) { } };
  if (!draw()) return null;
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
  clearTimeout(C.rotT);
  if (camRecording()) camStop(true);
  if (C.busy === 'count') C.busy = '';
  if (C.review && !C.review.saving) closeReview();
  clearInterval(C.timer); stopStream();
  window.removeEventListener('resize', camRotate);
}
function camRotate() {   // 转了屏（横竖换了）：没在录就按新方向重开摄像头
  clearTimeout(C.rotT);
  C.rotT = setTimeout(() => { if (route.name === 'cam' && !C.busy && (innerWidth > innerHeight) !== C.land) openCam().catch(camErr); }, 700);
}
const camSay = t => { const x = $('#caminfo'); if (x) x.textContent = t; };
// 向摄像头要画面。iPhone 17 的前置（方形传感器）竖着拿也只给网页横画面，网页再裁成竖的就只剩中间一窄条、像放大了。
// 所以要竖屏却拿到横的时，再试「方形」「4:3」，挑最高（竖着最宽）的那种再裁；挑中的记在这台设备上，下次直接用。
// iPhone 上反复关了又开摄像头，新画面常常出不来、网页就卡住（WebKit 的老毛病）。所以：
//   试画面只在同一路摄像头上改尺寸（applyConstraints），不再关了重开；
//   真要重开（换前后、换横竖）时先空 0.6 秒；每一步都有时限，画面没出来就重开一次，再不行就说清楚怎么办。
const camAudio = { echoCancellation: false, noiseSuppression: false, autoGainControl: false };
const camKey = vert => `${harmony() ? 'hm-' : ''}${C.facing}-${vert ? 'v' : 'h'}-${LS.get('camQ', '4k')}-${innerWidth > innerHeight ? 'l' : 'p'}`;
// 等画面真的出来（有尺寸、开始走帧），最多 ms 毫秒；出来了返回 true
function camFrames(v, ms) {
  return new Promise(res => {
    let done = false;
    const fin = ok => { if (!done) { done = true; clearTimeout(t); res(ok); } };
    const start = v.currentTime;
    const t = setTimeout(() => fin(!!v.videoWidth && v.readyState >= 2 && v.currentTime > start), ms);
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
    const slow = setTimeout(() => { if (my === C.seq) camSay('等待相机和麦克风授权。已允许但没有画面时，点「重开预览」或左上角「退出」。'); }, 6000);
    let s;
    try { s = await navigator.mediaDevices.getUserMedia({ video: Object.assign({ facingMode: C.facing, frameRate: { ideal: 30 } }, req), audio: camAudio }); }
    catch (err) { if (my !== C.seq) return null; throw err; }
    finally { clearTimeout(slow); }
    const v = $('#live');
    if (my !== C.seq || !v) { s.getTracks().forEach(x => x.stop()); return null; }
    C.stream = s;
    v.muted = true; v.playsInline = true; v.srcObject = s; v.play().catch(() => { });
    const ready = await camFrames(v, 4000);
    if (my !== C.seq) return null;
    if (ready && !v.paused && v.videoWidth && v.videoHeight) return { w: v.videoWidth, h: v.videoHeight };
    camSay('摄像头开了但没画面，正在重开一次…');
  }
  stopStream();
  throw new Error('尝试两次仍未收到画面');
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
  C.w = C.h = 0;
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
  let cur;
  try { cur = { req: first, d: await camGet(first, my) }; }
  catch (err) {
    if (!['OverconstrainedError', 'ConstraintNotSatisfiedError', 'NotSupportedError'].includes(err.name)) throw err;
    const lower = { width: { ideal: vert ? 720 : 1280 }, height: { ideal: vert ? 1280 : 720 } };
    cur = { req: lower, d: await camGet(lower, my) };
  }
  if (!cur.d) return;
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
  if (!vw || !vh || v.paused) { stopStream(); throw Error('没有实时画面'); }
  const off = Math.abs(vw / vh - aspect) / aspect;   // 相机给的比例和要的差多少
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
  window.duo?.updateVideo();
  watchInput(my, tr);
  const dg = $('#camdiag'); if (dg) dg.textContent = '相机信息（发我截图用）：' + C.diag.join('；') + `；网页版本 ${APP_V}`;
  const less = q === '4k' && !CP.cv && Math.max(s.width || vw, s.height || vh) < 3800 ? '（这台设备网页里最高只给到这些）' : '';
  const info = $('#caminfo');
  if (info) info.textContent = `${w || '?'}×${h || '?'} ${vert ? '竖屏' : '横屏'}${s.frameRate ? ' ' + Math.round(s.frameRate) + ' 帧' : ''}${zoom > 1 ? ' 2×' + (lens ? '（镜头）' : '') : ''} · ${C.facing === 'user' ? '前置' : '后置'}${less}${how ? ' · ' + how : ''}${C.narrow ? ' · 当前相机只给网页横画面，竖着只能裁中间；要更宽请选横屏，或用相机 App 录' : ''} · 字只在屏幕上，不会录进视频 · 网页 ${APP_V}`;
}
function watchInput(my, tr) {
  const el = $('#preflight'), pr = PR.p;
  if (!el || !pr || !C.stream?.getAudioTracks().length) {
    if (el) el.textContent = '麦克风不可用，请检查权限';
    return;
  }
  const gate = pr.gate || (pr.gate = new VoiceGate());
  gate.attach(C.stream).catch(() => {});
  let space = '空间未知';
  navigator.storage?.estimate?.().then(s => {
    if (s.quota) space = '约可存 ' + Math.floor((s.quota - s.usage) * 8 / (C.bps + 160000) / 60) + ' 分钟';
  }).catch(() => {});
  const tick = () => {
    if (my !== C.seq || !el.isConnected) return;
    if (gate.an && !pr.playing) gate.sample(performance.now());
    const live = t => t.readyState === 'live' && t.enabled && !t.muted;
    const level = gate.ctx?.state !== 'running' || !gate.an ? '待测' : gate.level > 0.0001 ? '有声' : '安静';
    const sound = C.stream?.getAudioTracks().some(live) ? level : '中断';
    el.textContent = (live(tr) && !$('#live').paused ? '画面正常' : '画面中断') + ' · 麦克风' + sound + ' · ' + space;
  };
  tick(); C.meter = setInterval(tick, 500);
}

function makeRecorder(stream) {
  let last;
  for (const mime of recordingFormats()) {
    try {
      return new MediaRecorder(stream, { mimeType: mime || undefined, videoBitsPerSecond: C.bps, audioBitsPerSecond: 160000 });
    } catch (err) {
      if (err.name !== 'NotSupportedError' && !(err instanceof TypeError)) throw err;
      last = err;
    }
  }
  throw last || Error('请改用系统相机');
}

function pageCam(el) {
  const t = M.byId[route.arg];
  if (!t) { location.hash = 'today'; return; }
  el.innerHTML = `<div class="cam">
    <video class="live" id="live" playsinline webkit-playsinline muted autoplay disablepictureinpicture></video>
    <a class="cam-exit" aria-label="退出取景" href="#t/${esc(t.id)}">× 退出</a>
    <div class="prompter" id="prompter"><div class="face hidden"></div><div class="readline"></div><div class="fade-top"></div><div class="fade-bot"></div><div class="prompter-inner"></div><div class="pst"></div></div>
    <div class="pr-bar">
      <div class="r"><button class="btn sm" id="cretry">重开预览</button><div class="ttl">${readingLabel(t.id) || whoTags(t)}${esc(t.id)} · ${esc(coverOf(t))}</div><span class="left" id="ctime">0:00</span></div>
      <div class="more ${LS.get('camMore', false) ? '' : 'hidden'}" id="cmore">${promptSettings('cam')}<div class="small" id="camdiag" style="color:#8b919c;line-height:1.5"></div><button class="btn sm" id="camrefit">重新找最宽的画面</button></div>
      <div class="r camopts"><div class="seg" id="cori">${[['v', '竖屏'], ['h', '横屏']].map(([v, l]) => `<button data-v="${v}" class="${LS.get('camOri', 'v') === v ? 'on' : ''}">${l}</button>`).join('')}</div>
        <div class="seg" id="czoom">${[['1', '1×'], ['2', '2×']].map(([v, l]) => `<button data-v="${v}" class="${String(LS.get('camZoom', 1)) === v ? 'on' : ''}">${l}</button>`).join('')}</div></div>
      <div class="r shootrow">
        <div class="side"><button class="btn" id="cflip">⟲ ${C.facing === 'user' ? '后置' : '前置'}</button><button class="btn" id="cmorebtn">⋯</button></div>
        <button class="shoot" id="cshoot" aria-label="开始录"></button>
        <div class="side right"><button class="btn" id="cplay">▶ 滚屏</button></div>
      </div>
      <div class="info" id="preflight" style="text-align:center;color:#9ee0bc"></div>
      <div class="info" id="caminfo" style="text-align:center">正在打开摄像头…</div>
    </div></div>`;
  if (!window.MediaRecorder || !navigator.mediaDevices?.getUserMedia) {
    $('#caminfo').textContent = '请在手机浏览器打开 HTTPS 看稿页并允许相机和麦克风，或退出后选「系统相机」';
    $$('.cam button').forEach(b => { b.disabled = true; });
    return;
  }
  $('#cretry').onclick = () => { if (C.busy) return toast('请先停止录制'); openCam().catch(camErr); };
  window.duo?.mount(true, t);
  const intro = document.createElement('div'); intro.className = 'cam-intro';
  const sc = M.scripts[t.id];
  intro.textContent = (sc?.mtime ? new Date(sc.mtime * 1000).toLocaleString() + ' · ' : '') + (promptBlocks(t)[0]?.text || '').slice(0, 38);
  $('.cam').appendChild(intro);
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
    if (C.busy) return toast('正在录，先停下', 'err');
    C.facing = C.facing === 'user' ? 'environment' : 'user'; LS.set('facing', C.facing);
    $('#cflip').textContent = '⟲ ' + (C.facing === 'user' ? '后置' : '前置');
    try { await openCam(); } catch (err) { camErr(err); }
  });
  $('#cshoot').addEventListener('click', async e => {
    if (C.busy === 'recording') { if (Date.now() - C.t0 > 400) camStop(); return; }
    if (C.busy) return;
    const seq = C.seq;
    pr.gate?.prime();
    C.remoteCount = !e.isTrusted; // 双机按钮通过 click() 触发，断开时只取消遥控倒数。
    C.busy = 'count'; intro.remove();
    try {
      if (!C.out || !C.w || !C.h) throw Error('摄像头还没有画面');
      primeGate(pr);
      pr.pause(); pr.seek(0);
      $('#cmore').classList.add('hidden');
      const storage = await navigator.storage?.estimate?.().catch(() => null);
      if (seq !== C.seq) return;
      if (storage?.quota && storage.quota - storage.usage < 64 * 1024 * 1024)
        throw Error('网页剩余空间不足 64 MB，请先导出旧录像或用系统相机');
      const need = (C.bps + 160000) * Math.max(60, pr.left()) / 8;
      if (storage?.quota && storage.quota - storage.usage < need && !confirm('按当前画质估算，剩余空间可能录不完整篇。仍要继续吗？')) return;
      await countdown($('.cam'));
      if (seq !== C.seq || route.name !== 'cam') return;
      const live = tr => tr.readyState === 'live' && tr.enabled && !tr.muted;
      if (!C.stream.getAudioTracks().some(live) || !C.stream.getVideoTracks().some(live) ||
          !C.out.getVideoTracks().some(live) || $('#live').paused || !$('#live').videoWidth) throw Error('请检查画面和麦克风权限');
      const rec = makeRecorder(C.out);
      const meta = { id: t.id, label: coverOf(t), mk: newMk(), dev: devName(), t0: nowSec(), type: rec.mimeType || '', w: C.w, h: C.h };
      const take = { meta, seq, chunks: [], written: Promise.resolve() };
      rec.ondataavailable = e => { if (e.data?.size) storeChunk(take, e.data); };
      rec.onerror = () => { if (rec === C.rec) camStop(true); };
      rec.onstop = () => finishTake(take);
      rec.start(1000);
      C.rec = rec; C.take = take; C.busy = 'recording';
      C.t0 = Date.now(); camCount();
      for (const tr of C.stream.getTracks()) tr.addEventListener('ended', () => {
        if (rec === C.rec && camRecording()) camStop(true);
      }, { once: true });
      $('#cshoot').classList.add('stop');
      C.timer = setInterval(() => { const x = $('#ctime'); if (x) x.innerHTML = `<span class="recdot"></span>${fmtSec((Date.now() - C.t0) / 1000)}`; }, 500);
      startPlay(pr, C.stream).catch(() => toast('提词未开始，录像仍在继续', 'err'));
    } catch (err) { toast('录制提示：' + err.message, 'err'); }
    finally { if (seq === C.seq && C.busy === 'count') C.busy = ''; }
  });
  const camOpt = (id, key, conv) => $('#' + id).addEventListener('click', e => {
    const b = e.target.closest('button[data-v]'); if (!b) return;
    if (C.busy) return toast('正在录，停下来再换', 'err');
    LS.set(key, conv(b.dataset.v)); $$('#' + id + ' button').forEach(x => x.classList.toggle('on', x === b));
    openCam().catch(camErr);
  });
  $('#camrefit').addEventListener('click', () => { if (C.busy) return; LS.set('camFit2', {}); openCam().catch(camErr); });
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
// 从系统相机或锁屏回来，预览可能已经暂停，旧尺寸仍在。
async function resumePreview() {
  const v = $('#live'), seq = C.seq;
  if (!v || C.busy || !C.out) return;
  v.play().catch(() => {});
  const ready = await camFrames(v, 1800);
  if (C.seq !== seq || C.busy || document.hidden) return;
  if (!ready || v.paused || C.stream.getTracks().some(t => t.muted || t.readyState !== 'live'))
    openCam().catch(camErr);
}
function camErr(err) {
  const x = $('#caminfo');
  const why = err && err.name === 'NotAllowedError' ? '请在系统和浏览器的网站权限里允许相机和麦克风' : '摄像头打不开：' + (err && err.message || err);
  if (x) x.textContent = why + '。可以点「重开预览」或左上角退出。';
}
// 索引与对应分片同一次事务提交。断电后只能看到已完整提交的前缀。
const unsaved = new Map();
function takeDB(action) {
  return KV.open().then(db => new Promise((resolve, reject) => {
    const tx = db.transaction('kv', 'readwrite');
    tx.onabort = () => reject(tx.error || Error('本机存储不可用'));
    const request = action(tx.objectStore('kv'));
    tx.oncomplete = () => resolve(request?.result);
  }));
}
function chunkRange(mk) { return IDBKeyRange.bound('part:' + mk + ':', 'part:' + mk + ':\uffff'); }
function storeChunk(take, part) {
  const index = take.chunks.push(part) - 1, meta = take.meta;
  meta.type = part.type || meta.type;
  const time = nowSec();
  take.written = take.written.then(async () => {
    if (take.failed) return;
    const data = await part.arrayBuffer();
    await takeDB(kv => {
      kv.put(data, 'part:' + meta.mk + ':' + String(index).padStart(8, '0'));
      kv.put({ ...meta, t1: time, interrupted: true, count: index + 1 }, 'take:' + meta.mk);
    });
  }).catch(() => {
    take.failed = true;
    camSay('空间不足或存储失败，请尽快停止并导出，不要刷新');
    toast('录像暂存在本页，停止后请立即保存', 'err');
  });
}
async function listTakes() {
  let rows = [];
  try { rows = await takeDB(kv => kv.getAll(IDBKeyRange.bound('take:', 'take:\uffff'))); } catch { }
  const map = new Map(rows.map(r => [r.mk, r]));
  unsaved.forEach(({ meta }) => map.set(meta.mk, meta));
  A.takes = [...map.values()].filter(r => r.mk !== C.take?.meta.mk);
}
function recoverCard() {
  return A.takes?.length ? `<div class="card"><h2>本机待保存 · ${A.takes.length} 遍</h2>
    ${A.takes.map(m => `<button class="btn block" data-act="recover" data-mk="${esc(m.mk)}">${esc(m.id)} · ${md2(dayOf(m.t0))} ${hm(m.t0)} · ${m.interrupted ? '尝试恢复' : '回放并保存'}</button>`).join('')}</div>` : '';
}
async function recoverTake(mk) {
  if (C.busy) return;
  const meta = A.takes?.find(m => m.mk === mk);
  if (!meta) return;
  C.busy = 'recovering';
  try {
    const blob = unsaved.get(mk)?.blob || new Blob(await takeDB(kv => kv.getAll(chunkRange(mk))), { type: meta.type });
    if (!blob.size) throw Error('没有读到分片');
    camReview(meta, blob);
  } catch { C.busy = ''; toast('暂时读不出，已保留分片', 'err'); }
}
function camStop(interrupted = false) {
  if (C.busy !== 'recording') return;
  C.busy = 'stopping';
  clearInterval(C.timer);
  C.take.meta.interrupted = interrupted; C.take.meta.t1 = nowSec();
  const secs = (Date.now() - (C.f0 || C.t0)) / 1000;
  C.take.meta.fps = C.frames && secs > 1 ? Math.round(C.frames / secs) : 0;
  if (camRecording()) C.rec.stop();
  PR.p?.pause();
  $('#cshoot')?.classList.remove('stop');
  $('#cmore')?.classList.toggle('hidden', !LS.get('camMore', false));
}
async function finishTake(take) {
  clearInterval(C.timer);
  C.busy = 'stopping';
  const m = take.meta;
  if (!m.t1) { m.t1 = nowSec(); m.interrupted = true; }
  await take.written;
  m.count = take.chunks.length;
  const blob = new Blob(take.chunks, { type: m.type || 'video/mp4' });
  m.size = blob.size;
  if (blob.size && !take.failed) {
    try { await takeDB(kv => kv.put(m, 'take:' + m.mk)); } catch { take.failed = true; }
  }
  if (take.failed) unsaved.set(m.mk, { meta: m, blob });
  C.rec = null; C.take = null;
  await listTakes();
  C.busy = '';
  if (!blob.size) return toast('没收到画面，未记为录完，请重试', 'err');
  if (route.name === 'cam' && C.seq === take.seq) camReview(m, blob, true);
  else {
    toast('录像已中断，请在「记录」检查可恢复片段', 'err');
    if (['today', 'log'].includes(route.name)) render();
  }
}
function closeReview() {
  const v = C.review?.box.querySelector('video');
  if (v) { stopPip(v); v.removeAttribute('src'); v.load(); }
  C.review?.box.remove();
  if (C.url) URL.revokeObjectURL(C.url);
  C.url = ''; C.blob = null; C.review = null; C.busy = '';
}
function reviewWarning(v, seconds, played) {
  if (v.error) return '网页无法回看。请先导出文件，核实能否播放。';
  if (v.duration > 0 && v.duration + 2 < seconds) return '文件比计时短了两秒以上，录像可能不完整。请导出后检查片尾。';
  if (played && v.audioTracks?.length === 0) return '回看未检测到音轨。请导出后检查声音。';
  return '';
}
function camReview(m, blob, fresh = false) {
  const { id, mk } = m, file = takeFile(m, blob), name = file.name;
  const box = document.createElement('div'); box.className = 'review';
  C.busy = 'review'; C.blob = blob; C.url = URL.createObjectURL(blob);
  const review = C.review = { mk, m, box, saving: false };
  box.innerHTML = `<button class="btn" id="rclose">× 关闭回看，保留草稿</button>
    <div class="row" style="border:0;color:#fff"><b>${esc(m.label || id)}</b>
    <span class="muted small">${m.w}×${m.h} · ${m.fps ? m.fps + ' 帧 · ' : ''}${(blob.size / 1e6).toFixed(1)} MB · ${fmtSec(m.t1 - m.t0)}</span></div>
    <video src="${C.url}" controls playsinline webkit-playsinline disablepictureinpicture></video>
    <div class="small" id="review-warning" role="status" style="color:#ffca80" hidden></div>
    <div class="small" id="review-note">${unsaved.has(mk) ? '仅暂存在本页，请立即导出。' : m.interrupted ? '录制曾中断，可能只有部分画面。' : ''}请先导出，再到相册或文件核实画面和声音。</div>
    <div class="btns"><button class="btn gold" id="rsave">存到相册或文件</button><button class="btn" id="rsend">传到电脑</button></div>
    <div class="btns"><button class="btn" id="rkeep">已保存，完成</button><button class="btn" id="rredo">保留，再录一遍</button></div>
    <div class="btns"><button class="btn" id="rlater">稍后处理</button><button class="btn" id="rdrop">作废这一遍</button></div>`;
  const player = $('video', box), warning = $('#review-warning', box);
  // WebKit 刚读到画面尺寸时，音轨列表可能还没准备好。
  let played = false;
  const check = () => {
    warning.textContent = reviewWarning(player, m.t1 - m.t0, played);
    warning.hidden = !warning.textContent;
  };
  player.onloadedmetadata = player.ondurationchange = player.onerror = check;
  player.onplaying = () => { played = true; check(); };
  player.audioTracks?.addEventListener('addtrack', check);
  document.body.appendChild(box);
  $('#rsave', box).onclick = async () => {
    try {
      if (navigator.canShare?.({ files: [file] })) await navigator.share({ files: [file], title: name });
      else { const a = document.createElement('a'); a.href = C.url; a.download = name; a.click(); }
      $('#review-note', box).textContent = '导出操作已返回，核实文件能正常回放后再点完成。';
    } catch (err) { toast(err.name === 'AbortError' ? '已取消，可以再试' : '导出失败，请重试', 'err'); }
  };
  const keepMark = () => keepTake(m);
  if (fresh && autoDestination() && !m.interrupted && !unsaved.has(mk) && m.t1 - m.t0 >= (M.cfg.min_seconds ?? 20)) {
    const status = $('#review-note', box);
    status.textContent = '正在检查原片…';
    player.addEventListener('loadedmetadata', () => {
      if (C.review !== review || review.saving || !autoDestination()) return;
      if (!player.videoWidth || reviewWarning(player, m.t1 - m.t0, false)) {
        status.textContent = '请先核对回看，原片尚未自动传出。'; return;
      }
      transferPending(mk, autoDestination());
      status.textContent = '已排队。请保持看稿页和扫码页打开，断线后重新扫码可续传。';
      resumeTransfers(m, blob);
    }, { once: true });
  }
  $('#rsend', box).onclick = async () => {
    if (review.saving || sending === mk) return toast('正在传送这遍');
    const note = $('#review-note', box);
    if (!A.link || !window.opener || window.opener.closed) {
      note.textContent = '请先存好原片。点「稍后处理」，同一 Wi-Fi 下扫电脑传片码，点「同步进度」，在「记录」里打开本遍再传。也可扫码选视频。';
      return;
    }
    if (!confirm('确认保留本遍、同步进度并把原片发到刚扫码的电脑 ' + A.link + '？请在可信 Wi-Fi 下操作。传完仍保留手机草稿。')) return;
    review.saving = true;
    try {
      await keepMark();
      await sendTake(file, m, note);
      transferPending(mk, null);
    } catch (err) { note.textContent = err.message + '。请保留原片，重新扫码可以续传。'; }
    finally { review.saving = false; }
  };
  const complete = async mode => {
    if (sending === mk) return toast('传片中，可先关闭回看');
    if (review.saving) return;
    if (mode !== 'drop' && LS.get('sendQueue', {})[mk]) {
      closeReview();
      toast('这遍仍待传，已保留本机草稿');
      if (mode === 'again') location.hash = 'cam/' + id;
      else location.hash = 'log';
      return;
    }
    if (!confirm(mode === 'drop' ? '确认作废并清除这一遍的本机草稿？' : '已在相册或文件里找到这一遍，确认能播放？确认后清除网页草稿，保留拍摄记录。')) return;
    review.saving = true;
    try {
      if (mode !== 'drop') await keepMark();
      else if (marksAll().some(x => x.mk === mk)) await voidMark(mk);
      if (A.storageError) throw Error('操作未保存');
      try { await takeDB(kv => { kv.delete('take:' + mk); kv.delete(chunkRange(mk)); }); }
      catch (err) { if (!unsaved.has(mk)) throw err; }
      transferPending(mk, null);
      unsaved.delete(mk);
      await listTakes(); closeReview();
      if (mode === 'again' && route.name === 'cam') return;
      if (route.name === 'cam' || mode === 'again') location.hash = (mode === 'again' ? 'cam/' : 't/') + id;
      else render();
    } catch { review.saving = false; toast('本机操作未完成，请保留导出文件并重试', 'err'); }
  };
  $('#rkeep', box).onclick = () => complete('keep');
  $('#rredo', box).onclick = () => complete('again');
  $('#rdrop', box).onclick = () => complete('drop');
  $('#rclose', box).onclick = $('#rlater', box).onclick = () => {
    if (review.saving) return toast('正在处理原片，完成后可关闭');
    closeReview(); location.hash = 'log';
  };
}
window.addEventListener('beforeunload', e => {
  if (camRecording() || C.busy === 'stopping' || unsaved.size || A.storageError) { e.preventDefault(); e.returnValue = ''; }
});
window.addEventListener('pagehide', () => { if (camRecording()) camStop(true); });

// ---------- 记录 ----------
function pageLog(el) {
  const ms = marksAll();
  const byDay = {};
  ms.forEach(m => { (byDay[dayOf(m.t0)] = byDay[dayOf(m.t0)] || []).push(m); });
  const gh = A.data && A.data.gh;
  const n = pendCount();
  el.innerHTML = topBar('记录与同步', esc(syncLine())) + `<div class="wrap">
    ${recoverCard()}${syncConflicts()}
    <div class="card"><h2>同一 Wi-Fi 同步</h2>
      <div id="lan-link" ${A.link ? '' : 'hidden'}><p class="small">仅在刚扫过自己电脑的传片码后使用。对端　${esc(A.link || '')}</p>
      <button class="btn pri block" data-act="lan-send">和这台电脑同步</button></div>
      ${A.link || autoDestination() ? `<button id="auto-transfer" class="btn block" data-act="auto-transfer">${autoDestination() ? '关闭自动传片' : '启用自动传片'}</button>
      <p class="small muted">${autoDestination() ? '仅传到 ' + esc(autoDestination()) + '。' : ''}仅新录且正常结束、达到最低时长的口播参与自动传片。保留两个页面。待传 ${Object.keys(LS.get('sendQueue',{})).length} 遍。</p>` : ''}
      <p id="lan-msg" class="small" role="status">${esc(A.linkMessage || '')}</p>
      <details><summary>用加密文件回传</summary><p class="small">从这里导出后，扫电脑传片码选择该文件。无需提供密码或登录凭证。</p>
      <button class="btn sm" data-act="lan-export">导出加密进度包</button></details></div>
    <div class="card"><h2>同步状态</h2><p class="small">稿件　${dataLine()}</p>
      <p class="small">操作　<span data-sync-status>${syncLine()}</span></p>
      <p class="small">原片　${ms.filter(m => m.t1 && !m.void && !m.n).length} 遍未确认入库</p>
      <div class="small muted">${gh?.token ? '有网自动发送，等电脑回执后才完成。' : '未开启远程回传。请在同一 Wi-Fi 下扫电脑「手机看稿」的传片码，点「同步进度」。'} 原片单独用相册插线或 Wi-Fi 传。</div>
      <button class="btn sm" data-act="refresh">检查电脑回执</button></div>
    ${A.pushErr ? `<div class="note">${esc(A.pushErr)}</div>` : ''}
    ${n && gh && gh.token ? `<button class="btn block" data-act="push" style="margin-bottom:12px">现在传 ${n} 件到电脑</button>` : ''}
    ${Object.keys(byDay).sort().reverse().map(d => `<div class="card"><h2>${md2(d)} 周${wd(d)} <span class="n">${byDay[d].filter(m => !m.void).length} 次</span></h2><div class="marks">${byDay[d].map(markRow).join('')}</div></div>`).join('') || '<div class="card"><div class="empty">还没有。打开一条，点「开录」就会记在这里。</div></div>'}
    <div class="small muted" style="padding:0 4px">「已进电脑」= Mac 已经按时间（或听内容）把视频归到这条了。「等插线拉视频」= 记录到了电脑，视频还在手机上：用线插到 Mac、解锁一下就自动拉。</div>
  </div>`;
}
function pickTopic(title, cb) {
  const d = today();
  const near = M.topics.filter(t => t.eff && t.eff >= addDays(d, -21) && t.eff <= addDays(d, 14)).sort((a, b) => (a.eff < b.eff ? -1 : 1));
  const sh = $('#sheet');
  sh.innerHTML = `<div class="box"><h3>${esc(title)}</h3><input class="search" id="pk-q" placeholder="搜编号或封面字">
    <div class="pick" id="pk-list"></div><div class="btns"><button class="btn" data-act="sheetclose">取消</button></div></div>`;
  sh.classList.remove('hidden');
  const draw = () => {
    const q = $('#pk-q').value.trim().toLowerCase();
    const xs = (q ? M.topics.filter(t => [t.id, t.cover, t.title].join(' ').toLowerCase().includes(q)) : near).slice(0, 60);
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
      <div class="small muted">进度同步　${gh.token ? '联网后自动回传' : '同一 Wi-Fi 扫码回传'} · ${syncLine()}。</div>
      <div class="btns" style="display:flex;gap:8px;margin:10px 0 4px"><button class="btn sm" data-act="refresh">立即刷新</button></div></div>
    <div class="card"><h2>这台设备</h2>
      <label class="small">名字（记录里分得清是手机还是平板录的）<input class="search" id="s-dev" value="${esc(devName())}"></label>
      <div class="small muted">参数只保存在这台设备的当前浏览器。看不到具体型号时可确认一次。</div>
      ${harmony() || devName() === '手机' ? '<button class="btn sm" id="pura-profile">这是 Pura 80 Ultra</button>' : ''}
      ${harmony() ? '' : `<label class="small">打开相机的快捷指令名（可选）<input class="search" id="s-sc" placeholder="比如：口播开相机" value="${esc(LS.get('shortcut', ''))}"></label>
      <div class="small muted">填了以后点「系统相机」会顺手跑这个快捷指令。快捷指令里只放一个动作「打开相机」，模式选「视频」。不填也行：按手机侧面的相机控制键一样。</div>`}</div>
    <div class="card"><h2>边看边录</h2>
      <div class="seg" style="margin-top:4px">${[['4k', '4K（设备给多少用多少）'], ['1080', '1080p'], ['720', '720p（省空间）']].map(([k, l]) => `<button data-q="${k}" class="${LS.get('camQ', '4k') === k ? 'on' : ''}">${l}</button>`).join('')}</div>
      <div class="small muted">网页里直接录：提词贴在屏幕最上面、靠近前置摄像头，露几行、宽多宽、说话才滚、听众头像都在录制页「⋯」里调。4K 开不开得出来看设备，录制页最下面会写实际画质。字只在屏幕上，不会录进视频。</div></div>
    ${shoot ? `<details class="card md"><summary>拍摄要求（每次开拍前看一眼）</summary>${md(shoot)}</details>` : ''}
    <div class="card"><h2>退出</h2><div class="small muted">删掉这台设备上存的看稿密码和文案（开录记录没传完的也会丢）。</div>
      <button class="btn sm" data-act="logout" style="margin-top:8px">退出并清掉</button></div>
    <div class="small muted" style="text-align:center;margin:10px 0">口播看稿 · 运营台手机版 v1（2026-12-07）</div>
  </div>`;
  $('#s-dev').addEventListener('change', e => { LS.set('dev', e.target.value.trim()); toast('记下了', 'ok'); });
  $('#pura-profile')?.addEventListener('click', () => {
    LS.set('pura', true); LS.set('dev', 'Pura 80 Ultra'); render(); toast('已记住这台华为手机');
  });
  $('#s-sc')?.addEventListener('change', e => { LS.set('shortcut', e.target.value.trim()); toast('记下了', 'ok'); });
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
// 切到相机 App 时保留小窗，离开这个提词页或结束本遍时明确关掉。
async function stopPip(v = PIP.v) {
  clearTimeout(shortcutTimer);
  if (!v) return;
  if (v === PIP.v) PIP.attempt = null;
  v.pause();
  try {
    if (document.pictureInPictureElement === v && document.exitPictureInPicture) await document.exitPictureInPicture();
    else if (v.webkitPresentationMode === 'picture-in-picture') v.webkitSetPresentationMode('inline');
    if (document.fullscreenElement === v) await document.exitFullscreen();
    else if (v.webkitDisplayingFullscreen) v.webkitExitFullscreen();
  } catch {
    v.removeAttribute('src'); v.load();
    if (v === PIP.v && PIP.url) v.src = PIP.url;
  }
}
function clearPip() {
  PIP.seq++;
  clearTimeout(PIP.timer);
  const v = PIP.v;
  stopPip(v);
  if (v) { v.removeAttribute('src'); v.load(); v.remove(); }
  if (PIP.url) URL.revokeObjectURL(PIP.url);
  PIP.v = null; PIP.url = ''; PIP.key = '';
}
function pagePip(el) {
  const t = M.byId[route.arg];
  if (!t) { location.hash = 'today'; return; }
  closeSheet();   // 这页自己有「录完了」，别让别的页弹出来的那张挡着
  const seg = (id, cur, opts) => `<div class="seg" id="${id}">${opts.map(([v, l]) => `<button data-v="${v}" class="${String(cur) === v ? 'on' : ''}">${l}</button>`).join('')}</div>`;
  el.innerHTML = topBar(`${t.id} · ${readingLabel(t.id)}小窗提词`, '', '#t/' + encodeURIComponent(t.id)) + `<div class="wrap pip">
    <div class="small muted" style="margin:2px 2px 10px">这里播放的是提词视频。请在系统相机里取景、录像。要在网页里看自己，请选<a class="sync-link" href="#cam/${esc(t.id)}">边看边录 ›</a></div>
    <div class="pipbox" id="pipbox"><div class="pipwait" id="pipwait">正在准备…</div></div>
    <div class="row2"><button class="btn gold big" id="pipgo" disabled>⧉ 开小窗</button><button class="btn big" id="pipclose">关闭小窗</button></div>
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
      <li>点小窗上的 × 或回这里点「关闭小窗」，计时保留。点「录完了」结束计时并关闭小窗。</li>
    </ol></div>`;
  const box = $('#pipbox'), go = $('#pipgo'), wait = $('#pipwait');
  $('#pipclose').onclick = () => { stopPip(); toast('已请求关闭。若小窗还在，轻点小窗，再点 ×。'); };
  const pend = () => {
    const x = $('#pippend'); if (!x) return;
    const p = A.pend;
    x.innerHTML = p ? `<div class="card"><div class="small muted">${hm(p.t0)} 记下开录 ${esc(p.id)}${p.id !== t.id ? '（另一篇稿）' : ''}</div>
      <div class="btns" style="margin-top:8px"><button class="btn" id="pipvoid">这次不算</button><button class="btn red" id="pipdone">■ 录完了</button></div></div>` : '';
    const fin = async kind => {
      stopPip();
      const q = A.pend; if (!q) return pend();
      $('#pipvoid').disabled = $('#pipdone').disabled = true;
      if (kind === 'void') await voidMark(q.mk); else await endMark(q.mk);
      A.pend = null; LS.del('pend'); updatePendBadge(); pend();
      toast(kind === 'void' ? '这次不算，已作废' : `记下了：${hm(q.t0)}–${hm(nowSec())} 录的归到 ${q.id}`, 'ok');
    };
    if (p) { $('#pipvoid').onclick = () => fin('void'); $('#pipdone').onclick = () => fin('done'); }
  };
  pend();
  if (!pipCan()) { wait.textContent = '这台设备的浏览器做不了小窗视频（iPhone 要 iOS 17 以上的 Safari）。可以用「提词」页，或「系统相机」。'; return; }
  const blocks = promptBlocks(t);
  const make = async () => {
    const key = JSON.stringify([t.id, readingScript(t.id)?.rev, P.cpm, P.lines, pipLead(), blocks.map(b => b.text).join('\n').length, A.data && A.data.gen]);
    if (PIP.key === key && PIP.v) return show();
    const my = ++PIP.seq; go.disabled = true;
    box.innerHTML = ''; box.appendChild(wait); wait.textContent = '正在把稿子做成小窗视频… 0%';
    try {
      const r = await pipMake(blocks, { cpm: P.cpm, lines: P.lines, lead: pipLead() }, f => { if (my === PIP.seq) wait.textContent = `正在把稿子做成小窗视频… ${Math.round(f * 100)}%`; }, () => my === PIP.seq && route.name === 'pip');
      if (!r || my !== PIP.seq) return;
      if (PIP.url) URL.revokeObjectURL(PIP.url);
      PIP.url = URL.createObjectURL(r.blob); PIP.key = key; PIP.secs = r.secs;
      const v = document.createElement('video');
      v.className = 'pipv'; v.muted = true; v.playsInline = true; v.controls = true; v.preload = 'auto';
      v.setAttribute('playsinline', ''); v.setAttribute('muted', '');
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
  const later = () => { clearPip(); go.disabled = true; PIP.timer = setTimeout(make, 700); };
  const root = $('#pipset');
  $('#scpm', root).addEventListener('input', e => { P.cpm = +e.target.value; LS.set('cpm', P.cpm); $('#scpm-v', root).textContent = P.cpm; later(); });
  $('#slines', root).addEventListener('input', e => { P.lines = +e.target.value; LS.set('pLines', P.lines); $('#slines-v', root).textContent = P.lines; later(); });
  $('#slead', root).addEventListener('click', e => { const b = e.target.closest('button[data-v]'); if (!b) return; LS.set('pipLead', +b.dataset.v); $$('#slead button').forEach(x => x.classList.toggle('on', x === b)); later(); });
  go.addEventListener('click', async () => {
    const v = PIP.v; if (!v) return;
    const attempt = PIP.attempt = {};
    if (A.pend && A.pend.id !== t.id) return toast('请先结束上一条的计时', 'err');
    go.disabled = true;
    try {   // 要在点按钮的这一下里直接开，iPhone 才肯
      if (document.pictureInPictureElement !== v && v.webkitPresentationMode !== 'picture-in-picture') {
        if (v.requestPictureInPicture) await v.requestPictureInPicture();
        else if (v.webkitSupportsPresentationMode && v.webkitSupportsPresentationMode('picture-in-picture')) v.webkitSetPresentationMode('picture-in-picture');
        else throw new Error('这个浏览器开不了画中画');
      }
      if (v !== PIP.v || PIP.attempt !== attempt) return stopPip(v);
      if (!A.pend) { const m = await startMark(t, 'cam'); A.pend = m; LS.set('pend', m); }
      if (v !== PIP.v) return pendBadge();
      pend(); if (PIP.attempt === attempt) cameraShortcut(600);
    } catch (err) { toast('小窗开不了：' + (err && err.message || err), 'err'); }
    finally { if (v === PIP.v) go.disabled = false; }
  });
  make();
}

// 看稿页保留密码和本机数据。进度只传密文，原片需要单独确认。
async function progressPack(transfer) {
  if (A.needPw || !A.K) throw Error('请重新解锁');
  return seal({ type: 'koubo-progress', transfer, events: A.events.filter(e => !e.conflict).slice(0, 3000).map(outgoing) }, A.K);
}
// 只有收到本次扫码电脑的加密回执，才向同一个窗口发送录像。
// 仅本浏览器确认过的电脑能接收新遍次。队列只记草稿编号，每次发送仍要验证电脑的加密回执。
function autoDestination() {
  const link = LS.get('autoTransfer', null);
  return A.K && !A.needPw && link?.salt === A.K.salt ? link.origin : '';
}
function takeFile(m, blob) {
  const type = (blob.type || m.type || 'video/mp4').split(';')[0];
  const ext = /quicktime/.test(type) ? 'mov' : /webm/.test(type) ? 'webm' : 'mp4';
  return new File([blob], m.id + '_' + m.mk + '.' + ext, { type });
}
async function keepTake(m) {
  const old = marksAll().find(x => x.mk === m.mk);
  if (old && (old.void || old.id !== m.id)) throw Error('该遍已作废或更换选题，请核对');
  if (!old) await addEvent({ ev: 'start', mk:m.mk, id:m.id, label:m.label, t:m.t0, dev:m.dev, how:'web' });
  if (!old?.t1) await addEvent({ ev:'end', mk:m.mk, t:m.t1 });
  if (A.storageError) throw Error('记录未保存，请先导出原片');
}
function transferPending(mk, dst) {
  const queue = LS.get('sendQueue', {});
  if (dst) queue[mk] = dst; else delete queue[mk];
  LS.set('sendQueue', queue);
}
let sending = '', retryTimer;
async function resumeTransfers(fresh, blob, attempt = 0) {
  const dest = autoDestination();
  if (!dest || !A.data || sending || dest !== A.link || !window.opener || window.opener.closed) return;
  const queue = LS.get('sendQueue', {});
  const m = fresh || A.takes?.find(v => queue[v.mk] === dest && !v.interrupted);
  if (!m || queue[m.mk] !== dest) return;
  const note = C.review?.mk === m.mk ? $('#review-note') : $('#lan-msg') || document.createElement('span');
  sending = m.mk;
  clearTimeout(retryTimer);
  try {
    const data = blob || new Blob(await takeDB(kv => kv.getAll(chunkRange(m.mk))), { type:m.type });
    if (!data.size || (m.size && data.size !== m.size)) throw Error('分片不完整，请检查草稿');
    if (autoDestination() !== dest || A.link !== dest) return;
    await keepTake(m);
    const filed = await sendTake(takeFile(m, data), m, note, dest);
    transferPending(m.mk, null);
    if (filed) note.textContent += ' · 手机草稿已保留';
    if (!note.isConnected) toast(note.textContent);
    retryTimer = setTimeout(() => resumeTransfers(), 300);
  } catch (e) {
    note.textContent = e.message + '。草稿保留，' + (attempt < 2 ? '正在重试…' : '回到同一 Wi-Fi 后请重开扫码页续传。');
    if (attempt < 2) retryTimer = setTimeout(() => resumeTransfers(m, blob, attempt + 1), 1200 * (attempt + 1));
  } finally { sending = ''; }
}
function toggleTransfer() {
  if (autoDestination()) {
    LS.del('autoTransfer'); LS.del('sendQueue'); clearTimeout(retryTimer);
  } else {
    if (!A.link || !window.opener || window.opener.closed) return toast('请先扫码连接 Mac');
    if (!confirm('仅在可信 Wi-Fi 使用。以后正常录完的口播会自动保留并传到 ' + A.link + '，可能触发已有剪辑流程。原片在局域网内使用 HTTP 传输，手机保留草稿。开启吗？')) return;
    LS.set('autoTransfer', {origin:A.link, salt:A.K.salt});
  }
  render();
}

async function sendTake(file, m, note, dest = '') {
  const tab = window.opener, origin = A.link;
  const ref = Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('');
  const env = await progressPack({ ref, host: new URL(origin).host });
  note.textContent = '正在同步拍摄记录，请保持两个页面打开…';
  return new Promise((resolve, reject) => {
    let sent = false, finished = false, timer;
    const finish = (err, filed) => {
      finished = true;
      clearTimeout(timer);
      window.removeEventListener('message', receive);
      if (err) reject(err); else resolve(filed);
    };
    const wait = () => {
      clearTimeout(timer);
      timer = setTimeout(() => finish(Error('没有收到电脑回执')), 60000);
    };
    const receive = async e => {
      if (e.source !== tab || e.origin !== origin) return;
      if (!sent && e.data?.type === 'kb-result') {
        try {
          const d = await openEnv(e.data.env, A.K);
          if (finished || d.transfer?.ref !== ref || sent) return;
          if (dest && (dest !== autoDestination() || dest !== A.link || LS.get('sendQueue', {})[m.mk] !== dest)) throw Error();
          const receipt = d.marks?.[m.mk];
          if (!receipt?.t1 || receipt.void || receipt.how !== 'web' || receipt.id !== m.id) throw Error();
          sent = true;
          tab.postMessage({ type: 'kb-video', file, ref }, origin);
          note.textContent = '正在传到电脑，请勿锁屏…';
          wait();
        } catch { finish(Error('未确认本遍拍摄记录')); }
      } else if (sent && e.data?.type === 'kb-upload' && e.data.ref === ref) {
        note.textContent = e.data.msg;
        if (e.data.done) finish(e.data.ok ? null : Error(e.data.msg || '未确认入库'), e.data.filed);
        else wait();
      }
    };
    window.addEventListener('message', receive);
    wait();
    try { tab.postMessage({ type: 'kb-progress', env }, origin); }
    catch (err) { finish(err); }
  });
}
async function sendLocal(file) {
  try {
    const pack = await progressPack();
    if (file) {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([JSON.stringify(pack)], { type: 'application/json' }));
      link.download = 'koubo-' + Date.now() + '.json'; link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 60000);
      return;
    }
    if (!A.link || !window.opener || window.opener.closed) throw Error('扫码页已关闭，请重新扫码');
    A.linkMessage = '正在等待电脑回执，若停在这里，请切回扫码页。';
    $('#lan-msg').textContent = A.linkMessage;
    window.opener.postMessage({ type: 'kb-progress', env: pack }, A.link);
  } catch (err) { toast(err.message, 'err'); }
}
window.addEventListener('message', async e => {
  if (!window.opener || e.source !== window.opener || !/^http:\/\/(?:\d{1,3}\.){3}\d{1,3}(:\d+)?$/.test(e.origin)) return;
  if (e.data?.type === 'kb-connect' && location.hash === '#log') {
    A.link = e.origin;
    resumeTransfers();
    if (!A.needPw && A.data && !pinned()) render();
  } else if (e.data?.type === 'kb-result' && A.link === e.origin && A.K && !A.needPw) {
    try {
      const changed = await acceptBundle({ env: e.data.env });
      A.linkMessage = changed ? '电脑已返回最新进度，请看下方同步状态。' : '收到回执，请核对当前版本。';
      A.via = '同一 Wi-Fi'; A.offline = false;
      if (route.name === 'log' && !pinned()) render();
      else toast(A.linkMessage);
    } catch { toast('电脑回执无法校验，操作已保留', 'err'); }
  }
});
window.addEventListener('load', () => {
  if (window.opener && location.hash === '#log') window.opener.postMessage({ type: 'kb-ready' }, '*');
});

// ---------- 点击 ----------
const ACT = {
  'auto-transfer': toggleTransfer,
  'lan-export': () => sendLocal(true),
  'lan-send': () => sendLocal(false),
  recover: (e, d) => recoverTake(d.mk),
  'edit-progress': (e, d) => editProgress(d.id),
  'choose-script': async (e, d) => {
    if (readingScript(d.id)?.rev !== d.rev && await editFields(M.byId[d.id], { scriptRev: d.rev })) render();
  },
  read: async (e, d) => { if (await editFields(M.byId[d.id], { readRev: readingScript(d.id).rev })) render(); },
  resolve: (e, d) => resolveMobile(d),
  rec: (e, d) => { const t = M.byId[d.id]; if (t) recWithCamera(t); },
  penddone: () => pendFinish('done'),
  pendvoid: () => pendFinish('void'),
  pendp: () => closeSheet(),
  pendhide: () => closeSheet(),
  pendresume: () => showPend(),
  sheetclose: () => closeSheet(),
  push: () => pushEvents().then(() => render()),
  refresh: () => refresh().then(() => toast(A.offline ? '无法确认更新，当前显示本机缓存' : A.next ? '退出当前页后换新版' : '已检查同步包', A.offline ? 'err' : 'ok')),
  mfix: (e, d) => fixSheet(d.mk),
  mvoid: async (e, d) => { closeSheet(); await voidMark(d.mk); toast('这次不算了', 'ok'); render(); },
  mre: (e, d) => { closeSheet(); pickTopic('其实录的是哪条？', async t => { if (!t) return; await fixMark(d.mk, t); toast(`改成 ${t.id} 了`, 'ok'); render(); }); },
  logout: async () => {
    if (A.takes?.length || unsaved.size) return toast('请先在记录页处理本机录像', 'err');
    const willLose = pendCount();
    if (willLose && !confirm(`还有 ${pendCount()} 项操作没收到电脑确认，退出就丢了。确定？`)) return;
    if (!willLose && !confirm('退出并删掉这台设备上的密码和文案？')) return;
    await KV.del('keys'); await KV.del('env'); await KV.del('events'); LS.del('pend');
    LS.del('autoTransfer'); LS.del('sendQueue');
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
