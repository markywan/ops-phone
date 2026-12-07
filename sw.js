// 口播看稿：离线也能打开。网页文件先用存下的、后台再取新的；data.bin（加密的排期和文案）先取新的、取不到用存下的。
// 改了网页文件就把 V 改一下，手机下次打开会换新的。
const V = 'kb-2026-12-07c';
const SHELL = ['./', 'index.html', 'app.js', 'style.css', 'manifest.webmanifest', 'icon-180.png', 'icon-512.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin) return; // GitHub 接口、别的网站不管
  if (url.pathname.endsWith('/data.bin')) {
    e.respondWith(fetch(req, { cache: 'no-store' }).then(r => {
      if (r.ok) { const c = r.clone(); e.waitUntil(caches.open(V).then(x => x.put('data.bin', c))); }
      return r;
    }).catch(() => caches.match('data.bin').then(r => r || Response.error())));
    return;
  }
  e.respondWith((async () => {
    const hit = await caches.match(req, { ignoreSearch: true });
    const net = fetch(req).then(r => {
      if (r.ok && r.type === 'basic') { const c = r.clone(); return caches.open(V).then(x => x.put(req, c)).then(() => r); }
      return r;
    });
    if (hit) { e.waitUntil(net.catch(() => null)); return hit; }
    try { return await net; } catch (err) { return (await caches.match('index.html')) || Response.error(); }
  })());
});
