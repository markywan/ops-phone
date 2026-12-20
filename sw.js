// 口播看稿：离线也能打开。
// 网页文件：有网先取新的（最多等 2.5 秒，取不到或太慢就用存下的），这样新版推上去以后手机打开一次就换新；
// data.bin（加密的排期和文案）先取新的、取不到用存下的。
// 改了网页文件就把 V 改一下（app.js 里的 APP_V 也跟着改），手机下次打开会换新的。
const V = 'kb-2026-12-21b';
const SHELL = ['./', 'index.html', 'app.js', 'duo.js', 'style.css', 'manifest.webmanifest', 'icon-180.png', 'icon-512.png'];

self.addEventListener('install', e => {
  // cache: 'reload'：装新版时绕开浏览器自己的缓存，不然可能把旧的 app.js 又存一遍
  e.waitUntil(caches.open(V).then(c => c.addAll(SHELL.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => /^kb-2026-/.test(k) && k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin) return; // GitHub 接口、别的网站不管
  if (url.pathname.endsWith('/data.bin')) {
    e.respondWith(fetch(req, { cache: 'no-store' }).then(r => {
      if (r.ok) { const c = r.clone(); e.waitUntil(caches.open(V).then(x => x.put('data.bin', c))); }
      return r;
    }).catch(() => caches.match('data.bin').then(r => {
      if (!r) return Response.error();
      const headers = new Headers(r.headers); headers.set('X-KB-Cache', '1');
      return new Response(r.body, { headers });
    })));
    return;
  }
  e.respondWith((async () => {
    const net = fetch(new Request(req.url, { cache: 'no-cache' })).then(r => {
      if (r.ok && r.type === 'basic') { const c = r.clone(); return caches.open(V).then(x => x.put(req.url, c)).then(() => r); }
      return r;
    });
    const hit = await caches.match(req, { ignoreSearch: true });
    if (!hit) { try { return await net; } catch (err) { return (await caches.match('index.html')) || Response.error(); } }
    const r = await Promise.race([net.catch(() => null), new Promise(res => setTimeout(() => res(null), 2500))]);
    if (r && r.ok) return r;
    e.waitUntil(net.catch(() => null));   // 太慢就先用存下的，后台接着取新的
    return hit;
  })());
});
