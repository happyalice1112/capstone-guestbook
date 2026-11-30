/* 오프라인 캐시. 같은 출처(same-origin)의 정상 응답만 캐시합니다.
 * 코드(HTML·JS·CSS·manifest)는 네트워크 우선 → 업데이트 시 옛 코드와 섞이지 않음.
 * 이미지·폰트는 캐시 우선. 오프라인이면 모두 캐시로 동작. */
'use strict';
const CACHE = 'cgb-v4';
const ASSETS = ['./', './index.html', './app.css', './app.js', './security.js', './manifest.webmanifest', './robot.png',
  './icon-180.png', './icon-192.png', './icon-512.png', './PretendardVariable.woff2'];
const CODE = new Set(['document', 'script', 'style', 'manifest']);
const cacheable = res => res && res.ok && res.type === 'basic';

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

async function networkFirst(req, key) {
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3000);
    const res = await fetch(req, { signal: ctrl.signal, cache: 'no-cache' });
    clearTimeout(timer);
    if (cacheable(res)) { const c = await caches.open(CACHE); await c.put(key || req, res.clone()); }
    return res;
  } catch (_) {
    return (await caches.match(key || req, { ignoreSearch: true })) || (await caches.match('./index.html')) || Response.error();
  }
}
async function cacheFirst(req) {
  const hit = await caches.match(req, { ignoreSearch: true });
  if (hit) return hit;
  const res = await fetch(req);
  if (cacheable(res)) { const c = await caches.open(CACHE); c.put(req, res.clone()); }
  return res;
}
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;            // 외부 요청은 관여하지 않음
  if (req.mode === 'navigate') return e.respondWith(networkFirst(req, './index.html'));
  if (CODE.has(req.destination)) return e.respondWith(networkFirst(req));
  e.respondWith(cacheFirst(req));
});