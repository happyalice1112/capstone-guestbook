/* 오프라인 캐시. 같은 출처(same-origin)의 정상 응답만 캐시합니다. */
'use strict';
const CACHE = 'cgb-v3';
const ASSETS = ['./', './index.html', './app.css', './app.js', './security.js', './manifest.webmanifest', './robot.png',
  './icon-180.png', './icon-192.png', './icon-512.png', './PretendardVariable.woff2'];
const cacheable = res => res && res.ok && res.type === 'basic';

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;          // 외부 요청은 관여하지 않음
  if (req.mode === 'navigate') {
    // 화면(HTML)은 온라인이면 최신본, 오프라인이면 캐시
    e.respondWith((async () => {
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 3000);
        const res = await fetch(req, { signal: ctrl.signal });
        clearTimeout(timer);
        if (cacheable(res)) { const c = await caches.open(CACHE); await c.put('./index.html', res.clone()); }
        return res;
      } catch (_) {
        return (await caches.match('./index.html')) || (await caches.match('./')) || Response.error();
      }
    })());
    return;
  }
  // 정적 파일: 캐시 우선, 없으면 네트워크 (스크립트/스타일은 항상 최신 캐시 버전과 함께 갱신)
  e.respondWith(caches.match(req, { ignoreSearch: true }).then(hit => hit || fetch(req).then(res => {
    if (cacheable(res)) { const cp = res.clone(); caches.open(CACHE).then(c => c.put(req, cp)); }
    return res;
  })));
});