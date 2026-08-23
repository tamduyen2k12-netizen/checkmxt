const CACHE_NAME = 'checkmxt-shell-v1';
const APP_SHELL = ['/', '/status', '/static/manifest.webmanifest'];

self.addEventListener('install', event => {
    event.waitUntil(caches.open(CACHE_NAME).then(async cache => {
        await Promise.all(APP_SHELL.map(async url => {
            try { await cache.add(url); } catch (error) { return; }
        }));
    }));
    self.skipWaiting();
});

self.addEventListener('activate', event => {
    event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', event => {
    if (event.request.method !== 'GET') return;
    event.respondWith(fetch(event.request).catch(() => caches.match(event.request)));
});