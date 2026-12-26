'use strict';

const SHARE_CACHE = 'unidrop-share-v1';
const MAX_SHARED_FILES = 25;
const MAX_SHARED_TEXT_CHARS = 256 * 1024;

self.addEventListener('install', event => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim());
});

async function handleShareTarget(request, reqUrl) {
  try {
    const fd = await request.formData();
    const parts = [];
    for (const field of ['title', 'text', 'url']) {
      const val = fd.get(field);
      if (typeof val === 'string' && val.trim()) parts.push(val.trim());
    }
    const text = parts.join('\n').slice(0, MAX_SHARED_TEXT_CHARS);
    const files = fd.getAll('files')
      .filter(f => f && typeof f === 'object' && typeof f.arrayBuffer === 'function' && Number.isFinite(f.size) && f.size >= 0)
      .slice(0, MAX_SHARED_FILES);

    await caches.delete(SHARE_CACHE);
    const cache = await caches.open(SHARE_CACHE);
    const scopeBase = self.registration.scope;
    const fileMeta = [];
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      const key = new URL('__share-file/' + i, scopeBase).href;
      await cache.put(key, new Response(f, {
        headers: { 'Content-Type': 'application/octet-stream' }
      }));
      fileMeta.push({ key, name: String(f.name || ('shared-' + i)), type: String(f.type || ''), size: f.size });
    }
    const payloadUrl = new URL('__share-payload.json', scopeBase).href;
    await cache.put(payloadUrl, new Response(JSON.stringify({ text, files: fileMeta }), {
      headers: { 'Content-Type': 'application/json' }
    }));
  } catch (err) {
    // Redirect cleanly without auto-sending even if formData parsing fails.
  }
  return Response.redirect(new URL('?shared=1', reqUrl).href, 303);
}

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  if (event.request.method === 'POST' && url.searchParams.get('share-target') === '1') {
    event.respondWith(handleShareTarget(event.request, url));
  }
});
