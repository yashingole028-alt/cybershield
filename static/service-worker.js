/**
 * CyberShield Service Worker
 * Strategy:
 *   - App shell (HTML, CSS, JS, fonts, favicon) → cache-first, updated in background
 *   - /api/quiz                                 → cache-first with network fallback (static data)
 *   - All other /api/* requests                 → network-only (live data, no stale results)
 *   - Navigation requests                       → serve cached index.html when offline
 */

const CACHE_VERSION = 'cs-v2';

// Resources pre-cached when the SW installs (the app shell).
// These paths must resolve from the origin root.
const SHELL_URLS = [
  '/',
  '/static/css/style.css',
  '/static/js/i18n.js',
  '/static/js/app.js',
  '/static/favicon.svg',
  '/static/manifest.json',
  '/static/fonts/atkinson-hyperlegible-latin-400-normal.woff2',
  '/static/fonts/atkinson-hyperlegible-latin-700-normal.woff2',
  '/static/fonts/hind-latin-400-normal.woff2',
  '/static/fonts/hind-latin-600-normal.woff2',
  '/static/fonts/hind-devanagari-400-normal.woff2',
  '/static/fonts/hind-devanagari-600-normal.woff2',
  '/static/fonts/ibm-plex-mono-latin-400-normal.woff2',
  '/api/quiz',
  '/privacy',
  '/terms',
];

// ── Install: pre-cache shell ───────────────────────────────────────────────
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_VERSION).then((cache) => cache.addAll(SHELL_URLS))
  );
  // Skip waiting so a new SW takes over immediately on next page load
  self.skipWaiting();
});

// ── Activate: delete old caches ────────────────────────────────────────────
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_VERSION).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

// ── Fetch ──────────────────────────────────────────────────────────────────
self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);

  // Only handle same-origin GET requests; let everything else pass through
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;

  const path = url.pathname;

  // Network-only: live API endpoints (not the static /api/quiz)
  if (path.startsWith('/api/') && path !== '/api/quiz') {
    // Let the browser handle it; no SW interception
    return;
  }

  // Cache-first with network fallback for the app shell and /api/quiz
  event.respondWith(
    caches.match(request).then((cached) => {
      const networkFetch = fetch(request)
        .then((response) => {
          // Only cache valid same-origin responses
          if (response && response.status === 200 && response.type === 'basic') {
            const clone = response.clone();
            caches.open(CACHE_VERSION).then((cache) => cache.put(request, clone));
          }
          return response;
        })
        .catch(() => null);

      // Return cached immediately if available; update cache in background
      return cached || networkFetch.then((r) => {
        if (r) return r;
        // Offline fallback for navigation requests → serve cached index.html
        if (request.mode === 'navigate') {
          return caches.match('/');
        }
        return new Response('Offline', { status: 503, statusText: 'Service Unavailable' });
      });
    })
  );
});
