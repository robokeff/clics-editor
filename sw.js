// קליקסכיף, service worker: lets the installed app open without internet.
// The page always comes from the network first, so a new version is never
// held back; the stored copy opens only when there is no internet, or when
// the network has not begun to answer within 5 seconds.
// The version check of index.html (?check=) is never touched here.
const CACHE = 'clicskeff-page-v1';
const PAGE = new URL('./', self.location).href;
const isPage = url => url.origin === self.location.origin &&
  (url.pathname === new URL(PAGE).pathname || url.pathname === new URL('index.html', PAGE).pathname);
const keep = async res => (await caches.open(CACHE)).put(PAGE, res);
const wait = ms => new Promise(done => setTimeout(done, ms));

self.addEventListener('install', e => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then(c => c.add(PAGE)));
});
self.addEventListener('activate', e => e.waitUntil((async () => {
  // only this app's own old copies: other sites share this address
  for (const k of await caches.keys()) if (k.startsWith('clicskeff-') && k !== CACHE) await caches.delete(k);
  await self.clients.claim();
})()));

self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || !isPage(url) || url.searchParams.has('check')) return;
  const opening = req.mode === 'navigate';
  if (!opening && req.cache !== 'reload') return;   // 'reload' = the automatic update fetching the new file
  const net = fetch(req);
  e.waitUntil(net.then(res => { if (res.status === 200 && !res.redirected) return keep(res.clone()); }).catch(() => { }));
  e.respondWith(opening ? open(net) : net);
});
async function open(net) {
  const kept = await caches.open(CACHE).then(c => c.match(PAGE)).catch(() => null);
  if (!kept) return net;
  return Promise.race([net.then(res => res.status >= 500 ? kept : res, () => kept), wait(5000).then(() => kept)]);
}
