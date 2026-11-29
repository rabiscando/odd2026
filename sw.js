"use strict";

const CACHE_NAME = "odd2026-icons-v1";
const ICON_ASSETS = [
  "./icons/icon-192.png",
  "./icons/icon-512.png",
  "./icons/icon-maskable.png",
  "./icons/apple-touch-icon.png"
];

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(ICON_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", event => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.includes("/api/") || url.pathname.includes("/escudo-mestre")) return;

  if (url.pathname.includes("/icons/")) {
    event.respondWith(caches.match(req).then(cached => cached || fetch(req)));
    return;
  }

  event.respondWith(
    fetch(req).catch(async () => {
      const hit = await caches.match(req);
      if (hit) return hit;
      if (req.mode === "navigate") {
        return new Response(
          "<!doctype html><html lang='pt-BR'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Sem conexão — ODD 2026</title><body style='font-family:sans-serif;background:#1f2b23;color:#e3e8d6;display:grid;place-items:center;min-height:100vh;margin:0;padding:20px;text-align:center'><div><h1 style='margin:0 0 8px'>Sem conexão</h1><p style='margin:0 0 16px;color:#c9d3c1'>Reconecte à internet para sincronizar com sua mesa.</p><button onclick='location.reload()' style='padding:10px 18px;border-radius:8px;border:0;background:#2f6446;color:#fff;font-weight:700;cursor:pointer'>Tentar novamente</button></div></body></html>",
          { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } }
        );
      }
      return Response.error();
    })
  );
});
