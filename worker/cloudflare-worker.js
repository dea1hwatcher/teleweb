// TeleWEB Gateway for Cloudflare Workers (cloudflare:sockets).
//
// Deploy this to Cloudflare Workers to bypass DPI blocking of Telegram WebSockets.
// When deployed, set your worker domain (e.g. worker.user.workers.dev) in TeleWEB WebUI.
//
// Contract:
//   wss://<worker-domain>/apiws?dst=<telegram-ip>&dc=<dc-id>
//   Sec-WebSocket-Protocol: binary

import { connect } from "cloudflare:sockets";

const ALLOWED_DESTINATIONS = new Set([
  "91.105.192.100",  // DC203 CDN
  "149.154.167.51",  // DC2
  "149.154.167.91",  // DC4
  "149.154.167.220", // DC2
  "149.154.171.5",   // DC5
  "149.154.175.50",  // DC1
  "149.154.175.100", // DC3
  "149.154.175.10",  // DC1 Test
  "149.154.167.40",  // DC2 Test
  "149.154.175.117", // DC3 Test
]);

const TELEGRAM_PORT = 443;
const CONNECT_TIMEOUT_MS = 3000;
// Accept one full Go maxWSFrame even when it fills the entire queue.
const MAX_PENDING_BYTES = 16 * 1024 * 1024;
const MAX_PENDING_MESSAGES = 512;
const WORKER_VERSION = "2026-12-14";
const UTF8_ENCODER = new TextEncoder();

function extractBinaryFrame(data) {
  if (typeof Blob !== "undefined" && data instanceof Blob) {
    const blob = data;
    return { size: blob.size, read: async () => new Uint8Array(await blob.arrayBuffer()) };
  }
  if (data instanceof ArrayBuffer) {
    const copy = new Uint8Array(data.slice(0));
    return { size: copy.byteLength, read: async () => copy };
  }
  if (ArrayBuffer.isView(data)) {
    const copy = new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice();
    return { size: copy.byteLength, read: async () => copy };
  }
  return null;
}

function timingSafeEqualString(a, b) {
  const bytesA = UTF8_ENCODER.encode(String(a));
  const bytesB = UTF8_ENCODER.encode(String(b));
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i++) {
    const ba = i < bytesA.length ? bytesA[i] : 0;
    const bb = i < bytesB.length ? bytesB[i] : 0;
    diff |= ba ^ bb;
  }
  return diff === 0;
}

function extractWorkerToken(request, url) {
  const headerToken = request.headers.get("X-Teleweb-Token");
  if (headerToken && headerToken.trim().length > 0) {
    return headerToken.trim();
  }
  const authHeader = request.headers.get("Authorization");
  if (authHeader) {
    const match = /^\s*Bearer\s+(.+?)\s*$/i.exec(authHeader);
    if (match && match[1]) {
      return match[1];
    }
  }
  return url.searchParams.get("token") || "";
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);

    if (url.pathname !== "/apiws" && url.pathname !== "/apiws_test") {
      return new Response("not found", { status: 404 });
    }
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response(`expected a websocket upgrade\nTeleWEB Worker ${WORKER_VERSION}\n`, {
        status: 426,
        headers: { "X-Teleweb-Worker": WORKER_VERSION },
      });
    }
    const expectedToken = typeof env?.TELEWEB_TOKEN === "string" ? env.TELEWEB_TOKEN.trim() : "";
    if (expectedToken) {
      const providedToken = extractWorkerToken(request, url);
      if (!providedToken || !timingSafeEqualString(expectedToken, providedToken)) {
        return new Response("forbidden", { status: 403 });
      }
    }

    const destination = url.searchParams.get("dst");
    if (!destination || !ALLOWED_DESTINATIONS.has(destination)) {
      return new Response("destination not allowed", { status: 403 });
    }

    if (!request.headers.get("Sec-WebSocket-Protocol")?.split(",").some((p) => p.trim() === "binary")) {
      return new Response("binary websocket subprotocol required", { status: 400 });
    }

    let upstream;
    let timer;
    let timedOut = false;
    try {
      upstream = connect({ hostname: destination, port: TELEGRAM_PORT });
      // Swallow a rejection that happens before the post-upgrade handler
      // below attaches; once attached, that one drives shutdown(1011).
      upstream.closed.catch(() => {});
      await Promise.race([
        upstream.opened,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            timedOut = true;
            reject(new Error("connect timeout"));
          }, CONNECT_TIMEOUT_MS);
        }),
      ]);
    } catch {
      if (upstream) await upstream.close().catch(() => {});
      return new Response(timedOut ? "Telegram TCP connect timeout" : "Telegram TCP connect failed", {
        status: timedOut ? 504 : 502,
      });
    } finally {
      clearTimeout(timer);
    }

    const [client, server] = Object.values(new WebSocketPair());
    server.binaryType = "arraybuffer";
    server.accept();

    const writer = upstream.writable.getWriter();
    let closed = false;

    const shutdown = (code = 1000, reason = "") => {
      if (closed) return;
      closed = true;
      try { writer.close().catch(() => {}); } catch {}
      try { writer.releaseLock(); } catch {}
      upstream.close().catch(() => {});
      try {
        server.close(code, reason);
      } catch {}
    };

    let pending = Promise.resolve();
    let pendingBytes = 0;
    let pendingMessages = 0;
    let uploaded = 0;

    server.addEventListener("message", (event) => {
      if (closed) return;
      const frame = extractBinaryFrame(event.data);
      if (!frame) {
        shutdown(1003, "binary messages required");
        return;
      }
      const size = frame.size;
      if (pendingBytes + size > MAX_PENDING_BYTES || pendingMessages >= MAX_PENDING_MESSAGES) {
        shutdown(1009, "Telegram write queue full");
        return;
      }
      pendingBytes += size;
      pendingMessages += 1;
      pending = pending
        .then(async () => {
          if (closed) return;
          const bytes = await frame.read();
          await writer.ready;
          if (!closed) {
            await writer.write(bytes);
            uploaded += bytes.byteLength;
          }
        })
        .catch(() => shutdown(1011, "Telegram write failed"))
        .finally(() => {
          pendingBytes -= size;
          pendingMessages -= 1;
        });
    });
    server.addEventListener("close", () => shutdown());
    server.addEventListener("error", () => shutdown(1011, "WebSocket failed"));
    upstream.closed.catch(() => shutdown(1011, "Telegram socket failed"));

    (async () => {
      const reader = upstream.readable.getReader();
      let downloaded = 0;
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            downloaded += value.byteLength;
            server.send(value);
          }
        }
      } catch {
        shutdown(1011, "Telegram read failed");
      } finally {
        reader.releaseLock();
      }
      if (downloaded === 0 && !closed) {
        console.warn(`Telegram ${destination} closed TCP before replying (client sent ${uploaded} bytes)`);
        shutdown(1011, "Telegram closed before replying");
        return;
      }
      shutdown();
    })();

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": "binary" },
    });
  },
};
