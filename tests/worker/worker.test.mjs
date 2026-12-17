import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

const source = await readFile(new URL("../../worker/cloudflare-worker.js", import.meta.url), "utf8");
function runtime(script) {
  return new Miniflare(convertV4MiniflareOptions({
    modules: true, script, compatibilityDate: "2026-01-01", host: "127.0.0.1", cf: false,
  }));
}
const origin = "http://localhost";
const upgrade = { Upgrade: "websocket", "Sec-WebSocket-Protocol": "binary" };

test("production Worker loads and rejects invalid requests before opening TCP", async t => {
  const mf = runtime(source);
  t.after(() => mf.dispose());
  for (const path of ["/apiws", "/apiws_test"]) {
    const res = await mf.dispatchFetch(origin + path);
    assert.equal(res.status, 426);
    assert.match(res.headers.get("X-Teleweb-Worker"), /^20[0-9-]+$/);
  }
  assert.equal((await mf.dispatchFetch(origin + "/unknown")).status, 404);
  const invalid = await mf.dispatchFetch(origin + "/apiws?dst=192.0.2.1", { headers: upgrade });
  assert.equal(invalid.status, 403);
  const noBinary = await mf.dispatchFetch(origin + "/apiws?dst=149.154.167.51", {
    headers: { Upgrade: "websocket" },
  });
  assert.equal(noBinary.status, 400);
});

test("binary messages survive a real WebSocket upgrade with an in-memory TCP peer", async t => {
  // Replace only the sockets import. No path in this test can reach Telegram.
  const fake = `function connect({ hostname, port }) {
    if (hostname !== "149.154.167.51" || port !== 443) throw new Error("unexpected DC");
    const { readable, writable } = new TransformStream();
    return { readable, writable, opened: Promise.resolve(), closed: new Promise(() => {}), close: async () => {} };
  }`;
  const script = source.replace('import { connect } from "cloudflare:sockets";', fake);
  assert.ok(!script.includes('from "cloudflare:sockets"'));
  const mf = runtime(script);
  t.after(() => mf.dispose());
  const res = await mf.dispatchFetch(origin + "/apiws?dst=149.154.167.51&dc=2", { headers: upgrade });
  assert.equal(res.status, 101);
  assert.equal(res.headers.get("Sec-WebSocket-Protocol"), "binary");
  const ws = res.webSocket;
  ws.accept();
  const next = type => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout waiting for " + type)), 5000);
    ws.addEventListener(type, ev => { clearTimeout(timer); resolve(ev); }, { once: true });
  });
  const reply = next("message");
  ws.send(Uint8Array.of(0, 7, 255).buffer);
  assert.deepEqual(new Uint8Array((await reply).data), Uint8Array.of(0, 7, 255));
  const closed = next("close");
  ws.send("text");
  assert.equal((await closed).code, 1003);
});
