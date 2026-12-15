const $ = (id) => document.getElementById(id);

function esc(s) {
  if (s == null) return "";
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const store = {
  get: (k) => { try { return localStorage.getItem(k); } catch(e) { return null; } },
  set: (k, v) => { try { localStorage.setItem(k, v); } catch(e) {} },
  del: (k) => { try { localStorage.removeItem(k); } catch(e) {} }
};

/* ==========================================================================
   TeleWEB Core Utilities & Bridge Controller
   ========================================================================== */

const BIN = "/data/adb/modules/teleweb/bin/tgws";
const DCS = [
  ["1", "Майами"],
  ["2", "Амстердам"],
  ["3", "Майами"],
  ["4", "Амстердам"],
  ["5", "Сингапур"],
  ["203", "CDN203"]
];

const dcGrid = $("dcGrid");

// Build DC Matrix
DCS.forEach(([id, city]) => {
  const el = document.createElement("div");
  el.className = "dc-card";
  el.id = "dc" + id;
  el.innerHTML = "<b>DC" + id + "</b><span>" + city + "</span><em>0</em>";
  dcGrid.appendChild(el);
});

// Formatting Utilities
function haptic(ms = 10) {
  if (typeof navigator !== "undefined" && navigator.vibrate) {
    try { navigator.vibrate(ms); } catch (_) {}
  }
}

function formatBytes(val) {
  const n = Math.max(0, Number(val) || 0);
  // Strip trailing zeros only after a decimal point: /\.?0+$/ on "100" would
  // eat significant zeros and render 100 MB as "1 MB".
  const trim = (s) => s.replace(/(\.\d*?)0+$/, "$1").replace(/\.$/, "");
  if (n >= 1e9) return trim((n / 1e9).toFixed(n >= 10e9 ? 1 : 2)) + " ГБ";
  if (n >= 1e6) return trim((n / 1e6).toFixed(n >= 100e6 ? 0 : n >= 10e6 ? 1 : 2)) + " МБ";
  if (n >= 1e3) return trim((n / 1e3).toFixed(n >= 100e3 ? 0 : 1)) + " КБ";
  return Math.round(n) + " Б";
}

function toast(msg) {
  const t = $("toast");
  if (!t) return;
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { t.classList.remove("show"); }, 2800);
}

function b64(s) {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function getRootBridge() {
  if (typeof window.ksu !== "undefined" && typeof window.ksu.exec === "function") return window.ksu;
  if (typeof window.KernelSU !== "undefined" && typeof window.KernelSU.exec === "function") return window.KernelSU;
  if (typeof window.apatch !== "undefined" && typeof window.apatch.exec === "function") return window.apatch;
  if (typeof window.mmrl !== "undefined" && typeof window.mmrl.exec === "function") return window.mmrl;
  if (typeof window.magisk !== "undefined" && typeof window.magisk.exec === "function") return window.magisk;
  return null;
}

function hasBridge() {
  return !!getRootBridge();
}

// Desktop (Windows/Linux) serves this UI over loopback and bridges commands to
// the tgws binary through the local /api endpoint instead of ksu.exec.
function hasDesktopBridge() {
  return !hasBridge() && (location.protocol === "http:" || location.protocol === "https:");
}

async function desktopExec(cmd) {
  const apiCall = / api '([A-Za-z0-9+/=]+)'/.exec(cmd || "");
  if (apiCall) {
    const r = await fetch("/api", { method: "POST", body: apiCall[1] });
    const t = await r.text();
    return { errno: r.ok ? 0 : 1, stdout: t, stderr: "" };
  }
  if ((cmd || "").indexOf(".log") >= 0 && (cmd || "").indexOf(">") >= 0) {
    const r = await fetch("/api", { method: "POST", body: b64(JSON.stringify({ cmd: "clearlogs" })) });
    const t = await r.text();
    return { errno: r.ok ? 0 : 1, stdout: t, stderr: "" };
  }
  // Android-only helpers (dumpsys, am start, ...) are no-ops on desktop.
  return { errno: 0, stdout: "", stderr: "" };
}

// Native Bridge Command Executor (compatible with KernelSU, APatch, MMRL, Magisk)
function kexec(cmd) {
  return new Promise((resolve, reject) => {
    const bridge = getRootBridge();
    if (!bridge) {
      if (hasDesktopBridge()) {
        desktopExec(cmd).then(resolve).catch(reject);
        return;
      }
      reject(new Error("Откройте панель из Magisk, KernelSU или APatch"));
      return;
    }
    const cb = "tw_" + Math.random().toString(36).slice(2);
    let done = false;
    let tid = 0;
    const clearTimer = () => { if (tid) { clearTimeout(tid); tid = 0; } };
    window[cb] = (errno, stdout, stderr) => {
      if (done) return;
      done = true;
      clearTimer();
      delete window[cb];
      resolve({ errno: typeof errno === "number" ? errno : 0, stdout: stdout || "", stderr: stderr || "" });
    };
    try {
      // 1. Primary: KernelSU / APatch signature exec(cmd, cbName)
      const res = bridge.exec(cmd, cb);
      // Handle Promise-based bridges (MMRL or modern wrappers)
      if (res && typeof res.then === "function") {
        res.then(out => {
          if (!done) {
            done = true;
            clearTimer();
            delete window[cb];
            resolve(typeof out === "object" ? out : { errno: 0, stdout: String(out || ""), stderr: "" });
          }
        }).catch(err => {
          if (!done) {
            done = true;
            clearTimer();
            delete window[cb];
            reject(err);
          }
        });
      }
    } catch (e) {
      try {
        // 2. Legacy fallback: exec(cmd, "{}", cbName)
        bridge.exec(cmd, "{}", cb);
      } catch (e2) {
        done = true;
        clearTimer();
        delete window[cb];
        reject(e2);
        return;
      }
    }
    tid = setTimeout(() => {
      if (!done) {
        done = true;
        delete window[cb];
        reject(new Error("Таймаут выполнения команды"));
      }
    }, 20000);
  });
}

let ksuSpawnDisabled = false;

// Direct binary spawn via KernelSU/MMRL bridge (avoids intermediate sh fork).
function kspawn(command, args) {
  return new Promise((resolve, reject) => {
    const bridge = getRootBridge();
    if (!bridge || typeof bridge.spawn !== "function" || ksuSpawnDisabled) {
      reject(new Error("spawn unsupported"));
      return;
    }
    const cb = "tws_" + Math.random().toString(36).slice(2);
    let done = false;
    let tid = 0;
    let stdout = "";
    let stderr = "";
    const cleanup = () => {
      if (tid) { clearTimeout(tid); tid = 0; }
      delete window[cb];
    };
    window[cb] = {
      stdout: { emit: (ev, data) => { if (ev === "data" && data) stdout += data; } },
      stderr: { emit: (ev, data) => { if (ev === "data" && data) stderr += data; } },
      emit: (ev, data) => {
        if (done) return;
        if (ev === "exit") {
          done = true;
          cleanup();
          resolve({ errno: typeof data === "number" ? data : 0, stdout, stderr });
        } else if (ev === "error") {
          done = true;
          cleanup();
          reject(new Error(String(data || "spawn failed")));
        }
      }
    };
    try {
      bridge.spawn(command, JSON.stringify(args || []), "{}", cb);
    } catch (e) {
      if (!done) {
        done = true;
        cleanup();
        ksuSpawnDisabled = true;
        reject(e);
      }
      return;
    }
    tid = setTimeout(() => {
      if (!done) {
        done = true;
        cleanup();
        reject(new Error("Таймаут выполнения команды"));
      }
    }, 20000);
  });
}

// API Communication with Go Binary
async function api(cmd, extra) {
  const payload = b64(JSON.stringify(Object.assign({ cmd }, extra || {})));
  let r;
  const bridge = getRootBridge();
  if (bridge && typeof bridge.spawn === "function" && !ksuSpawnDisabled) {
    try {
      r = await kspawn(BIN, ["api", payload]);
    } catch (e) {
      if (e && e.message === "Таймаут выполнения команды") throw e;
      ksuSpawnDisabled = true;
      r = await kexec(BIN + " api '" + payload + "'");
    }
  } else {
    r = await kexec(BIN + " api '" + payload + "'");
  }
  const line = (r.stdout || "").trim().split("\n").pop();
  let j;
  try {
    j = JSON.parse(line);
  } catch (e) {
    throw new Error((r.stderr || r.stdout || "нет ответа").slice(0, 240));
  }
  if (!j.ok) throw new Error(j.error || "ошибка");
  return j.data;
}

function escapeHTML(s) {
  return esc(s);
}
