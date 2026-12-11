// App State
let state = null;
let busy = false;
let refreshing = false;
let appsListSignature = "";
let lastLogRendered = null;

// UI Rendering
function render() {
  const heroCard = $("hero-card");
  const heroState = $("hero-state");
  const heroSub = $("hero-sub");
  const heroToggleLabel = $("hero-toggle-label");

  const on = !!(state && state.enabled);
  const running = !!(state && state.running);

  heroCard.className = "hero";

  if (!state) {
    heroState.textContent = "Опрос службы…";
    heroSub.textContent = "Соединение с демоном tgws…";
    heroToggleLabel.textContent = "Запустить";
    return;
  }

  renderStealthUI();

  // Detected telegram clients
  const apps = (state.apps || []).map(a => a.name).filter((v, i, arr) => arr.indexOf(v) === i);
  const appLabel = apps.length ? " · " + apps.join(", ") : "";

  if (!on) {
    heroState.textContent = "Обход выключен";
    heroSub.textContent = "Нажмите «Запустить» для активации WSS обхода";
    heroToggleLabel.textContent = "Запустить";
  } else if (!running) {
    heroState.textContent = "Служба не запущена";
    heroSub.textContent = "Перехватчик tgws остановлен в системе";
    heroCard.classList.add("bad");
    heroToggleLabel.textContent = "Запустить";
  } else if ((state.ws || 0) > 0) {
    heroState.textContent = "WebSocket активен";
    heroSub.textContent = "DC1–DC5 · CDN203 в эфире" + appLabel;
    heroCard.classList.add("running");
    heroToggleLabel.textContent = "Остановить";
  } else if ((state.fail || 0) > 0) {
    heroState.textContent = "Ошибки соединения";
    heroSub.textContent = "Перехват активен, сбои подключения к Cloudflare";
    heroCard.classList.add("bad");
    heroToggleLabel.textContent = "Остановить";
  } else {
    heroState.textContent = "Ожидание трафика";
    heroSub.textContent = "Перехват активен · откройте Telegram" + appLabel;
    heroCard.classList.add("running");
    heroToggleLabel.textContent = "Остановить";
  }

  // Quick stats
  $("stat-active").textContent = String((state && state.active) || 0);
  $("stat-mem").textContent = formatBytes((state && state.memNowBytes) || 0);
  if ($("stat-peak")) $("stat-peak").textContent = formatBytes((state && state.memPeakBytes) || 0);
  // DC Matrix
  const dc = (state && state.dc) || {};
  DCS.forEach(([id]) => {
    const el = $("dc" + id);
    if (!el) return;
    const n = dc[id] || 0;
    el.querySelector("em").textContent = String(n);
    el.classList.toggle("live", n > 0);
  });

  $("meta-active").textContent = String((state && state.active) || 0);
  $("meta-ws").textContent = String((state && state.ws) || 0);

  // Telegram Apps List — rebuilt only when the app set actually changes:
  // avoid JSON-serializing large base64 icons on every 3s poll tick.
  const appsList = $("appsList");
  const appsSignature = ((state && state.apps) || []).map(a =>
    `${a.uid || 0}:${a.pkg || ""}:${a.name || ""}:${a.iconMonet ? a.iconMonet.length : 0}:${a.iconNormal ? a.iconNormal.length : 0}`
  ).join("|");
  if (appsList && appsSignature !== appsListSignature) {
    appsListSignature = appsSignature;
    appsList.innerHTML = "";
    if (!state.apps || state.apps.length === 0) {
      appsList.innerHTML = `
        <div class="list-item">
          <span class="li-icon"><svg class="icon s20"><use href="#i-apps"/></svg></span>
          <span class="li-text">
            <span class="li-primary">Ожидание трафика Telegram</span>
          </span>
        </div>
      `;
    } else {
      state.apps.forEach(app => {
        const item = document.createElement("div");
        item.className = "list-item";
        let iconHtml = "";
        // Forced Monet-themed icon display
        if (app.iconMonet) {
          iconHtml = `<div class="app-ico-wrap monet"><img class="app-ico-img" src="${esc(app.iconMonet)}" alt=""></div>`;
        } else if (app.iconNormal) {
          iconHtml = `<div class="app-ico-wrap monet"><img class="app-ico-img monet-tinted" src="${esc(app.iconNormal)}" alt=""></div>`;
        } else {
          iconHtml = `<div class="app-ico-wrap monet"><svg class="icon s24"><use href="#i-tg"/></svg></div>`;
        }
        item.innerHTML = `
          <span class="li-icon">${iconHtml}</span>
          <span class="li-text">
            <span class="li-primary">${esc(app.name || "Telegram Client")}</span>
          </span>
        `;
        appsList.appendChild(item);
      });
    }
  }

  // Traffic Detailed Metrics
  $("trafficTotal").textContent = formatBytes(state.trafficTotalBytes);
  $("trafficUp").textContent = formatBytes(state.trafficUpBytes);
  $("trafficDown").textContent = formatBytes(state.trafficDownBytes);

  // Split bar: sent vs received. The total is authoritative; fall back to the
  // sum when an older daemon omits trafficTotalBytes.
  const barUp = $("trafficBarUp");
  const barDown = $("trafficBarDown");
  if (barUp && barDown) {
    const up = Math.max(0, Number(state.trafficUpBytes) || 0);
    const down = Math.max(0, Number(state.trafficDownBytes) || 0);
    const total = Number(state.trafficTotalBytes) || (up + down);
    const denom = total > 0 ? total : 1;
    barUp.style.width = (up / denom * 100).toFixed(2) + "%";
    barDown.style.width = (down / denom * 100).toFixed(2) + "%";
  }

  // Routing Switches & Inputs
  if ($("swCFPriority")) $("swCFPriority").checked = !!(state && state.cfPriority);
  if ($("swCFBalance")) $("swCFBalance").checked = !!(state && state.cfBalance);
  if ($("swDoH")) $("swDoH").checked = !!(state && state.dohEnabled);
  if ($("swH2Media")) $("swH2Media").checked = !!(state && state.h2MediaEnabled);
  if ($("swForceTestDC")) $("swForceTestDC").checked = !!(state && state.forceTestDc);
  if ($("swDC203")) $("swDC203").checked = state && state.dc203DirectTcp !== undefined ? !!state.dc203DirectTcp : true;
  if ($("swZoneSNI")) $("swZoneSNI").checked = state && state.zoneSni !== undefined ? !!state.zoneSni : true;
  if ($("meta-pop")) {
    const pop = (state && state.lastCfPoP) || "";
    $("meta-pop").textContent = pop ? pop : "—";
  }
  if ($("selectPoolSize") && document.activeElement !== $("selectPoolSize")) {
    $("selectPoolSize").value = String(state && typeof state.poolSize === "number" ? state.poolSize : 2);
  }
  if ($("selectTLSEvasion") && document.activeElement !== $("selectTLSEvasion")) {
    $("selectTLSEvasion").value = (state && state.tlsEvasion) || "auto";
  }
  if ($("meta-pool")) {
    const hits = state && state.poolHits || 0;
    const idle = state && state.poolIdle || 0;
    $("meta-pool").textContent = `${idle} гот / ${hits} хит`;
  }

  if ($("inputCustomDomain") && document.activeElement !== $("inputCustomDomain")) {
    $("inputCustomDomain").value = (state && state.customCFDomain) || "";
  }
  if ($("inputCustomWorker") && document.activeElement !== $("inputCustomWorker")) {
    $("inputCustomWorker").value = (state && state.customCFWorker) || "";
  }
  if ($("inputDCOverrides") && document.activeElement !== $("inputDCOverrides")) {
    $("inputDCOverrides").value = (state && state.dcOverrides) || "";
  }

  if ($("btnNetRenew")) {
    $("btnNetRenew").hidden = !!(state && state.isAndroid === false);
  }

  // Log View with Smart Auto-Scroll (only touch DOM when log text actually changes)
  const logView = $("logView");
  if (logView && state) {
    const nextLog = state.log || "Журнал пуст";
    if (nextLog !== lastLogRendered) {
      const atBottom = logView.scrollHeight - logView.scrollTop <= logView.clientHeight + 48;
      logView.textContent = nextLog;
      lastLogRendered = nextLog;
      if (atBottom) {
        logView.scrollTop = logView.scrollHeight;
      }
    }
  }
  // Repeated lines are folded into "[last message repeated N times]" summaries;
  // this says how many lines that hid, so a quiet log still shows the storm.
  const suppressed = $("log-suppressed");
  if (suppressed) {
    const n = (state && state.logSuppressed) || 0;
    suppressed.hidden = n === 0;
    suppressed.textContent = n > 0 ? "Свёрнуто повторов: " + n : "";
  }


}

// Data Refresh
async function refresh() {
  if (refreshing || busy) return;
  refreshing = true;
  try {
    state = await api("status");
  } catch (e) {
    $("hero-state").textContent = "Сбой соединения";
    $("hero-sub").textContent = e.message;
    $("hero-card").className = "hero bad";
    return;
  } finally {
    refreshing = false;
  }
  render();
}

// Hero Toggle (Start / Stop)
$("hero-toggle").addEventListener("click", async () => {
  if (busy) return;
  haptic(15);
  const next = !(state && state.enabled);
  busy = true;
  try {
    state = await api("set", { enabled: next });
    toast(next ? "Обход активирован" : "Обход деактивирован");
  } catch (e) {
    toast(e.message);
  } finally {
    busy = false;
  }
  render();
});

// Hero Restart (atomic single API call)
$("hero-restart").addEventListener("click", async () => {
  if (busy) return;
  haptic(20);
  busy = true;
  toast("Перезапуск перехватчика…");
  try {
    state = await api("restart");
    toast("Перехватчик успешно перезапущен");
  } catch (e) {
    toast(e.message);
  } finally {
    busy = false;
  }
  render();
});

// Refresh Button in App Bar
$("btn-refresh").addEventListener("click", async () => {
  haptic(10);
  toast("Обновление данных…");
  await refresh();
});
