// Routing Toggles — one factory instead of six copy-pasted handlers
function bindConfigToggle(id, key, msgOn, msgOff) {
  const el = $(id);
  if (!el) return;
  el.addEventListener("change", async (e) => {
    const targetEl = e.target;
    const val = targetEl.checked;
    if (busy) {
      targetEl.checked = !val;
      return;
    }
    busy = true;
    haptic(8);
    try {
      state = await api("setConfig", { [key]: val });
      toast(val ? msgOn : msgOff);
    } catch (err) {
      targetEl.checked = !val;
      toast(err.message);
    } finally {
      busy = false;
    }
    render();
  });
}

bindConfigToggle("swCFPriority", "cfPriority",
  "Приоритет Cloudflare включён", "Приоритет Cloudflare выключен");
bindConfigToggle("swCFBalance", "cfBalance",
  "Балансировка доменов включена", "Балансировка доменов выключена");
bindConfigToggle("swDoH", "dohEnabled",
  "Защищенный Multi-DoH включен", "Multi-DoH выключен");
bindConfigToggle("swH2Media", "h2MediaEnabled",
  "HTTP/2 ускорение медиа включено", "HTTP/2 ускорение медиа выключено");
bindConfigToggle("swMediaQueue", "mediaQueue",
  "Очередь медиа включена", "Очередь медиа выключена");
bindConfigToggle("swMediaDirectDNS", "mediaDirectDNS",
  "Прямой WSS через DNS включён", "Прямой WSS через DNS выключен");
bindConfigToggle("swForceTestDC", "forceTestDc",
  "Тестовые DC Telegram форсированы", "Тестовые DC отключены");
bindConfigToggle("swDC203", "dc203DirectTcp",
  "Прямой TCP CDN203 включен", "Прямой TCP CDN203 отключен");
bindConfigToggle("swZoneSNI", "zoneSni",
  "Zone SNI (скрытие kws в SNI) включен", "Zone SNI выключен");

// Save Routing Settings
$("saveConfigBtn").addEventListener("click", async () => {
  if (busy) return;
  haptic(18);
  const saveBtn = $("saveConfigBtn");
  const customCFDomain = ($("inputCustomDomain").value || "").trim();
  const customCFWorker = ($("inputCustomWorker").value || "").trim();
  const dcOverrides = ($("inputDCOverrides").value || "").trim();
  const cfPriority = $("swCFPriority").checked;
  const cfBalance = $("swCFBalance").checked;
  const dohEnabled = $("swDoH") ? $("swDoH").checked : true;
  const h2MediaEnabled = $("swH2Media") ? $("swH2Media").checked : false;
  const forceTestDc = $("swForceTestDC") ? $("swForceTestDC").checked : false;
  const dc203DirectTcp = $("swDC203") ? $("swDC203").checked : true;
  const zoneSni = $("swZoneSNI") ? $("swZoneSNI").checked : true;
  const poolSize = $("selectPoolSize") ? parseInt($("selectPoolSize").value, 10) : 2;
  const tlsEvasion = $("selectTLSEvasion") ? $("selectTLSEvasion").value : "auto";

  busy = true;
  if (saveBtn) saveBtn.disabled = true;
  try {
    state = await api("setConfig", { customCFDomain, customCFWorker, dcOverrides, cfPriority, cfBalance, dohEnabled, h2MediaEnabled, forceTestDc, dc203DirectTcp, zoneSni, poolSize, tlsEvasion });
    toast("Настройки успешно сохранены");
  } catch (e) {
    toast(e.message);
  } finally {
    busy = false;
    if (saveBtn) saveBtn.disabled = false;
    render();
  }
});

// Quick Presets Handlers
async function applyRoutingPreset(name, cfg) {
  if (busy) return;
  haptic(16);
  busy = true;
  try {
    state = await api("setConfig", cfg);
    toast("Профиль «" + name + "» применён!");
    if ($("swCFPriority")) $("swCFPriority").checked = !!cfg.cfPriority;
    if ($("swCFBalance")) $("swCFBalance").checked = !!cfg.cfBalance;
    if ($("swDoH")) $("swDoH").checked = !!cfg.dohEnabled;
    if ($("swH2Media")) $("swH2Media").checked = !!cfg.h2MediaEnabled;
    if ($("swDC203") && cfg.dc203DirectTcp !== undefined) $("swDC203").checked = !!cfg.dc203DirectTcp;
    if ($("swZoneSNI") && cfg.zoneSni !== undefined) $("swZoneSNI").checked = !!cfg.zoneSni;
    if ($("selectPoolSize") && cfg.poolSize) $("selectPoolSize").value = String(cfg.poolSize);
    if ($("selectTLSEvasion") && cfg.tlsEvasion) $("selectTLSEvasion").value = String(cfg.tlsEvasion);
  } catch (err) {
    toast("Ошибка: " + err.message);
  } finally {
    busy = false;
    render();
  }
}

if ($("btnPresetEco")) {
  $("btnPresetEco").addEventListener("click", () => {
    applyRoutingPreset("Энергосбережение", {
      cfPriority: false,
      cfBalance: false,
      dohEnabled: true,
      h2MediaEnabled: false,
      dc203DirectTcp: true,
      zoneSni: true,
      poolSize: 1,
      tlsEvasion: "auto"
    });
  });
}

if ($("btnPresetTurbo")) {
  $("btnPresetTurbo").addEventListener("click", () => {
    applyRoutingPreset("Турбо / Медиа", {
      cfPriority: true,
      cfBalance: true,
      dohEnabled: true,
      h2MediaEnabled: true,
      dc203DirectTcp: true,
      zoneSni: true,
      poolSize: 4,
      tlsEvasion: "auto"
    });
  });
}

if ($("btnPresetBypass")) {
  $("btnPresetBypass").addEventListener("click", () => {
    applyRoutingPreset("Анти-блокировка", {
      cfPriority: true,
      cfBalance: true,
      dohEnabled: true,
      h2MediaEnabled: false,
      dc203DirectTcp: true,
      zoneSni: true,
      poolSize: 2,
      tlsEvasion: "split"
    });
  });
}

function setBtnLabel(btn, text) {
  if (!btn) return;
  const lbl = btn.querySelector(".btn-label");
  if (lbl) {
    lbl.textContent = text;
  } else {
    btn.textContent = text;
  }
}

// Network Latency Measurement Handler
if ($("btnTestLatency")) {
  $("btnTestLatency").addEventListener("click", async () => {
    const btn = $("btnTestLatency");
    const container = $("latencyResults");
    const prog = $("rtt-progress");
    if (!container) return;
    haptic(12);
    btn.disabled = true;
    setBtnLabel(btn, "Замер…");
    if (prog) prog.classList.add("active");
    container.innerHTML = '<div class="latency-running">Выполняется замер RTT до узлов…</div>';

    try {
      const renderLatencyRows = (rows) => {
        if (!rows.length) {
          container.innerHTML = '<div class="latency-empty" style="color:var(--status-bad, #ffb4ab);">Нет данных пинга</div>';
          return;
        }
        let html = "";
        for (const row of rows) {
          const msMatch = /(\d+)\s*ms/.exec(row.val);
          let badgeColor = "var(--md-sys-color-on-surface-variant)";
          let badgeBg = "color-mix(in srgb, var(--md-sys-color-on-surface-variant) 14%, transparent)";
          if (msMatch) {
            const ms = parseInt(msMatch[1], 10);
            if (ms < 70) {
              badgeColor = "var(--status-ok, #6dd58c)";
              badgeBg = "color-mix(in srgb, var(--status-ok, #6dd58c) 16%, transparent)";
            } else if (ms < 160) {
              badgeColor = "var(--status-warn, #f0c14b)";
              badgeBg = "color-mix(in srgb, var(--status-warn, #f0c14b) 16%, transparent)";
            } else {
              badgeColor = "var(--status-bad, #ffb4ab)";
              badgeBg = "color-mix(in srgb, var(--status-bad, #ffb4ab) 16%, transparent)";
            }
          } else if (row.val.indexOf("timeout") >= 0 || row.val.indexOf("❌") >= 0 || row.err) {
            badgeColor = "var(--status-bad, #ffb4ab)";
            badgeBg = "color-mix(in srgb, var(--status-bad, #ffb4ab) 16%, transparent)";
          }
          html += '<div class="latency-row">' +
                  '<span class="latency-host">' + esc(row.host) + '</span>' +
                  '<span class="latency-badge" style="background:' + badgeBg + ';color:' + badgeColor + ';">' + esc(row.val) + '</span>' +
                  '</div>';
        }
        container.innerHTML = html;
      };

      if (hasBridge()) {
        const res = await kexec("sh /data/adb/modules/teleweb/action.sh ping 2>/dev/null || sh /data/adb/modules_update/teleweb/action.sh ping 2>/dev/null");
        const raw = (res.stdout || "").trim();
        const lines = raw.split("\n").filter(l => l.indexOf("===") < 0 && l.trim().length > 0);
        const rows = [];
        for (const line of lines) {
          const parts = line.trim().split(/\s+/);
          if (parts.length >= 2) rows.push({ host: parts[0], val: parts.slice(1).join(" ") });
        }
        renderLatencyRows(rows);
      } else {
        const targets = ["web.telegram.org"];
        if (state && state.customCFWorker) targets.push(state.customCFWorker);
        if (state && state.customCFDomain) targets.push(state.customCFDomain);
        const probes = await Promise.all(targets.slice(0, 3).map(async (target) => {
          try {
            const p = await api("cftest", { target });
            if (p && (p.reachable || p.ok)) {
              const pop = p.pop ? ` (${p.pop})` : "";
              return { host: p.host || target, val: `${p.latency_ms} ms${pop}` };
            }
            return { host: target, val: `❌ ${(p && p.error) ? "ошибка" : "timeout"}`, err: true };
          } catch (_) {
            return { host: target, val: "❌ ошибка", err: true };
          }
        }));
        renderLatencyRows(probes);
      }
    } catch (err) {
      container.innerHTML = '<div class="latency-empty" style="color:var(--status-bad, #ffb4ab);">' + esc(err.message || "Ошибка замера") + '</div>';
    } finally {
      if (prog) prog.classList.remove("active");
      btn.disabled = false;
      setBtnLabel(btn, "Замер RTT");
    }
  });
}

if ($("btnNetRenew")) {
  $("btnNetRenew").addEventListener("click", async () => {
    const btn = $("btnNetRenew");
    const prog = $("rtt-progress");
    haptic(15);
    btn.disabled = true;
    setBtnLabel(btn, "Смена IP…");
    if (prog) prog.classList.add("active");
    toast("Запрос смены IP от вышки сотовой связи…");
    try {
      let res;
      if (hasBridge()) {
        res = await kexec("sh /data/adb/modules/teleweb/action.sh net-renew 2>/dev/null || sh /data/adb/modules_update/teleweb/action.sh net-renew 2>/dev/null");
      } else {
        const r = await fetch("/api", { method: "POST", body: b64(JSON.stringify({ cmd: "netRenew" })) });
        res = await r.json();
      }
      const out = (res.stdout || res.output || (res.data && res.data.output) || "").trim();
      const apiOK = res && !res.error && (hasBridge() ? res.errno === 0 : !!(res.ok && (!res.data || res.data.ok !== false)));
      if (out.indexOf("успешно") >= 0 || out.indexOf("Новый IP") >= 0 || apiOK) {
        toast("Внешний IP мобильной сети обновлён! ✅");
      } else if (res.error || (res.data && res.data.error)) {
        toast("Ошибка: " + (res.error || res.data.error));
      } else {
        toast("Не удалось сменить IP сотовой сети");
      }
    } catch (e) {
      toast("Ошибка: " + (e.message || "сбой"));
    } finally {
      if (prog) prog.classList.remove("active");
      btn.disabled = false;
      setBtnLabel(btn, "Сменить IP");
    }
  });
}
