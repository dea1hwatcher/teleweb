const BINDHOSTS_MODES = [
  { code: 9, name: "ksu_susfs_bind_kstat", desc: "SuSFS (sus_path + sus_mount + try_umount + add_sus_kstat)" },
  { code: 1, name: "ksu_susfs_bind", desc: "SuSFS (sus_path + sus_mount + try_umount)" },
  { code: 10, name: "ksud_kernel_umount", desc: "KernelSU ksud kernel umount (>= 22106)" },
  { code: 6, name: "ksu_source_mod", desc: "KernelSU Next встроенный umount (>= 12183)" },
  { code: 2, name: "zygisk_umount", desc: "Zygisk (ReZygisk / NoHello / ZygiskNext / Zygisk-Assistant)" },
  { code: 0, name: "Default", desc: "Стандартный режим без SuSFS-скрытия" }
];

function describeStealthMode(st) {
  if (!st) return { short: "Режим 0", detail: "Определение…" };
  if (st.override === "off") {
    return { short: "Скрытие ВЫКЛ", detail: "Отключено вручную (no_stealth)" };
  }
  if (st.modeCode > 0) {
    return { short: `Режим ${st.modeCode}`, detail: `${st.modeName || "SuSFS"}` };
  }
  if (st.active) {
    return { short: "Stealth", detail: "Защита module.prop + SELinux" };
  }
  return { short: "Режим 0", detail: "Default (SuSFS не найден)" };
}

let lastStealthRenderedSig = "";

function renderStealthUI() {
  const modeBtn = $("mode-btn");
  const modeBtnLabel = $("mode-btn-label");
  const settingsGroup = $("settings-stealth-group");
  const settingsDesc = $("settings-stealth-desc");

  const isAndroid = !!(state && state.isAndroid);
  const st = state && state.stealth;

  if (modeBtn) modeBtn.hidden = !isAndroid;
  if (settingsGroup) settingsGroup.hidden = !isAndroid;
  if (!isAndroid || !st) return;

  const info = describeStealthMode(st);
  if (modeBtn && modeBtnLabel) {
    modeBtn.className = "mode-pill state";
    if (st.override === "off") {
      modeBtn.classList.add("off");
    } else if (st.active) {
      modeBtn.classList.add("on");
    } else if (st.modeCode > 0) {
      modeBtn.classList.add("detected");
    }
    modeBtnLabel.textContent = info.short;
    modeBtn.title = `Скрытие модуля: ${info.short} (${info.detail})`;
  }

  if (settingsDesc) {
    const parts = [`${info.short} (${info.detail})`];
    parts.push(st.active ? "Stealth ВКЛ" : (st.override === "off" ? "Принудительно ВЫКЛ" : "Авто"));
    if (st.rootManager) parts.push(st.rootManager);
    settingsDesc.textContent = parts.join(" · ");
  }

  const sheet = $("stealth-sheet");
  if (sheet && sheet.classList.contains("open")) {
    const sig = JSON.stringify(st) + "|" + String(!!busy);
    if (sig !== lastStealthRenderedSig) {
      lastStealthRenderedSig = sig;
      renderStealthSheet();
    }
  }
}

function renderStealthSheet() {
  const st = state && state.stealth;
  const banner = $("stealth-banner");
  const bTitle = $("stealth-banner-title");
  const bSub = $("stealth-banner-sub");
  const factsEl = $("stealth-facts");
  const optsEl = $("mode-options");
  const refEl = $("stealth-modes-ref");
  const applyBtn = $("btn-apply-stealth");
  const resetBtn = $("btn-reset-stealth");
  if (!banner || !factsEl || !optsEl || !refEl) return;

  if (!st) {
    banner.className = "stealth-banner";
    bTitle.textContent = "Данные скрытия недоступны";
    bSub.textContent = "Выполните обновление статуса";
    factsEl.innerHTML = "";
    optsEl.innerHTML = "";
    refEl.innerHTML = "";
    return;
  }

  banner.className = "stealth-banner";
  const matchedMode = BINDHOSTS_MODES.find(m => m.code === st.modeCode) || BINDHOSTS_MODES[BINDHOSTS_MODES.length - 1];
  if (st.override === "off") {
    banner.classList.add("off");
    bTitle.textContent = "Скрытие отключено (Режим 0)";
    bSub.textContent = `Активен флаг no_stealth · обнаружен: Режим ${st.detectedModeCode} (${st.detectedModeName || "Default"})`;
  } else if (st.active) {
    banner.classList.add("active");
    bTitle.textContent = st.modeCode > 0
      ? `Режим ${st.modeCode} · ${st.modeName}`
      : "Stealth активен (защита TeleWEB)";
    bSub.textContent = st.modeCode > 0 ? matchedMode.desc : "module.prop заморожен, применены правила скрытия";
  } else if (st.modeCode > 0) {
    banner.classList.add("warn");
    bTitle.textContent = `Режим ${st.modeCode} · ${st.modeName}`;
    bSub.textContent = matchedMode.desc;
  } else {
    bTitle.textContent = "Режим 0 · Default";
    bSub.textContent = "SuSFS и внешние механизмы hiding не обнаружены";
  }

  const rootVal = st.rootManager
    ? (st.rootVersion ? `${st.rootManager} (${st.rootVersion})` : st.rootManager)
    : "Не определён";
  const susfsVal = st.susfsFound
    ? `${st.susfsVersion || "Обнаружен"}${(st.susfsFeatures && st.susfsFeatures.length) ? " · " + st.susfsFeatures.join(", ") : ""}`
    : "Не найден";
  const umountList = [];
  if (st.ksuSourceUmount) umountList.push("KSU source umount");
  if (st.ksudUmount) umountList.push("ksud kernel umount");
  if (st.zygiskHandlers && st.zygiskHandlers.length) umountList.push(...st.zygiskHandlers);
  const umountVal = umountList.length ? umountList.join(", ") : "Стандартный";
  const guardVal = [
    st.propLocked ? "module.prop заморожен" : "module.prop динамический",
    st.selinuxEnforcing ? "SELinux Enforcing" : "SELinux Permissive/Unk"
  ].join(" · ");

  factsEl.innerHTML = [
    ["Root-менеджер", rootVal],
    ["Модуль SuSFS", susfsVal],
    ["Umount / Zygisk", umountVal],
    ["Защита модуля", guardVal]
  ].map(([k, v]) => `
    <div class="stealth-fact">
      <span class="stealth-fact-k">${esc(k)}</span>
      <span class="stealth-fact-v">${esc(v)}</span>
    </div>
  `).join("");

  const policies = [
    {
      id: "auto",
      title: "Авто (рекомендуется)",
      badge: `Авто → Режим ${st.detectedModeCode}`,
      desc: "Включает Stealth и SuSFS автоматически при наличии ядра SuSFS"
    },
    {
      id: "on",
      title: "Принудительный Stealth",
      badge: "stealth",
      desc: "Замораживает module.prop, включает SELinux system_file и правила SuSFS"
    },
    {
      id: "off",
      title: "Отключить скрытие",
      badge: "no_stealth",
      desc: "Принудительно отключает Stealth и показывает статус в module.prop"
    }
  ];

  optsEl.innerHTML = policies.map((p) => {
    const sel = st.override === p.id;
    return `
      <button type="button" class="mode-item state ${sel ? "selected" : ""}" role="radio" aria-checked="${sel}" onclick="setStealthPolicy('${p.id}')">
        <span class="mode-radio" aria-hidden="true"></span>
        <span class="li-text">
          <span class="li-primary">${esc(p.title)}</span>
          <span class="li-secondary">${esc(p.desc)}</span>
        </span>
        <span class="mode-badge">${esc(p.badge)}</span>
      </button>
    `;
  }).join("");

  refEl.innerHTML = BINDHOSTS_MODES.map((m) => {
    const isCurrent = st.modeCode === m.code;
    const isDetected = st.detectedModeCode === m.code && st.override === "off";
    const tag = isCurrent ? "АКТИВЕН" : (isDetected ? "ДОСТУПЕН" : "");
    return `
      <div class="stealth-ref-row ${isCurrent ? "current" : ""}">
        <div style="min-width:0;">
          <strong>Режим ${m.code}</strong> · <code>${esc(m.name)}</code>
          <div style="opacity:.82;font-size:12px;line-height:16px;">${esc(m.desc)}</div>
        </div>
        ${tag ? `<span class="mode-badge">${tag}</span>` : ""}
      </div>
    `;
  }).join("");

  if (applyBtn) {
    applyBtn.disabled = !!busy;
    const span = applyBtn.querySelector("span");
    if (span) span.textContent = st.susfsFound ? "Применить правила SuSFS" : "Обновить правила скрытия";
  }
  if (resetBtn) {
    resetBtn.hidden = st.override === "auto";
  }
}

async function setStealthPolicy(mode) {
  if (busy) return;
  haptic(10);
  busy = true;
  try {
    state = await api("setStealth", { stealthMode: mode });
    lastStealthRenderedSig = "";
    render();
    renderStealthSheet();
    const labels = { auto: "Режим Авто применён", on: "Stealth включён", off: "Скрытие отключено" };
    toast(labels[mode] || "Политика скрытия обновлена");
  } catch (e) {
    toast("Ошибка: " + (e.message || e));
  } finally {
    busy = false;
  }
}

async function applyStealthRulesNow() {
  if (busy) return;
  haptic(12);
  busy = true;
  const applyBtn = $("btn-apply-stealth");
  if (applyBtn) applyBtn.disabled = true;
  try {
    state = await api("applyStealth");
    lastStealthRenderedSig = "";
    render();
    renderStealthSheet();
    toast("Правила скрытия применены");
  } catch (e) {
    toast("Ошибка применения правил: " + (e.message || e));
  } finally {
    busy = false;
    if (applyBtn) applyBtn.disabled = false;
  }
}

// Bindhosts-style 5-tap easter egg on hero card opens Stealth / Mode menu on Android
(() => {
  const hc = $("hero-card");
  if (!hc) return;
  let taps = 0, timer = 0;
  hc.addEventListener("click", (e) => {
    if (!state || !state.isAndroid || e.target.closest("button")) return;
    taps++;
    clearTimeout(timer);
    if (taps >= 5) {
      taps = 0;
      openStealthSheet();
      return;
    }
    timer = setTimeout(() => { taps = 0; }, 1400);
  });
})();
