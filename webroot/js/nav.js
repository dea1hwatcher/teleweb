// Navigation / Tabs Switching & State
let currentPage = "control";
let lastMainPage = "control";
const TOP_PAGES = ["control", "routing", "logs"];
const PAGE_TITLES = {
  control: "Состояние",
  routing: "Маршрутизация",
  logs: "Журналы",
  settings: "Настройки"
};

const SLIDE_EASE = "cubic-bezier(.2, .8, .2, 1)";
const pageScroll = {};
let transitionCleanup = null;

function pageBox(el) {
  const r = el.getBoundingClientRect();
  return { top: r.top, left: r.left, width: r.width };
}

function slideDuration(dist, v) {
  const W = window.innerWidth || 360;
  let ms = 300 * Math.min(1, Math.abs(dist) / W) + 40;
  if (v) ms = Math.min(ms, Math.abs(dist) / Math.abs(v) * 1.6);
  return Math.max(140, Math.min(320, ms));
}

function prefersReducedMotion() {
  return document.documentElement.classList.contains("no-anim") ||
         (typeof window !== "undefined" && window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

function slidePages(from, to, opt) {
  const dir = opt.dir, W = window.innerWidth || 360, dx = opt.dx || 0;
  const box = opt.box || pageBox(from);
  to.classList.remove("peek");
  to.style.cssText = "";

  const fromPage = from.getAttribute("data-page");
  const toPage = to.getAttribute("data-page");
  if (fromPage) pageScroll[fromPage] = window.scrollY;
  window.scrollTo(0, pageScroll[toPage] || 0);

  if (prefersReducedMotion()) {
    from.classList.remove("active", "leaving");
    from.style.cssText = "";
    to.classList.add("active");
    return;
  }

  from.style.cssText = "position:fixed;top:" + box.top + "px;left:" + box.left + "px;width:" + box.width + "px;transform:translateX(" + dx + "px)";
  from.classList.add("leaving");
  from.classList.remove("active");
  to.classList.add("active");

  const ms = slideDuration(W - Math.abs(dx), opt.v);
  const timing = { duration: ms, easing: SLIDE_EASE, fill: "forwards" };
  const a1 = from.animate([
    { transform: "translateX(" + dx + "px)" },
    { transform: "translateX(" + (-dir * W) + "px)" }
  ], timing);
  const a2 = to.animate([
    { transform: "translateX(" + (dx + dir * W) + "px)" },
    { transform: "none" }
  ], timing);

  const cleanup = () => {
    try { a1.cancel(); a2.cancel(); } catch (_) {}
    from.classList.remove("leaving");
    from.style.cssText = "";
    if (transitionCleanup === cleanup) transitionCleanup = null;
  };
  transitionCleanup = cleanup;
  a2.onfinish = cleanup;
}

function navigateTo(pageId, opt) {
  if (!pageId || !PAGE_TITLES[pageId] || currentPage === pageId) return;
  const isSettings = pageId === "settings";
  const wasSettings = currentPage === "settings";
  if (!isSettings) {
    lastMainPage = pageId;
  }
  const fromPage = currentPage;
  currentPage = pageId;
  haptic(8);

  document.body.classList.toggle("nav-hidden", isSettings);

  const navDests = document.querySelectorAll(".nav-dest");
  navDests.forEach(d => {
    const active = !isSettings && d.getAttribute("data-page") === pageId;
    if (active) {
      d.setAttribute("aria-current", "page");
    } else {
      d.removeAttribute("aria-current");
    }
    const baseIcon = d.getAttribute("data-icon");
    const useEl = d.querySelector(".nav-ind use");
    if (baseIcon && useEl) {
      useEl.setAttribute("href", "#" + baseIcon + (active ? "-fill" : ""));
    }
  });

  const fromEl = document.querySelector('.page[data-page="' + fromPage + '"]');
  const toEl = document.querySelector('.page[data-page="' + pageId + '"]');

  if (opt && opt.dir && fromEl && toEl) {
    slidePages(fromEl, toEl, opt);
  } else if (!isSettings && !wasSettings && fromEl && toEl && TOP_PAGES.includes(fromPage) && TOP_PAGES.includes(pageId)) {
    const dir = TOP_PAGES.indexOf(pageId) > TOP_PAGES.indexOf(fromPage) ? 1 : -1;
    slidePages(fromEl, toEl, { dir, dx: 0 });
  } else {
    document.querySelectorAll(".page").forEach(p => {
      p.classList.remove("active", "enter-fade", "leaving", "peek");
      p.style.cssText = "";
      if (p.getAttribute("data-page") === pageId) {
        p.classList.add("active", "enter-fade");
      }
    });
    window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
  }

  const backBtn = $("back-btn");
  const settingsBtn = $("settings-btn");
  if (backBtn) backBtn.hidden = !isSettings;
  if (settingsBtn) settingsBtn.hidden = isSettings;

  if (typeof render === "function" && typeof state !== "undefined" && state) {
    render();
  }
  if (pageId === "logs" && typeof refresh === "function") {
    refresh({ wantLog: true });
  }

  const tEl = $("app-title");
  if (tEl && PAGE_TITLES[pageId]) {
    tEl.textContent = PAGE_TITLES[pageId];
    tEl.classList.remove("swap");
    void tEl.offsetWidth;
    tEl.classList.add("swap");
  }

  if (typeof scheduleSync === "function") scheduleSync();
}

function navigateBack() {
  navigateTo(lastMainPage || "control");
}

const navDests = document.querySelectorAll(".nav-dest");
navDests.forEach(btn => {
  btn.addEventListener("click", () => {
    const pageId = btn.getAttribute("data-page");
    navigateTo(pageId);
  });
});

function anySheetOpen() {
  return ['theme-sheet', 'stealth-sheet'].some((id) => {
    const el = $(id);
    return !!(el && el.classList.contains('open'));
  });
}

/* Back Interceptor & History Sync (KernelSU / APatch / MMRL Contract) */
function handleBack(allowExit) {
  const stealthSheet = $("stealth-sheet");
  if (stealthSheet && stealthSheet.classList.contains("open")) {
    closeStealthSheet();
    return true;
  }
  const sheet = $("theme-sheet");
  if (sheet && sheet.classList.contains("open")) {
    closeThemeSheet();
    return true;
  }
  if (currentPage === "settings") {
    navigateBack();
    return true;
  }
  if (allowExit && currentPage !== "control") {
    navigateTo("control");
    return true;
  }
  return false;
}

window.onBackKeyPressed = function() {
  if (handleBack(true)) return;
  try {
    if (window.ksu && typeof window.ksu.exit === "function") {
      window.ksu.exit();
    }
  } catch (_) {}
};

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    handleBack(false);
    return;
  }
  if ((e.key === "Enter" || e.key === " ") && e.target && e.target.getAttribute && e.target.getAttribute("role") === "button") {
    e.preventDefault();
    e.target.click();
  }
});

// Reset stale history depth after page reload so first tap never navigates out of the panel.
let histDepth = 0;
try {
  if (history.state && (history.state.tw || history.state.nfq)) {
    history.replaceState({ tw: 0 }, "");
  }
} catch (_) {}
let histPending = false;
let syncTimer = 0;

function uiLayers() {
  let n = (currentPage !== "control") ? 1 : 0;
  if (currentPage === "settings") n++;
  if (anySheetOpen()) n++;
  return n;
}

const canPush = () => !navigator.userActivation || navigator.userActivation.isActive || navigator.userActivation.hasBeenActive;

function syncHistory() {
  syncTimer = 0;
  updateScrollLock();
  if (histPending) return;
  const layers = uiLayers(), target = layers ? layers + 1 : 0;
  try {
    if (target > histDepth) {
      if (!canPush()) return;
      while (histDepth < target) history.pushState({ tw: ++histDepth }, "");
    } else if (target < histDepth) {
      histPending = true;
      history.go(target - histDepth);
    }
  } catch (_) {
    histPending = false;
  }
}

function scheduleSync() {
  if (!syncTimer) syncTimer = setTimeout(syncHistory, 0);
}

window.addEventListener("popstate", (e) => {
  const d = (e.state && (e.state.tw || e.state.nfq)) || 0;
  if (histPending) {
    histPending = false;
    histDepth = d;
    scheduleSync();
    return;
  }
  const was = histDepth;
  histDepth = d;
  if (d < was) handleBack(true);
  scheduleSync();
});

["pointerdown", "keydown"].forEach((ev) => {
  window.addEventListener(ev, () => setTimeout(syncHistory, 0), true);
});

/* Lock background scrolling while an overlay is open */
function updateScrollLock() {
  document.documentElement.classList.toggle("scroll-locked", anySheetOpen());
}

/* Virtual Keyboard Viewport Handler: prevent navbar occlusion */
const isTextInput = (el) => !!el && (el.tagName === "TEXTAREA" ||
  (el.tagName === "INPUT" && !/^(checkbox|radio|range|button|submit|file|color)$/i.test(el.type)));
const vpHeight = () => (window.visualViewport ? window.visualViewport.height : window.innerHeight);
let vpBase = vpHeight(), kbPendingUntil = 0;

function updateKeyboard() {
  const h = vpHeight(), focused = isTextInput(document.activeElement);
  if (!focused) vpBase = Math.max(vpBase, h);
  const diff = Math.max(0, Math.round(vpBase - h));
  const open = focused && (diff > 120 || Date.now() < kbPendingUntil);
  document.body.classList.toggle("kb-open", open);
  document.documentElement.style.setProperty("--kb-inset", (open ? diff : 0) + "px");
}

document.addEventListener("focusin", (e) => {
  if (!isTextInput(e.target)) return;
  kbPendingUntil = Date.now() + 700;
  updateKeyboard();
  setTimeout(() => {
    updateKeyboard();
    if (document.activeElement === e.target && typeof e.target.scrollIntoView === "function") {
      try { e.target.scrollIntoView({ block: "nearest", behavior: prefersReducedMotion() ? "auto" : "smooth" }); } catch (_) {}
    }
  }, 260);
  setTimeout(updateKeyboard, 750);
});
document.addEventListener("focusout", () => setTimeout(updateKeyboard, 60));
(window.visualViewport || window).addEventListener("resize", updateKeyboard);
window.addEventListener("orientationchange", () => {
  vpBase = 0;
  setTimeout(updateKeyboard, 300);
});

/* ── Interactive Horizontal Tab Swipe Paging (nfqws2-android physics) ──── */
const swipe = { st: 0, from: null, peek: null, peekDir: 0, dx: 0, clickGuard: 0 };

function swipeBlocked(t) {
  if (!t || !t.closest) return true;
  if (!t.closest("#content, .content, #nav-bar, #app-bar") || t.closest(".no-swipe")) return true;
  const ed = t.closest('input, textarea, select, [contenteditable="true"]');
  if (ed && (ed === document.activeElement || ed.type === "range")) return true;
  for (let el = t; el && el.id !== "content" && !el.classList.contains("content") && el.id !== "nav-bar" && el.id !== "app-bar"; el = el.parentElement) {
    if (el.classList && el.classList.contains("log-view")) continue;
    if (el.scrollWidth > el.clientWidth + 1) {
      const ox = getComputedStyle(el).overflowX;
      if (ox === "auto" || ox === "scroll") return true;
    }
  }
  return false;
}

function swipeAllowed() {
  return currentPage !== "settings" &&
         TOP_PAGES.includes(currentPage) &&
         !anySheetOpen() &&
         !document.documentElement.classList.contains("scroll-locked") &&
         !transitionCleanup;
}

function swipePeek(dir) {
  const i = TOP_PAGES.indexOf(currentPage) + dir;
  if (swipe.peek) {
    swipe.peek.classList.remove("peek");
    swipe.peek.style.cssText = "";
    swipe.peek = null;
  }
  swipe.peekDir = dir;
  if (i < 0 || i >= TOP_PAGES.length) return;
  const el = document.querySelector('.page[data-page="' + TOP_PAGES[i] + '"]');
  if (!el) return;
  const b = swipe.box;
  const top = b.top + window.scrollY - (pageScroll[TOP_PAGES[i]] || 0);
  el.style.cssText = "top:" + top + "px;left:" + b.left + "px;width:" + b.width + "px";
  el.classList.add("peek");
  swipe.peek = el;
}

function swipeMove(dx) {
  const W = window.innerWidth || 360;
  if (!swipe.peek) dx = Math.sign(dx) * Math.min(Math.abs(dx) * 0.25, 64);
  swipe.dx = dx;
  if (swipe.from) swipe.from.style.transform = "translateX(" + dx + "px)";
  if (swipe.peek) swipe.peek.style.transform = "translateX(" + (dx + swipe.peekDir * W) + "px)";
}

function swipeEnd(commit, v) {
  const from = swipe.from, peek = swipe.peek, dx = swipe.dx, dir = swipe.peekDir;
  document.body.classList.remove("swiping");
  swipe.st = 0;
  swipe.from = swipe.peek = null;
  if (commit && peek) {
    const targetPage = peek.getAttribute("data-page");
    navigateTo(targetPage, { dir, dx, v, box: swipe.box });
    return;
  }
  const W = window.innerWidth || 360;
  if (prefersReducedMotion()) {
    if (from) from.style.transform = "";
    if (peek) {
      peek.classList.remove("peek");
      peek.style.cssText = "";
    }
    return;
  }
  const timing = { duration: slideDuration(dx), easing: SLIDE_EASE };
  if (from) {
    from.style.transform = "";
    from.animate([
      { transform: "translateX(" + dx + "px)" },
      { transform: "none" }
    ], timing);
  }
  if (peek) {
    const a = peek.animate([
      { transform: "translateX(" + (dx + dir * W) + "px)" },
      { transform: "translateX(" + (dir * W) + "px)" }
    ], timing);
    a.onfinish = () => {
      if (swipe.peek !== peek) {
        peek.classList.remove("peek");
        peek.style.cssText = "";
      }
    };
  }
}

function initTabSwipe() {
  document.addEventListener("pointerdown", (e) => {
    if (swipe.st || !e.isPrimary || (e.pointerType === "mouse" && e.button !== 0)) return;
    if (!swipeAllowed() || swipeBlocked(e.target)) return;
    if (e.pointerType !== "mouse" && (e.clientX < 12 || e.clientX > (window.innerWidth - 12))) return;
    swipe.st = 1;
    swipe.id = e.pointerId;
    swipe.x0 = e.clientX;
    swipe.y0 = e.clientY;
    swipe.trail = [[e.timeStamp, e.clientX]];
  });

  document.addEventListener("pointermove", (e) => {
    if (!swipe.st || e.pointerId !== swipe.id) return;
    const dx = e.clientX - swipe.x0, dy = e.clientY - swipe.y0;
    if (swipe.st === 1) {
      const adx = Math.abs(dx), ady = Math.abs(dy);
      if (ady > 16 && ady > adx * 1.2) { swipe.st = 0; return; }
      if (adx < 10 || adx < ady * 0.9) return;
      swipe.st = 2;
      swipe.from = document.querySelector(".page.active");
      if (!swipe.from) { swipe.st = 0; return; }
      swipe.box = pageBox(swipe.from);
      swipe.slop = Math.sign(dx) * 10;
      swipe.peekDir = 0;
      document.body.classList.add("swiping");
    }
    const d = dx - swipe.slop;
    const dir = d < 0 ? 1 : -1;
    if (dir !== swipe.peekDir) swipePeek(dir);
    swipeMove(d);
    swipe.trail.push([e.timeStamp, e.clientX]);
    if (swipe.trail.length > 6) swipe.trail.shift();
  });

  function swipeRelease(e, cancel) {
    if (!swipe.st || e.pointerId !== swipe.id) return;
    if (swipe.st === 1) { swipe.st = 0; return; }
    const tr = swipe.trail, a = tr[0], b = tr[tr.length - 1];
    const v = b[0] > a[0] ? (b[1] - a[1]) / (b[0] - a[0]) : 0;
    const dx = swipe.dx, W = window.innerWidth || 360;
    const fling = Math.abs(v) > 0.25 && Math.sign(v) === Math.sign(dx) && Math.abs(dx) > 16;
    const commitDist = Math.max(48, Math.min(W * 0.22, 120));
    swipeEnd(!cancel && (Math.abs(dx) > commitDist || fling), fling ? v : 0);
    swipe.clickGuard = e.timeStamp + 60;
  }

  document.addEventListener("click", (ev) => {
    if (swipe.clickGuard && ev.timeStamp <= swipe.clickGuard) {
      ev.stopPropagation();
      ev.preventDefault();
    }
    swipe.clickGuard = 0;
  }, true);

  document.addEventListener("touchmove", (e) => {
    if (swipe.st === 2 && e.cancelable) e.preventDefault();
  }, { passive: false });

  document.addEventListener("pointerup", (e) => swipeRelease(e, false));
  document.addEventListener("pointercancel", (e) => swipeRelease(e, true));
}
