// App Bar Elevation on Scroll
window.addEventListener("scroll", () => {
  const appbar = $("app-bar");
  if (window.scrollY > 12) {
    appbar.classList.add("scrolled");
  } else {
    appbar.classList.remove("scrolled");
  }
}, { passive: true });

// Dynamic Ripple Effect (skipped cleanly under reduced motion)
document.addEventListener("pointerdown", (e) => {
  if (typeof prefersReducedMotion === "function" && prefersReducedMotion()) return;
  if (e.target.closest(".nav-bar") || e.target.closest(".nav-dest")) return;
  const target = e.target.closest(".state");
  if (!target) return;
  const rect = target.getBoundingClientRect();
  const radius = Math.max(rect.width, rect.height);
  const ripple = document.createElement("span");
  ripple.className = "ripple";
  ripple.style.width = ripple.style.height = `${radius * 2}px`;
  ripple.style.left = `${e.clientX - rect.left - radius}px`;
  ripple.style.top = `${e.clientY - rect.top - radius}px`;
  target.appendChild(ripple);
  setTimeout(() => ripple.remove(), 450);
});

// Lifecycle: Background and Foreground Resume
let lastResumeAt = 0;
async function resumeTransport() {
  const now = Date.now();
  if (busy || refreshing || now - lastResumeAt < 5000) return;
  if (state && !state.enabled) {
    await refresh();
    return;
  }
  if (state && state.running && now - lastResumeAt < 30000) {
    await refresh();
    return;
  }
  lastResumeAt = now;
  refreshing = true;
  try {
    const nextState = await api("resume");
    if (!busy) {
      state = nextState;
      render();
    }
  } catch (e) {
    console.warn("TeleWEB resume:", e);
  } finally {
    refreshing = false;
  }
}

document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      resumeTransport();
      startRefreshPoll();
    } else {
      stopRefreshPoll();
    }
  });
window.addEventListener("pageshow", () => {
  if (document.visibilityState !== "hidden") {
    resumeTransport();
    startRefreshPoll();
  }
});

// Initial theme & bridge run
try {
  initTheme();
  initTabSwipe();
} catch (e) {
  console.warn("TeleWEB init:", e);
}
refresh();
let refreshTimer = null;
function startRefreshPoll() {
  if (refreshTimer === null) refreshTimer = setInterval(refresh, 3000);
}
function stopRefreshPoll() {
  if (refreshTimer !== null) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}
if (document.visibilityState !== "hidden") {
  startRefreshPoll();
}
