// App Bar Elevation on Scroll
window.addEventListener("scroll", () => {
  const appbar = $("app-bar");
  if (window.scrollY > 12) {
    appbar.classList.add("scrolled");
  } else {
    appbar.classList.remove("scrolled");
  }
});

// Dynamic Ripple Effect
document.addEventListener("pointerdown", (e) => {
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
  if (busy || now - lastResumeAt < 5000) return;
  lastResumeAt = now;
  try {
    state = await api("resume");
    render();
  } catch (e) {
    console.warn("TeleWEB resume:", e);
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
window.addEventListener("pageshow", () => resumeTransport());

/* ==========================================================================
   Stealth / Bindhosts Hiding Mode UI Controller
   ========================================================================== */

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
startRefreshPoll();
