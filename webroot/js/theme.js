/* ==========================================================================
   Material 3 Dynamic Theme Engine (Monet & AMOLED)
   Ported from nfqws2-android architecture
   ========================================================================== */

function hexToRgb(hex) {
  hex = String(hex).replace('#', '');
  if (hex.length === 3) hex = hex.split('').map(x => x + x).join('');
  return [parseInt(hex.substr(0, 2), 16), parseInt(hex.substr(2, 2), 16), parseInt(hex.substr(4, 2), 16)];
}

function rgbToHex(r, g, b) {
  const p = x => Math.max(0, Math.min(255, Math.round(x))).toString(16).padStart(2, '0');
  return '#' + p(r) + p(g) + p(b);
}

function hexToHsl(hex) {
  const c = hexToRgb(hex), r = c[0] / 255, g = c[1] / 255, b = c[2] / 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b);
  let h = 0, s = 0; const l = (max + min) / 2;
  if (max !== min) {
    const d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    if (max === r) h = (g - b) / d + (g < b ? 6 : 0);
    else if (max === g) h = (b - r) / d + 2;
    else h = (r - g) / d + 4;
    h /= 6;
  }
  return [h * 360, s, l];
}

function hslToHex(h, s, l) {
  h = ((h % 360) + 360) % 360; s = Math.max(0, Math.min(1, s)); l = Math.max(0, Math.min(1, l)); h /= 360;
  if (s === 0) { const v = l * 255; return rgbToHex(v, v, v); }
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s, p = 2 * l - q;
  const hue = t => {
    if (t < 0) t += 1; if (t > 1) t -= 1;
    if (t < 1 / 6) return p + (q - p) * 6 * t;
    if (t < 1 / 2) return q;
    if (t < 2 / 3) return p + (q - p) * (2 / 3 - t) * 6;
    return p;
  };
  return rgbToHex(hue(h + 1 / 3) * 255, hue(h) * 255, hue(h - 1 / 3) * 255);
}

const toLinear = c => { c /= 255; return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); };
const toSrgb = c => 255 * (c <= 0.0031308 ? c * 12.92 : 1.055 * Math.pow(c, 1 / 2.4) - 0.055);

function rgbToLab(rgb) {
  const r = toLinear(rgb[0]), g = toLinear(rgb[1]), b = toLinear(rgb[2]);
  const x = (r * 0.4124564 + g * 0.3575761 + b * 0.1804375) / 0.95047;
  const y = r * 0.2126729 + g * 0.7151522 + b * 0.0721750;
  const z = (r * 0.0193339 + g * 0.1191920 + b * 0.9503041) / 1.08883;
  const f = t => t > 0.008856 ? Math.cbrt(t) : 7.787 * t + 16 / 116;
  const fx = f(x), fy = f(y), fz = f(z);
  return [116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz)];
}

function labToRgb(lab) {
  const fy = (lab[0] + 16) / 116, fx = lab[1] / 500 + fy, fz = fy - lab[2] / 200;
  const fi = t => t * t * t > 0.008856 ? t * t * t : (t - 16 / 116) / 7.787;
  const x = fi(fx) * 0.95047, y = fi(fy), z = fi(fz) * 1.08883;
  return [toSrgb(x * 3.2404542 + y * -1.5371385 + z * -0.4985314),
          toSrgb(x * -0.9692660 + y * 1.8760108 + z * 0.0415560),
          toSrgb(x * 0.0556434 + y * -0.2040259 + z * 1.0572252)];
}

const inGamut = rgb => rgb[0] >= -0.2 && rgb[0] <= 255.2 && rgb[1] >= -0.2 && rgb[1] <= 255.2 && rgb[2] >= -0.2 && rgb[2] <= 255.2;

const CHROMA = { primary: 1, secondary: 0.45, tertiary: 0.65, neutral: 0.05, neutralVariant: 0.14, error: 0.85 };
const TERTIARY_HUE = Math.PI / 3;

function tone(lab, t, palette, hueShift) {
  const seedC = Math.hypot(lab[1], lab[2]);
  let chroma = seedC < 0.4 ? 0 : seedC * CHROMA[palette];
  const hue = Math.atan2(lab[2], lab[1]) + (hueShift || 0);
  const deg = ((hue * 180 / Math.PI) % 360 + 360) % 360;
  if (t >= 85 && deg >= 70 && deg <= 130) {
    const roll = Math.pow(Math.max(0, (100 - t) / 15), 0.85);
    chroma *= (0.25 + 0.75 * roll);
  }
  const at = s => labToRgb([t, Math.cos(hue) * chroma * s, Math.sin(hue) * chroma * s]);
  if (inGamut(at(1))) return rgbToHex.apply(null, at(1));
  let lo = 0, hi = 1;
  for (let i = 0; i < 14; i++) {
    const mid = (lo + hi) / 2;
    if (inGamut(at(mid))) lo = mid; else hi = mid;
  }
  return rgbToHex.apply(null, at(lo));
}

const PALETTES = [
  ['Циан', '#7ed0ff'],
  ['Pixel Blue', '#a8c7fa'],
  ['Лаванда', '#d0bcff'],
  ['Сирень', '#deb0da'],
  ['Сакура', '#f4b5d2'],
  ['Изумруд', '#6dd58c'],
  ['Янтарь', '#f3c774'],
  ['Коралл', '#ffb4ab'],
  ['Монохром', '#757575']
];

const ERROR_LAB = rgbToLab(hexToRgb('#B3261E'));
let currentSeed = store.get('m3_seed') || '#7ed0ff';
let currentMode = store.get('m3_mode') || 'auto';

function systemSeed() {
  const raw = getComputedStyle(document.documentElement).getPropertyValue('--primary').trim();
  if (raw) {
    if (raw.charAt(0) === '#') return raw.length >= 7 ? raw.slice(0, 7).toLowerCase() : '#7ed0ff';
    const m = raw.match(/(\d+)\D+(\d+)\D+(\d+)/);
    if (m) return rgbToHex(+m[1], +m[2], +m[3]).toLowerCase();
  }
  const probe = document.createElement('div');
  probe.style.cssText = 'position:absolute;visibility:hidden;color:Highlight';
  document.body.appendChild(probe);
  const accent = getComputedStyle(probe).color;
  probe.remove();
  const mm = /rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)/.exec(accent || '');
  if (!mm) return '#7ed0ff';
  const rgb = [+mm[1], +mm[2], +mm[3]], lab = rgbToLab(rgb);
  if (rgb[0] === 0 && rgb[1] === 0 && rgb[2] === 0) return '#7ed0ff';
  if (Math.hypot(lab[1], lab[2]) < 6) return '#7ed0ff';
  return rgbToHex(rgb[0], rgb[1], rgb[2]).toLowerCase();
}

function isDark() {
  if (currentMode === 'light') return false;
  if (currentMode === 'dark') return true;
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function isMonochrome() {
  return store.get('m3_monochrome') === 'true' || currentSeed === '#757575';
}

function roles(seedHex, dark, amoled, monochrome) {
  const isMono = monochrome !== undefined ? !!monochrome : (String(seedHex).toLowerCase() === '#757575');
  const lab = rgbToLab(hexToRgb(seedHex));
  const p = (t, pal, shift) => tone(lab, t, pal || 'primary', shift);
  const e = t => tone(ERROR_LAB, t, 'error');
  const R = {};
  if (dark) {
    if (isMono) {
      R.primary = '#ffffff'; R.onPrimary = '#000000';
      R.primaryContainer = amoled ? '#262626' : '#393939'; R.onPrimaryContainer = '#e2e2e2';
      R.secondary = '#c6c6c6'; R.onSecondary = '#1a1a1a';
      R.secondaryContainer = amoled ? '#2e2e2e' : '#424242'; R.onSecondaryContainer = '#e2e2e2';
      R.tertiary = '#d0d0d0'; R.onTertiary = '#1a1a1a';
      R.tertiaryContainer = amoled ? '#282828' : '#3a3a3a'; R.onTertiaryContainer = '#e2e2e2';
      R.error = e(80); R.onError = e(20); R.errorContainer = e(30); R.onErrorContainer = e(90);
      R.background = amoled ? '#000000' : '#131313'; R.onBackground = '#e2e2e2';
      R.surface = amoled ? '#000000' : '#131313'; R.onSurface = '#e2e2e2';
      R.surfaceVariant = '#444444'; R.onSurfaceVariant = '#c6c6c6';
      R.surfaceDim = amoled ? '#000000' : '#131313'; R.surfaceBright = '#383838';
      R.surfaceContainerLowest = amoled ? '#000000' : '#0e0e0e';
      R.surfaceContainerLow = amoled ? '#141414' : '#1a1a1a';
      R.surfaceContainer = amoled ? '#1c1c1c' : '#222222';
      R.surfaceContainerHigh = amoled ? '#262626' : '#2a2a2a';
      R.surfaceContainerHighest = amoled ? '#303030' : '#353535';
      R.outline = '#8e8e8e'; R.outlineVariant = '#444444';
      R.inverseSurface = '#e2e2e2'; R.inverseOnSurface = '#1b1b1b';
      R.inversePrimary = '#000000';
      R.statusOk = '#6dd58c'; R.statusWarn = '#f0c14b'; R.statusBad = '#ffb4ab';
    } else {
      R.primary = p(80); R.onPrimary = p(20);
      R.primaryContainer = p(30); R.onPrimaryContainer = p(90);
      R.secondary = p(80, 'secondary'); R.onSecondary = p(20, 'secondary');
      R.secondaryContainer = p(30, 'secondary'); R.onSecondaryContainer = p(90, 'secondary');
      R.tertiary = p(80, 'tertiary', TERTIARY_HUE); R.onTertiary = p(20, 'tertiary', TERTIARY_HUE);
      R.tertiaryContainer = p(30, 'tertiary', TERTIARY_HUE); R.onTertiaryContainer = p(90, 'tertiary', TERTIARY_HUE);
      R.error = e(80); R.onError = e(20); R.errorContainer = e(30); R.onErrorContainer = e(90);
      R.background = amoled ? '#000000' : p(6, 'neutral'); R.onBackground = p(90, 'neutral');
      R.surface = amoled ? '#000000' : p(6, 'neutral'); R.onSurface = p(90, 'neutral');
      R.surfaceVariant = p(30, 'neutralVariant'); R.onSurfaceVariant = p(80, 'neutralVariant');
      R.surfaceDim = amoled ? '#000000' : p(4, 'neutral'); R.surfaceBright = p(24, 'neutral');
      R.surfaceContainerLowest = amoled ? '#000000' : p(4, 'neutral');
      R.surfaceContainerLow = amoled ? p(11, 'neutralVariant') : p(10, 'neutral');
      R.surfaceContainer = amoled ? p(15, 'neutralVariant') : p(12, 'neutral');
      R.surfaceContainerHigh = amoled ? p(20, 'neutralVariant') : p(17, 'neutral');
      R.surfaceContainerHighest = amoled ? p(26, 'neutralVariant') : p(22, 'neutral');
      R.outline = p(60, 'neutralVariant'); R.outlineVariant = p(30, 'neutralVariant');
      R.inverseSurface = p(90, 'neutral'); R.inverseOnSurface = p(20, 'neutral');
      R.inversePrimary = p(40);
      R.statusOk = '#6dd58c'; R.statusWarn = '#f0c14b'; R.statusBad = '#ffb4ab';
    }
  } else {
    if (isMono) {
      R.primary = '#000000'; R.onPrimary = '#ffffff';
      R.primaryContainer = '#e2e2e2'; R.onPrimaryContainer = '#1b1b1b';
      R.secondary = '#5e5e5e'; R.onSecondary = '#ffffff';
      R.secondaryContainer = '#e6e6e6'; R.onSecondaryContainer = '#1b1b1b';
      R.tertiary = '#606060'; R.onTertiary = '#ffffff';
      R.tertiaryContainer = '#e8e8e8'; R.onTertiaryContainer = '#1b1b1b';
      R.error = e(40); R.onError = e(100); R.errorContainer = e(90); R.onErrorContainer = e(10);
      R.background = '#f9f9f9'; R.onBackground = '#1a1a1a';
      R.surface = '#f9f9f9'; R.onSurface = '#1a1a1a';
      R.surfaceVariant = '#e0e0e0'; R.onSurfaceVariant = '#444444';
      R.surfaceDim = '#dedede'; R.surfaceBright = '#f9f9f9';
      R.surfaceContainerLowest = '#ffffff';
      R.surfaceContainerLow = '#f3f3f3';
      R.surfaceContainer = '#eeeeee';
      R.surfaceContainerHigh = '#e8e8e8';
      R.surfaceContainerHighest = '#e2e2e2';
      R.outline = '#757575'; R.outlineVariant = '#c6c6c6';
      R.inverseSurface = '#303030'; R.inverseOnSurface = '#f1f1f1';
      R.inversePrimary = '#ffffff';
      R.statusOk = '#166a33'; R.statusWarn = '#6b5000'; R.statusBad = '#a01811';
    } else {
      R.primary = p(40); R.onPrimary = p(100);
      R.primaryContainer = p(90); R.onPrimaryContainer = p(10);
      R.secondary = p(40, 'secondary'); R.onSecondary = p(100, 'secondary');
      R.secondaryContainer = p(90, 'secondary'); R.onSecondaryContainer = p(10);
      R.tertiary = p(40, 'tertiary', TERTIARY_HUE); R.onTertiary = p(100, 'tertiary', TERTIARY_HUE);
      R.tertiaryContainer = p(90, 'tertiary', TERTIARY_HUE); R.onTertiaryContainer = p(10, 'tertiary', TERTIARY_HUE);
      R.error = e(40); R.onError = e(100); R.errorContainer = e(90); R.onErrorContainer = e(10);
      R.background = p(98, 'neutral'); R.onBackground = p(10, 'neutral');
      R.surface = p(98, 'neutral'); R.onSurface = p(10, 'neutral');
      R.surfaceVariant = p(90, 'neutralVariant'); R.onSurfaceVariant = p(30, 'neutralVariant');
      R.surfaceDim = p(87, 'neutral'); R.surfaceBright = p(98, 'neutral');
      R.surfaceContainerLowest = p(100, 'neutral');
      R.surfaceContainerLow = p(96, 'neutral');
      R.surfaceContainer = p(94, 'neutral');
      R.surfaceContainerHigh = p(92, 'neutral');
      R.surfaceContainerHighest = p(90, 'neutral');
      R.outline = p(50, 'neutralVariant'); R.outlineVariant = p(80, 'neutralVariant');
      R.inverseSurface = p(20, 'neutral'); R.inverseOnSurface = p(95, 'neutral');
      R.inversePrimary = p(80);
      R.statusOk = '#166a33'; R.statusWarn = '#6b5000'; R.statusBad = '#a01811';
    }
  }
  const fixed = {
    primaryFixed: isMono ? '#e2e2e2' : p(90),
    primaryFixedDim: isMono ? '#c6c6c6' : p(80),
    onPrimaryFixed: isMono ? '#1b1b1b' : p(10),
    onPrimaryFixedVariant: isMono ? '#393939' : p(30),
    secondaryFixed: isMono ? '#e6e6e6' : p(90, 'secondary'),
    secondaryFixedDim: isMono ? '#c6c6c6' : p(80, 'secondary'),
    onSecondaryFixed: isMono ? '#1b1b1b' : p(10, 'secondary'),
    onSecondaryFixedVariant: isMono ? '#424242' : p(30, 'secondary'),
    tertiaryFixed: isMono ? '#e8e8e8' : p(90, 'tertiary', TERTIARY_HUE),
    tertiaryFixedDim: isMono ? '#d0d0d0' : p(80, 'tertiary', TERTIARY_HUE),
    onTertiaryFixed: isMono ? '#1b1b1b' : p(10, 'tertiary', TERTIARY_HUE),
    onTertiaryFixedVariant: isMono ? '#3a3a3a' : p(30, 'tertiary', TERTIARY_HUE),
    errorFixed: isMono ? '#e2e2e2' : e(90),
    errorFixedDim: isMono ? '#c6c6c6' : e(80),
    onErrorFixed: isMono ? '#181818' : e(10),
    onErrorFixedVariant: isMono ? '#444444' : e(30),
    surfaceTint: isMono ? (dark ? '#ffffff' : '#000000') : (dark ? p(80) : p(40)),
    shadow: '#000000',
    scrim: '#000000'
  };
  Object.assign(R, fixed);
  return R;
}

const ROLE_VAR = {
  primary: '--md-sys-color-primary', onPrimary: '--md-sys-color-on-primary',
  primaryContainer: '--md-sys-color-primary-container', onPrimaryContainer: '--md-sys-color-on-primary-container',
  primaryFixed: '--md-sys-color-primary-fixed', primaryFixedDim: '--md-sys-color-primary-fixed-dim',
  onPrimaryFixed: '--md-sys-color-on-primary-fixed', onPrimaryFixedVariant: '--md-sys-color-on-primary-fixed-variant',
  secondary: '--md-sys-color-secondary', onSecondary: '--md-sys-color-on-secondary',
  secondaryContainer: '--md-sys-color-secondary-container', onSecondaryContainer: '--md-sys-color-on-secondary-container',
  secondaryFixed: '--md-sys-color-secondary-fixed', secondaryFixedDim: '--md-sys-color-secondary-fixed-dim',
  onSecondaryFixed: '--md-sys-color-on-secondary-fixed', onSecondaryFixedVariant: '--md-sys-color-on-secondary-fixed-variant',
  tertiary: '--md-sys-color-tertiary', onTertiary: '--md-sys-color-on-tertiary',
  tertiaryContainer: '--md-sys-color-tertiary-container', onTertiaryContainer: '--md-sys-color-on-tertiary-container',
  tertiaryFixed: '--md-sys-color-tertiary-fixed', tertiaryFixedDim: '--md-sys-color-tertiary-fixed-dim',
  onTertiaryFixed: '--md-sys-color-on-tertiary-fixed', onTertiaryFixedVariant: '--md-sys-color-on-tertiary-fixed-variant',
  error: '--md-sys-color-error', onError: '--md-sys-color-on-error',
  errorContainer: '--md-sys-color-error-container', onErrorContainer: '--md-sys-color-on-error-container',
  errorFixed: '--md-sys-color-error-fixed', errorFixedDim: '--md-sys-color-error-fixed-dim',
  onErrorFixed: '--md-sys-color-on-error-fixed', onErrorFixedVariant: '--md-sys-color-on-error-fixed-variant',
  surfaceTint: '--md-sys-color-surface-tint', shadow: '--md-sys-color-shadow', scrim: '--md-sys-color-scrim',
  background: '--md-sys-color-background', onBackground: '--md-sys-color-on-background',
  surface: '--md-sys-color-surface', onSurface: '--md-sys-color-on-surface',
  surfaceVariant: '--md-sys-color-surface-variant', onSurfaceVariant: '--md-sys-color-on-surface-variant',
  surfaceDim: '--md-sys-color-surface-dim', surfaceBright: '--md-sys-color-surface-bright',
  surfaceContainerLowest: '--md-sys-color-surface-container-lowest',
  surfaceContainerLow: '--md-sys-color-surface-container-low',
  surfaceContainer: '--md-sys-color-surface-container',
  surfaceContainerHigh: '--md-sys-color-surface-container-high',
  surfaceContainerHighest: '--md-sys-color-surface-container-highest',
  outline: '--md-sys-color-outline', outlineVariant: '--md-sys-color-outline-variant',
  inverseSurface: '--md-sys-color-inverse-surface', inverseOnSurface: '--md-sys-color-inverse-on-surface',
  inversePrimary: '--md-sys-color-inverse-primary'
};

function applyTheme(skipUI) {
  const dark = isDark();
  const amoled = store.get('m3_amoled') === 'true' && dark;
  const monochrome = isMonochrome();
  const R = roles(currentSeed, dark, amoled, monochrome);

  let css = ':root{';
  for (const k in ROLE_VAR) {
    if (R[k]) css += ROLE_VAR[k] + ':' + R[k] + ';';
  }
  css += '--status-ok:' + R.statusOk + ';--status-warn:' + R.statusWarn + ';--status-bad:' + R.statusBad + ';}';

  const tv = $('theme-vars');
  if (tv) tv.textContent = css;

  document.documentElement.setAttribute('data-mode', dark ? 'dark' : 'light');
  document.documentElement.setAttribute('data-amoled', amoled ? 'true' : 'false');
  document.documentElement.setAttribute('data-monochrome', monochrome ? 'true' : 'false');

  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta && R.background) meta.setAttribute('content', R.background);

  if (!skipUI) drawThemeUI();
}

let wheelH = 200, wheelS = 0.6, wheelDrag = false, wheelFrame = 0;
let paletteSwatchesBuilt = false;

function drawThemeUI(force) {
  const sheetEl = $('theme-sheet');
  if (!force && !paletteSwatchesBuilt && (!sheetEl || !sheetEl.classList.contains('open'))) {
    return;
  }
  const modeEl = $('theme-mode');
  if (modeEl) {
    const modes = [['auto', 'Авто'], ['light', 'Светлая'], ['dark', 'Тёмная']];
    modeEl.innerHTML = modes.map(([m, label]) => {
      const on = currentMode === m;
      return '<button type="button" class="seg state' + (on ? ' on' : '') + '" aria-pressed="' + on + '" onclick="setThemeMode(\'' + m + '\')">' +
        '<span class="check"><svg class="icon s18" aria-hidden="true"><use href="#i-check"/></svg></span>' +
        '<span>' + label + '</span>' +
        '</button>';
    }).join('');
  }
  const dark = isDark();
  const mono = isMonochrome();
  const palEl = $('palette-grid');
  if (palEl) {
    if (!paletteSwatchesBuilt) {
      palEl.innerHTML = PALETTES.map(p => {
        const isThisMono = p[1].toLowerCase() === '#757575';
        const r = roles(p[1], true, false, isThisMono);
        const on = isThisMono ? mono : (!mono && p[1].toLowerCase() === currentSeed.toLowerCase());
        return '<button type="button" class="swatch-dot state' + (on ? ' on' : '') + '" data-seed="' + p[1].toLowerCase() + '" aria-pressed="' + on + '" title="' + p[0] + '" aria-label="' + p[0] + '" onclick="applyMonet(\'' + p[1] + '\')"' +
          ' style="--sw-a:' + r.primary + ';--sw-b:' + r.secondary + ';--sw-c:' + r.tertiary + '">' +
          '<span class="sw-check"><svg class="icon s20" aria-hidden="true"><use href="#i-check"/></svg></span></button>';
      }).join('');
      paletteSwatchesBuilt = true;
    } else {
      const seedLower = currentSeed.toLowerCase();
      palEl.querySelectorAll('.swatch-dot').forEach(btn => {
        const s = btn.getAttribute('data-seed');
        const isThisMono = s === '#757575';
        const on = isThisMono ? mono : (!mono && s === seedLower);
        btn.classList.toggle('on', on);
        btn.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    }
  }
  const tpEl = $('tp-roles');
  if (tpEl) {
    const rolesList = ['primary', 'secondary', 'tertiary', 'primary-container', 'error'];
    tpEl.innerHTML = rolesList.map(v => '<span class="tp-role" style="background:var(--md-sys-color-' + v + ')"></span>').join('');
  }
  const amoledToggle = $('amoled-toggle');
  if (amoledToggle) {
    amoledToggle.checked = store.get('m3_amoled') === 'true';
    amoledToggle.disabled = !dark;
  }
  const monoToggle = $('monochrome-toggle');
  if (monoToggle) {
    monoToggle.checked = mono;
  }
  syncPicker(true);
}

function syncPicker(fromSeed) {
  const hsl = hexToHsl(currentSeed);
  if (fromSeed) {
    wheelH = hsl[0];
    wheelS = hsl[1];
    const lum = $('cd-lum');
    if (lum) lum.value = Math.round(Math.min(85, Math.max(20, hsl[2] * 100)));
  }
  const lumEl = $('cd-lum');
  const L = lumEl ? +lumEl.value : 60;
  const stops = [];
  for (let h = 0; h <= 360; h += 30) stops.push('hsl(' + h + ' 100% ' + L + '%)');
  const wheel = $('wheel');
  if (wheel) {
    wheel.style.background = 'radial-gradient(closest-side, hsl(0 0% ' + L + '%), hsl(0 0% ' + L + '% / 0)), conic-gradient(' + stops.join(',') + ')';
    wheel.setAttribute('aria-valuenow', Math.round(wheelH));
  }
  const a = wheelH * Math.PI / 180, r = wheelS * 50;
  const th = $('wheel-thumb');
  if (th) {
    th.style.left = (50 + Math.sin(a) * r) + '%';
    th.style.top = (50 - Math.cos(a) * r) + '%';
    th.style.background = currentSeed;
  }
  const sw = $('custom-swatch');
  if (sw) sw.style.background = currentSeed;
  const hexIn = $('custom-hex-input');
  if (hexIn && document.activeElement !== hexIn) {
    hexIn.value = currentSeed.replace('#', '').toUpperCase();
  }
}

const wheelHex = () => hslToHex(wheelH, wheelS, +($('cd-lum') ? $('cd-lum').value : 60) / 100);

function wheelApply(final) {
  store.set('m3_monochrome', 'false');
  currentSeed = wheelHex().toLowerCase();
  store.set('m3_last_color_seed', currentSeed);
  if (!wheelFrame) {
    wheelFrame = requestAnimationFrame(() => {
      wheelFrame = 0;
      applyTheme(true);
      syncPicker(false);
    });
  }
  if (final) {
    store.set('m3_seed', currentSeed);
    setTimeout(drawThemeUI, 30);
  }
}

function wheelPick(e) {
  const w = $('wheel');
  if (!w) return;
  const r = w.getBoundingClientRect();
  const dx = e.clientX - (r.left + r.width / 2);
  const dy = e.clientY - (r.top + r.height / 2);
  wheelH = (Math.atan2(dx, -dy) * 180 / Math.PI + 360) % 360;
  wheelS = Math.min(1, Math.hypot(dx, dy) / (r.width / 2));
  wheelApply(false);
}

function initWheel() {
  const w = $('wheel');
  if (!w) return;
  w.addEventListener('pointerdown', e => {
    wheelDrag = true;
    try { w.setPointerCapture(e.pointerId); } catch(_) {}
    w.classList.add('drag');
    wheelPick(e);
  });
  w.addEventListener('pointermove', e => {
    if (wheelDrag) wheelPick(e);
  });
  const end = () => {
    if (!wheelDrag) return;
    wheelDrag = false;
    w.classList.remove('drag');
    wheelApply(true);
  };
  w.addEventListener('pointerup', end);
  w.addEventListener('pointercancel', end);
  w.addEventListener('keydown', e => {
    const k = { ArrowLeft: [-5, 0], ArrowRight: [5, 0], ArrowUp: [0, 0.05], ArrowDown: [0, -0.05] }[e.key];
    if (!k) return;
    e.preventDefault();
    wheelH = (wheelH + k[0] + 360) % 360;
    wheelS = Math.min(1, Math.max(0, wheelS + k[1]));
    wheelApply(true);
  });
}

function onWheelLum() {
  wheelApply(false);
  clearTimeout(onWheelLum.t);
  onWheelLum.t = setTimeout(() => store.set('m3_seed', currentSeed), 300);
}

function setThemeMode(m) {
  haptic(8);
  currentMode = m;
  store.set('m3_mode', m);
  applyTheme();
}

function applyMonet(seedHex) {
  if (!/^#[0-9a-fA-F]{6}$/.test(seedHex)) return;
  haptic(8);
  const hex = seedHex.toLowerCase();
  if (hex === '#757575') {
    if (currentSeed !== '#757575') store.set('m3_last_color_seed', currentSeed);
    store.set('m3_monochrome', 'true');
  } else {
    store.set('m3_monochrome', 'false');
    store.set('m3_last_color_seed', hex);
  }
  currentSeed = hex;
  store.set('m3_seed', currentSeed);
  applyTheme();
}

function toggleMonochrome(on) {
  haptic(8);
  store.set('m3_monochrome', on ? 'true' : 'false');
  if (on) {
    if (currentSeed !== '#757575') store.set('m3_last_color_seed', currentSeed);
    currentSeed = '#757575';
    store.set('m3_seed', currentSeed);
  } else {
    const last = store.get('m3_last_color_seed') || '#7ed0ff';
    currentSeed = (/^#[0-9a-fA-F]{6}$/.test(last) && last.toLowerCase() !== '#757575') ? last.toLowerCase() : '#7ed0ff';
    store.set('m3_seed', currentSeed);
  }
  applyTheme();
}

function toggleAmoled(on) {
  haptic(8);
  store.set('m3_amoled', on ? 'true' : 'false');
  applyTheme();
}

function onHexInput(val) {
  const clean = val.replace(/[^0-9a-fA-F]/g, '').slice(0, 6);
  const inputEl = $('custom-hex-input');
  if (inputEl) inputEl.value = clean;
  if (clean.length !== 6) return;
  const hex = '#' + clean.toLowerCase();
  if (hex === '#757575') {
    store.set('m3_monochrome', 'true');
  } else {
    store.set('m3_monochrome', 'false');
    store.set('m3_last_color_seed', hex);
  }
  currentSeed = hex;
  store.set('m3_seed', currentSeed);
  applyTheme(true);
  syncPicker(true);
}

function resetTheme() {
  haptic(12);
  ['m3_seed', 'm3_mode', 'm3_amoled', 'm3_monochrome', 'm3_last_color_seed'].forEach(k => store.del(k));
  currentMode = 'auto';
  currentSeed = systemSeed();
  applyTheme();
  if (typeof render === 'function') render();
  toast('Тема сброшена к системной');
}

async function detectSystemMonet(showToastNotice) {
  haptic(10);
  let hex = '';
  if (hasBridge()) {
    try {
      const r = await kexec(`
        dumpsys wallpaper 2>/dev/null | grep -iE "Color\\(" | tail -n 4
        settings get secure theme_customization_overlay_packages 2>/dev/null
        dumpsys activity service com.android.systemui/.theme.ThemeOverlayController 2>/dev/null | grep -iE "color|accent|mMain" | tail -n 4
      `);
      const out = (r && r.stdout) || '';
      for (const m of Array.from(out.matchAll(/(?:Color\(|mMainColor\s*[:=]\s*)(-?\d{5,12})/gi)).reverse()) {
        const val = parseInt(m[1], 10);
        if (isNaN(val) || val === 0 || val === -1) continue;
        const rawHex = ((val >>> 0) & 0xFFFFFF).toString(16).padStart(6, '0');
        if (rawHex !== '000000' && rawHex !== 'ffffff' && rawHex !== 'e2e2e9' && rawHex !== '111318') { hex = '#' + rawHex; break; }
      }
      if (!hex) {
        for (const m of Array.from(out.matchAll(/Color\(\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)/gi)).reverse()) {
          const to2 = v => { const x = parseFloat(v); return Math.round(x <= 1 ? x * 255 : x).toString(16).padStart(2, '0'); };
          const c = '#' + to2(m[1]) + to2(m[2]) + to2(m[3]);
          if (c !== '#000000' && c !== '#ffffff' && c !== '#e2e2e9') { hex = c; break; }
        }
      }
      if (!hex) {
        for (const m of Array.from(out.matchAll(/(?:_|[#"'=:|]|(?:0x))([0-9a-fA-F]{6,8})\b/g)).reverse()) {
          let h = m[1];
          if (h.length === 8) h = h.slice(2);
          const c = ('#' + h).toLowerCase();
          if (c !== '#e2e2e9' && c !== '#000000' && c !== '#ffffff' && c !== '#111318') { hex = c; break; }
        }
      }
    } catch (_) {}
  }
  if (!hex) hex = systemSeed();
  applyMonet(hex);
  if (typeof render === 'function') render();
  if (showToastNotice) toast('Цвет обоев: ' + hex.toUpperCase());
}

function sheetPair(sheet) {
  if (sheet && sheet.id === 'stealth-sheet') {
    return { scrim: $('stealth-scrim'), close: closeStealthSheet };
  }
  return { scrim: $('theme-scrim'), close: closeThemeSheet };
}

let lastFocusedBeforeSheet = null;
const BACKGROUND_LANDMARKS = ['app-bar', 'content', 'nav-bar'];

function setBackgroundInert(isInert) {
  for (const id of BACKGROUND_LANDMARKS) {
    const el = $(id);
    if (!el) continue;
    el.inert = !!isInert;
    if (isInert) {
      el.setAttribute('aria-hidden', 'true');
    } else {
      el.removeAttribute('aria-hidden');
    }
  }
}

function sheetFocusables(sheetEl) {
  if (!sheetEl) return [];
  return Array.from(sheetEl.querySelectorAll(
    'button:not([disabled]):not([hidden]), input:not([disabled]):not([hidden]), select:not([disabled]):not([hidden]), [tabindex]:not([tabindex="-1"]):not([disabled])'
  )).filter((el) => el.offsetParent !== null || getComputedStyle(el).position === 'fixed');
}

function openSheetOverlay(sheetEl, scrimEl, onOpen) {
  haptic(10);
  if (!sheetEl || !scrimEl) return;
  if (document.activeElement && document.activeElement !== document.body && !sheetEl.contains(document.activeElement)) {
    lastFocusedBeforeSheet = document.activeElement;
  }
  setBackgroundInert(true);
  sheetEl.inert = false;
  sheetEl.style.transform = '';
  sheetEl.style.transition = '';
  scrimEl.classList.add('show');
  sheetEl.classList.add('open');
  if (onOpen) onOpen();
  if (typeof updateScrollLock === 'function') updateScrollLock();
  if (typeof scheduleSync === 'function') scheduleSync();
  requestAnimationFrame(() => {
    const title = sheetEl.querySelector('.sheet-title');
    const closeBtn = sheetEl.querySelector('.row-between .icon-btn');
    const target = closeBtn || title;
    if (target && typeof target.focus === 'function') {
      try { target.focus({ preventScroll: true }); } catch (_) {}
    }
  });
}

function closeSheetOverlay(sheetEl, scrimEl) {
  haptic(8);
  if (sheetEl) {
    sheetEl.classList.remove('open');
    sheetEl.style.transform = '';
    sheetEl.inert = true;
  }
  if (scrimEl) scrimEl.classList.remove('show');
  if (typeof anySheetOpen !== 'function' || !anySheetOpen()) {
    setBackgroundInert(false);
    const prev = lastFocusedBeforeSheet;
    lastFocusedBeforeSheet = null;
    if (prev && prev.isConnected && typeof prev.focus === 'function') {
      requestAnimationFrame(() => {
        try { prev.focus({ preventScroll: true }); } catch (_) {}
      });
    }
  }
  if (typeof updateScrollLock === 'function') updateScrollLock();
  if (typeof scheduleSync === 'function') scheduleSync();
}

function openThemeSheet() {
  openSheetOverlay($('theme-sheet'), $('theme-scrim'), () => {
    drawThemeUI(true);
    syncPicker(true);
  });
}

function closeThemeSheet() {
  closeSheetOverlay($('theme-sheet'), $('theme-scrim'));
}

function openStealthSheet() {
  openSheetOverlay($('stealth-sheet'), $('stealth-scrim'), () => {
    renderStealthSheet();
  });
}

function closeStealthSheet() {
  closeSheetOverlay($('stealth-sheet'), $('stealth-scrim'));
}

/* ── Bottom sheet: drag handle & sheet body swipe down ──────── */
function sheetScrimFollow(sheet, dy) {
  const sc = sheetPair(sheet).scrim;
  if (!sc) return;
  const p = Math.max(0, Math.min(1, 1 - dy / Math.max(1, sheet.offsetHeight)));
  sc.style.transition = 'none';
  sc.style.opacity = p;
}

function sheetScrimRelease(sheet) {
  const sc = sheetPair(sheet).scrim;
  if (!sc) return;
  sc.style.transition = sc.style.opacity = '';
}

function initSheetDrag(sheet) {
  if (!sheet) return;
  const zone = sheet.querySelector('.sheet-drag') || sheet;
  const closeFn = sheetPair(sheet).close;
  let y0 = null, dy = 0, dragged = false, pointerId = null;

  // Handle drags on the pill (.sheet-drag) support mouse, pen, and touch;
  // sheet body touch swipes are managed by initSheetSwipe with scroll interplay.
  zone.addEventListener('pointerdown', (e) => {
    const onHandle = !!e.target.closest('.sheet-drag');
    if (e.pointerType !== 'mouse' && !onHandle) return;
    if (e.target.closest('input, button:not(.sheet-drag), .wheel, .swatch-dot')) return;
    y0 = e.clientY;
    dy = 0;
    dragged = false;
    pointerId = e.pointerId;
    sheet.style.transition = 'none';
    try { zone.setPointerCapture(e.pointerId); } catch (_) {}
  });

  zone.addEventListener('pointermove', (e) => {
    if (y0 === null || e.pointerId !== pointerId) return;
    dy = Math.max(0, e.clientY - y0);
    if (dy > 4) dragged = true;
    sheet.style.transform = 'translateY(' + dy + 'px)';
    sheetScrimFollow(sheet, dy);
  });

  const end = (e) => {
    if (y0 === null || e.pointerId !== pointerId) return;
    y0 = null;
    pointerId = null;
    sheet.style.transition = '';
    sheetScrimRelease(sheet);
    if (dy > Math.min(120, sheet.offsetHeight * 0.25)) {
      requestAnimationFrame(() => closeFn());
    } else {
      sheet.style.transform = '';
    }
  };

  zone.addEventListener('pointerup', end);
  zone.addEventListener('pointercancel', end);
  zone.addEventListener('click', () => {
    if (dragged) {
      dragged = false;
      return;
    }
    if (zone.classList.contains('sheet-drag')) {
      closeFn();
    }
  });
}

function initSheetSwipe(sheet) {
  if (!sheet) return;
  const closeFn = sheetPair(sheet).close;
  let y0 = 0, lastY = 0, lastT = 0, v = 0, state = '';
  sheet.addEventListener('touchstart', (e) => {
    state = '';
    if (e.touches.length !== 1 || e.target.closest('.sheet-drag')) return;
    if (e.target.closest('.wheel, #wheel, input, select, button, .swatch-dot, .mode-item')) return;
    y0 = lastY = e.touches[0].clientY;
    lastT = e.timeStamp;
    v = 0;
    state = sheet.scrollTop <= 0 ? 'wait' : 'scroll';
  }, { passive: true });

  sheet.addEventListener('touchmove', (e) => {
    if (!state || state === 'scroll') return;
    const y = e.touches[0].clientY, dy = y - y0;
    if (state === 'wait') {
      if (dy < 0 || sheet.scrollTop > 0) { state = 'scroll'; return; }
      if (e.cancelable) e.preventDefault();
      if (dy < 8) return;
      state = 'drag';
      y0 = y;
      sheet.style.transition = 'none';
    }
    if (e.cancelable) e.preventDefault();
    if (e.timeStamp > lastT) {
      v = (y - lastY) / (e.timeStamp - lastT);
      lastY = y;
      lastT = e.timeStamp;
    }
    const curDy = Math.max(0, y - y0);
    sheet.style.transform = 'translateY(' + curDy + 'px)';
    sheetScrimFollow(sheet, curDy);
  }, { passive: false });

  const end = (e) => {
    if (state !== 'drag') { state = ''; return; }
    state = '';
    if (e.cancelable) e.preventDefault();
    const dy = Math.max(0, lastY - y0);
    sheet.style.transition = '';
    sheetScrimRelease(sheet);
    if (e.type === 'touchend' && (dy > Math.min(120, sheet.offsetHeight * 0.25) || (v > 0.5 && dy > 24))) {
      requestAnimationFrame(() => closeFn());
    } else {
      sheet.style.transform = '';
    }
  };

  sheet.addEventListener('touchend', end, { passive: false });
  sheet.addEventListener('touchcancel', end);
}

function isAnimationsDisabled() {
  try {
    return localStorage.getItem('teleweb_no_anim') === '1';
  } catch (_) {
    return false;
  }
}

function toggleDisableAnimations(disabled) {
  haptic(10);
  try {
    if (disabled) {
      localStorage.setItem('teleweb_no_anim', '1');
      document.documentElement.classList.add('no-anim');
    } else {
      localStorage.removeItem('teleweb_no_anim');
      document.documentElement.classList.remove('no-anim');
    }
  } catch (_) {}
}

function initTheme() {
  if (isAnimationsDisabled()) {
    document.documentElement.classList.add('no-anim');
    const sw = $('swDisableAnimations');
    if (sw) sw.checked = true;
  }
  ['theme-sheet', 'stealth-sheet'].forEach((id) => {
    const el = $(id);
    if (el) el.inert = true;
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab') return;
    const openSheet = document.querySelector('.sheet.open');
    if (!openSheet) return;
    const items = sheetFocusables(openSheet);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || !openSheet.contains(document.activeElement))) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (document.activeElement === last || !openSheet.contains(document.activeElement))) {
      e.preventDefault();
      first.focus();
    }
  });
  applyTheme(true);
  initWheel();
  initSheetDrag($('theme-sheet'));
  initSheetSwipe($('theme-sheet'));
  initSheetDrag($('stealth-sheet'));
  initSheetSwipe($('stealth-sheet'));
  if (!store.get('m3_seed') && hasBridge()) {
    setTimeout(() => { detectSystemMonet(false); }, 180);
  }
  if (window.matchMedia) {
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
      if (currentMode === 'auto') applyTheme();
    });
  }
}
