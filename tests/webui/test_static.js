"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const root = path.resolve(__dirname, "..", "..");
const webroot = path.join(root, "webroot");
const indexPath = path.join(webroot, "index.html");
const html = fs.readFileSync(indexPath, "utf8");

assert(!html.includes("\r"), "webroot/index.html must use LF line endings");
assert(!/<script(?:\s+[^>]*)?>[\s\S]+?<\/script>/i.test(html.replace(/<script\s+src="[^"]+"><\/script>/gi, "")),
  "webroot/index.html must not contain inline <script> code");
assert(!/<style(?:\s+[^>]*)?>[\s\S]+?<\/style>/i.test(html.replace(/<style\s+id="theme-vars"><\/style>/gi, "")),
  "webroot/index.html must not contain inline <style> rules");

const cssMatches = [...html.matchAll(/<link\s+rel="stylesheet"\s+href="([^"]+)"/g)].map(m => m[1]);
const jsMatches = [...html.matchAll(/<script\s+src="([^"]+)"\s*><\/script>/g)].map(m => m[1]);

assert(cssMatches.length >= 2, "expected css/base.css and css/app.css links");
assert(jsMatches.length >= 2 && jsMatches[jsMatches.length - 1] === "js/init.js",
  "expected ordered js/*.js scripts ending with js/init.js");

const cssOnDisk = fs.readdirSync(path.join(webroot, "css")).filter(f => f.endsWith(".css")).map(f => "css/" + f).sort();
const jsOnDisk = fs.readdirSync(path.join(webroot, "js")).filter(f => f.endsWith(".js")).map(f => "js/" + f).sort();

assert.deepStrictEqual([...cssMatches].sort(), cssOnDisk, "css files on disk must match index.html links");
assert.deepStrictEqual([...jsMatches].sort(), jsOnDisk, "js files on disk must match index.html scripts");

for (const rel of [...cssMatches, ...jsMatches]) {
  const full = path.join(webroot, rel);
  const text = fs.readFileSync(full, "utf8");
  assert(!text.includes("\r"), `${rel} must use LF line endings`);
  assert(text.trim().length > 0, `${rel} must not be empty`);
}

// Validate individual script syntax AND combined script bundle compatibility (catches top-level redeclarations).
let combined = "";
for (const rel of jsMatches) {
  const full = path.join(webroot, rel);
  const code = fs.readFileSync(full, "utf8");
  new vm.Script(code, { filename: rel });
  combined += `\n// === ${rel} ===\n${code}\n`;
}
new vm.Script(combined, { filename: "webroot/combined-bundle.js" });

// Validate SVG <use href="#..."> references resolve to <symbol id="...">.
const symbols = new Set([...html.matchAll(/<symbol\s+id="([^"]+)"/g)].map(m => m[1]));
for (const m of html.matchAll(/<use\s+(?:xlink:)?href="#([^"]+)"/g)) {
  assert(symbols.has(m[1]), `missing SVG symbol #${m[1]} referenced by <use>`);
}

// Validate static $("...") lookups in JS target existing IDs in index.html (except runtime/dynamic dc-card IDs).
const htmlIds = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]));
for (const rel of jsMatches) {
  const code = fs.readFileSync(path.join(webroot, rel), "utf8");
  for (const m of code.matchAll(/\$\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)/g)) {
    const id = m[1];
    assert(htmlIds.has(id), `${rel}: static lookup $("${id}") does not match any element id in index.html`);
  }
}

// Validate inline event handlers compile cleanly and reference declared functions or $.
const fnNames = new Set([...combined.matchAll(/(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(/g)].map(m => m[1]));
fnNames.add("$");
for (const m of html.matchAll(/\son(?:click|change|input|keydown)="([^"]+)"/g)) {
  const expr = m[1];
  new vm.Script(expr, { filename: "index.html:inline-handler" });
  const callMatch = /^(?:if\s*\([^)]*\)\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(expr.trim());
  if (callMatch) {
    assert(fnNames.has(callMatch[1]), `inline handler calls unknown function ${callMatch[1]}() in "${expr}"`);
  }
}

// Design & a11y invariants (M3 & M3 Expressive compliance).
const baseCss = fs.readFileSync(path.join(webroot, "css/base.css"), "utf8");
const appCss = fs.readFileSync(path.join(webroot, "css/app.css"), "utf8");
const combinedCss = baseCss + "\n" + appCss;

assert(/html,\s*body[\s\S]*?font-size:\s*(?:1[5-9]|[2-9]\d)px/.test(baseCss), "html, body root font-size must be >= 15px");
assert(!/\*\s*,\s*\*::before\s*,\s*\*::after\s*\{[^}]*margin\s*:\s*0/.test(baseCss), "avoid global * { margin:0; padding:0 } reset");
assert(!/class="sheet-drag"[^>]*onclick=/.test(html), ".sheet-drag must not bind duplicate onclick alongside pointerdown handler");
assert(!/\sstyle="/i.test(html), "webroot/index.html must avoid inline style attributes");
assert(combinedCss.includes(".slider:focus-visible") && combinedCss.includes(".hex:focus-visible"), "custom toggle/hex focus-visible ring must be defined in CSS");
assert(baseCss.includes("visibility: hidden") && baseCss.includes("visibility: visible"), "closed .sheet must hide visibility from tab/AT focus");
assert(baseCss.includes("@media (min-width: 600px)") && baseCss.includes("--navrail-width"), "adaptive Navigation Rail media rule (>= 600px) missing");
assert(combinedCss.includes(".m3e-progress") && combinedCss.includes("--ease-effects"), "M3E progress bar and effects motion token required");

for (const sym of ["i-status-fill", "i-tune-fill", "i-logs-fill"]) {
  assert(symbols.has(sym), `missing filled nav icon symbol #${sym}`);
}
for (const fieldId of ["inputCustomDomain", "inputCustomWorker", "inputDCOverrides", "selectPoolSize", "selectTLSEvasion"]) {
  assert(new RegExp(`<label\\s+[^>]*for="${fieldId}"`).test(html), `missing persistent <label for="${fieldId}">`);
}
for (const rel of jsMatches) {
  const src = fs.readFileSync(path.join(webroot, rel), "utf8");
  const lower = src.toLowerCase();
  for (const hex of ["#4caf50", "#ff9800", "#f44336"]) {
    assert(!lower.includes(hex), `${rel} must use semantic CSS status tokens instead of hardcoded ${hex}`);
  }
  assert(!/color\s*:\s*var\(--md-sys-color-outline\)/i.test(src), `${rel} must not use --md-sys-color-outline for text color`);
}
assert(!/color\s*:\s*var\(--md-sys-color-outline\)/i.test(html + "\n" + combinedCss), "markup/CSS must not use --md-sys-color-outline for text color");

console.log(`OK: verified ${cssMatches.length} CSS files, ${jsMatches.length} JS modules, ${symbols.size} SVG symbols, ${htmlIds.size} DOM ids.`);
