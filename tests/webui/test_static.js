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

// Design & a11y invariants from Step 5 remediation.
const baseCss = fs.readFileSync(path.join(webroot, "css/base.css"), "utf8");
const appCss = fs.readFileSync(path.join(webroot, "css/app.css"), "utf8");
assert(/html,\s*body[\s\S]*?font-size:\s*(?:1[5-9]|[2-9]\d)px/.test(baseCss), "html, body root font-size must be >= 15px");
assert(!/class="sheet-drag"[^>]*onclick=/.test(html), ".sheet-drag must not bind duplicate onclick alongside pointerdown handler");
assert(/\.slider\s*:?[\s\S]*?:focus-visible|\.hex:focus-visible/.test(appCss), "custom toggle/hex focus-visible ring must be defined in app.css");
for (const file of jsMatches) {
  const rel = file[1];
  const src = fs.readFileSync(path.join(webroot, rel), "utf8");
  for (const hex of ["#4caf50", "#ff9800", "#f44336"]) {
    assert(!src.toLowerCase().includes(hex), `${rel} must use semantic CSS status tokens instead of hardcoded ${hex}`);
  }
}

console.log(`OK: verified ${cssMatches.length} CSS files, ${jsMatches.length} JS modules, ${symbols.size} SVG symbols, ${htmlIds.size} DOM ids.`);
