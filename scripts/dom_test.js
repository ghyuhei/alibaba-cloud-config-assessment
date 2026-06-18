#!/usr/bin/env node
// Real-DOM smoke test of the interactive HTML report. Loads the rendered report
// in jsdom, executes its embedded script, and asserts it renders with no runtime
// errors — on load AND after exercising the interactive controls. This catches
// runtime bugs that a static "node --check" / string-grep cannot.
//
// Exit: 0 = pass, 1 = fail, 2 = skip (jsdom not installed).
// Usage: node scripts/dom_test.js <report.html>

let JSDOM, VirtualConsole;
try {
  ({ JSDOM, VirtualConsole } = require("jsdom"));
} catch (e) {
  console.log("SKIP: jsdom not installed (npm install jsdom)");
  process.exit(2);
}

const fs = require("fs");
const file = process.argv[2];
if (!file) { console.error("usage: dom_test.js <report.html>"); process.exit(1); }

const html = fs.readFileSync(file, "utf8");
const errors = [];
const vc = new VirtualConsole();
vc.on("jsdomError", (e) => errors.push("jsdomError: " + ((e && e.message) || e)));

const dom = new JSDOM(html, {
  runScripts: "dangerously",
  virtualConsole: vc,
  pretendToBeVisual: true,
  url: "file:///report.html",
});
const win = dom.window;
const d = win.document;
const fails = [];
const ok = (name, cond) => { if (!cond) fails.push(name); };

const cardsAtLoad = d.querySelectorAll(".finding").length;
const tilesAtLoad = d.querySelectorAll(".tile").length;
ok("no JS error on load", errors.length === 0);
ok("finding cards rendered", cardsAtLoad > 0);
ok("severity tiles rendered", tilesAtLoad > 0);
ok("data island present", !!d.getElementById("report-data"));

// Exercise every interactive control; none may throw or log an error.
function clickById(id) { const el = d.getElementById(id); if (el) el.click(); }
try {
  clickById("quickAction");
  clickById("resetFilter");
  clickById("expandBtn");
  clickById("expandBtn");
  clickById("maskBtn");      // presentational mask on
  clickById("maskBtn");      // and off
  const chip = d.querySelector("#sevChips .chip");
  if (chip) chip.click();
  const pillar = d.getElementById("pillarSel");
  if (pillar && pillar.options.length > 1) { pillar.selectedIndex = 1; pillar.dispatchEvent(new win.Event("change")); }
  const search = d.getElementById("search");
  if (search) { search.value = "zzz-no-match-zzz"; search.dispatchEvent(new win.Event("input")); }
  // a status change must update counts without throwing
  const sel = d.querySelector('select[id^="sel-"]');
  if (sel) { sel.value = "対応済み"; sel.dispatchEvent(new win.Event("change")); }
} catch (e) {
  fails.push("interaction threw: " + (e && e.stack || e));
}
ok("no JS error after interactions", errors.length === 0);

if (fails.length) {
  console.error("DOM TEST FAILED:\n - " + fails.join("\n - "));
  if (errors.length) console.error("jsErrors: " + errors.join(" | "));
  process.exit(1);
}
console.log("DOM test PASS (cards=" + cardsAtLoad + ", tiles=" + tilesAtLoad +
            "; interactions clean)");
process.exit(0);
