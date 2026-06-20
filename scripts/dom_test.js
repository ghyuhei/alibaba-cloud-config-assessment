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
  beforeParse(win) {
    win.URL.createObjectURL = () => "blob:dom-test";
    win.URL.revokeObjectURL = () => {};
    win.HTMLAnchorElement.prototype.click = function () {};
    win.confirm = () => true;
    win.alert = () => {};
  },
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
  const sel = d.querySelector('select[id^="sel-"]');
  const owner = d.querySelector('input[id^="own-"]');
  const comment = d.querySelector('textarea[id^="cmt-"]');
  if (sel) { sel.value = "対応済み"; sel.dispatchEvent(new win.Event("change")); }
  if (owner) {
    owner.value = "owner 1234567890123456";
    owner.dispatchEvent(new win.Event("input"));
  }
  if (comment) {
    comment.value = "contact a.b@example.com from 47.88.1.1";
    comment.dispatchEvent(new win.Event("input"));
  }

  clickById("quickAction");
  clickById("resetFilter");
  clickById("expandBtn");
  clickById("expandBtn");
  clickById("maskBtn");      // presentational mask on

  ok("masked title hides account UID", !d.title.includes("1234567890123456"));
  ok("masked metadata hides account UID", !d.getElementById("hMeta").textContent.includes("1234567890123456"));
  ok("masked account tags hide UIDs",
     Array.from(d.querySelectorAll(".tag.account")).every((el) =>
       !/1234567890123456|2233445566778899/.test(el.textContent)));
  ok("masked account options hide UIDs",
     Array.from(d.querySelectorAll("#accountSel option")).every((el) =>
       !/1234567890123456|2233445566778899/.test(el.textContent)));
  const maskedOwner = d.querySelector('input[id^="own-"]');
  const maskedComment = d.querySelector('textarea[id^="cmt-"]');
  ok("masked review owner hidden and read-only",
     maskedOwner && maskedOwner.readOnly && !maskedOwner.value.includes("1234567890123456"));
  ok("masked review comment hidden and read-only",
     maskedComment && maskedComment.readOnly &&
       !maskedComment.value.includes("47.88.1.1") &&
       !maskedComment.value.includes("a.b@example.com"));
  ok("link copy disabled while masked",
     Array.from(d.querySelectorAll(".factions button")).some((el) =>
       el.textContent === "リンクをコピー" && el.disabled));

  clickById("maskBtn");      // and off
  const clearOwner = d.querySelector('input[id^="own-"]');
  const clearComment = d.querySelector('textarea[id^="cmt-"]');
  ok("unmask restores review state",
     clearOwner && !clearOwner.readOnly && clearOwner.value.includes("1234567890123456") &&
       clearComment && !clearComment.readOnly && clearComment.value.includes("47.88.1.1"));

  clickById("exportHtml");
  const baked = JSON.parse(d.getElementById("initial-review-state").textContent);
  const firstId = Object.keys(baked)[0];
  ok("annotated export bakes review status",
     firstId && baked[firstId].status === "対応済み");

  const reloaded = new JSDOM("<!DOCTYPE html>\n" + d.documentElement.outerHTML, {
    runScripts: "dangerously",
    pretendToBeVisual: true,
    url: "file:///report-reloaded.html",
    beforeParse(reloadWin) {
      reloadWin.URL.createObjectURL = () => "blob:dom-test-reload";
      reloadWin.URL.revokeObjectURL = () => {};
      reloadWin.HTMLAnchorElement.prototype.click = function () {};
      reloadWin.confirm = () => true;
      reloadWin.alert = () => {};
    },
  });
  const reloadedSelect = reloaded.window.document.querySelector('select[id^="sel-"]');
  ok("annotated HTML reload restores baked review state",
     reloadedSelect && reloadedSelect.value === "対応済み");
  reloaded.window.close();

  const chip = d.querySelector("#sevChips .chip");
  if (chip) chip.click();
  const pillar = d.getElementById("pillarSel");
  if (pillar && pillar.options.length > 1) { pillar.selectedIndex = 1; pillar.dispatchEvent(new win.Event("change")); }
  const search = d.getElementById("search");
  if (search) { search.value = "zzz-no-match-zzz"; search.dispatchEvent(new win.Event("input")); }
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
