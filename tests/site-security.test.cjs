const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const script = fs.readFileSync("site.js", "utf8");
const html = fs.readFileSync("index.html", "utf8");
const fallback = "https://github.com/erlix-co/erlix-scanner-releases/releases/latest";
const good = "https://github.com/erlix-co/erlix-scanner-releases/releases/download/v1.1.3/ErlixScanner-1.1.3.apk";
const manifest = {tag_name:"v1.1.3",draft:false,prerelease:false,assets:[{name:"ErlixScanner-1.1.3.apk",browser_download_url:good,size:109619354}]};
test("strict CSP does not allow inline scripts or styles",()=>{
  assert.match(html,/default-src 'none'/);
  assert.match(html,/script-src 'self'; style-src 'self';/);
  assert.doesNotMatch(html,/unsafe-inline|unsafe-eval|<style\b|\sstyle=|<script(?![^>]*src=)/i);
  assert.match(html,/name="referrer" content="no-referrer"/);
});
test("installation and privacy notice distinguish encrypted backups from exports",()=>{
  assert.match(html,/Google Play Protect/);
  assert.match(html,/SHA-256/);
  assert.match(html,/1\.1\.4/);
  assert.match(html,/ZIP/);
  assert.match(html,/ללא הצפנה נפרדת/);
  assert.match(html,/מסמכים חדשים ומסמכים המשוחזרים מגיבוי מוצפנים במכשיר/);
  assert.match(html,/ללא המרה אוטומטית/);
});
for (const [name,data,expected] of [
  ["valid",manifest,good],
  ["unexpected URL",{...manifest,assets:[{...manifest.assets[0],browser_download_url:"https://example.invalid/evil.apk"}]},fallback],
  ["oversized",{...manifest,assets:[{...manifest.assets[0],size:200000000}]},fallback],
  ["draft",{...manifest,draft:true},fallback],
  ["prerelease",{...manifest,prerelease:true},fallback],
  ["malformed",{...manifest,assets:null},fallback],
]) test(name,async()=>{
  const elements={download:{href:fallback},"release-info":{},"share":{addEventListener(){}}};
  vm.runInNewContext(script,{document:{getElementById:id=>elements[id]},fetch:async()=>({ok:true,json:async()=>data})});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(elements.download.href,expected);
});
