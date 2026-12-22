// Fails when a source file uses syntax or built-ins that Acrobat's SpiderMonkey 24 engine may not have.
import fs from "fs";
import path from "path";
import * as acorn from "acorn";
const root = path.join(path.dirname(new URL(import.meta.url).pathname), "..");
const targets = process.argv.slice(2).length ? process.argv.slice(2) : fs.readdirSync(path.join(root, "src")).filter((f) => f.endsWith(".js")).map((f) => path.join(root, "src", f));
const banned = [/\bBigInt\b/, /\b\d+n\b/, /Math\.trunc/, /Math\.sign\b/, /Math\.clz32/, /Array\.from/, /Object\.assign/, /Number\.isInteger/, /TextEncoder|TextDecoder/, /\.padStart|\.padEnd/, /\.includes\(/, /\.fill\(/, /\.slice\(/, /\bnew (Map|Set|WeakMap|Promise|Proxy)\b/, /\bSymbol\b/, /\.find\(|\.findIndex\(/, /\.startsWith|\.endsWith|\.repeat\(/, /Uint8Array\.from|Uint8Array\.of/];
let failed = false;
for (const file of targets) {
  const src = fs.readFileSync(file, "utf8");
  try { acorn.parse(src, { ecmaVersion: 5, sourceType: "script" }); }
  catch (e) { console.error(path.relative(root, file) + ": not ES5: " + e.message); failed = true; }
  const lines = src.split("\n");
  lines.forEach((line, i) => {
    const code = line.replace(/\/\/.*$/, "").replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, '""');
    for (const re of banned) if (re.test(code)) { console.error(path.relative(root, file) + ":" + (i + 1) + ": uses " + re + " (not safe on SpiderMonkey 24; .slice is banned because TypedArray.prototype.slice is missing, use .subarray or a loop; Array slice via Array.prototype.slice.call is fine)"); failed = true; }
  });
}
if (failed) process.exit(1);
console.log("ES5 check passed for " + targets.length + " file(s)");
