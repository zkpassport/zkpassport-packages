// Loads src/*.js (or the built dist file) into a fresh VM context and returns the ZKPV namespace.
import fs from "fs";
import path from "path";
import vm from "vm";
const root = path.join(path.dirname(new URL(import.meta.url).pathname), "..");
export function loadZKPV({ only, extraGlobals } = {}) {
  const ctx = vm.createContext(Object.assign({ console }, extraGlobals || {}));
  const files = fs.readdirSync(path.join(root, "src")).filter((f) => /^\d\d-.*\.js$/.test(f)).sort()
    .filter((f) => !only || only.some((o) => f.startsWith(o)));
  for (const f of files) vm.runInContext(fs.readFileSync(path.join(root, "src", f), "utf8"), ctx, { filename: f });
  return { ZKPV: vm.runInContext("ZKPV", ctx), ctx };
}
export const fixtures = (name) => fs.readFileSync(path.join(root, "fixtures", name));
export { root };
