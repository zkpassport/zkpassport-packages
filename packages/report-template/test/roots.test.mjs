// Registry roots pinned in the build (src/55-roots.js) and the rule that accepts them.
import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV } from "./load.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "10", "20", "30", "40", "55", "60"] });
const valid = ZKPV.bundleUtil.rootValid;

test("the build pins certificate, circuit and sanctions roots from the registry", () => {
  for (const name of ["certificate", "circuit", "sanctions"]) {
    const reg = ZKPV.ROOTS.registries[name];
    assert.equal(reg.mode, "VALID_WITHIN_WINDOW");
    assert.ok(reg.roots.length > 0);
    for (const r of reg.roots) assert.match(r.root, /^0x[0-9a-f]{64}$/);
  }
});

test("the window rule: latest root valid, older roots only within the window, revoked and unknown roots never", () => {
  const saved = ZKPV.ROOTS;
  const H = (n) => "0x" + n.toString(16).padStart(64, "0");
  ZKPV.ROOTS = { registries: { certificate: { mode: "VALID_WITHIN_WINDOW", windowSecs: 100, roots: [
    { root: H(1), validFrom: 1000, validTo: 1999, revoked: false },
    { root: H(2), validFrom: 2000, validTo: 2999, revoked: true },
    { root: H(3), validFrom: 3000, validTo: 0, revoked: false },
  ] } } };
  try {
    assert.equal(valid("certificate", H(1), 1500), true);
    assert.equal(valid("certificate", H(1), 2099), true);
    assert.equal(valid("certificate", H(1), 2100), false);
    assert.equal(valid("certificate", H(1), 999), false);
    assert.equal(valid("certificate", H(2), 2500), false);
    assert.equal(valid("certificate", H(3), 1), true);
    assert.equal(valid("certificate", H(4), 3500), false);
    assert.equal(valid("circuit", H(3), 3500), false);
  } finally { ZKPV.ROOTS = saved; }
});
