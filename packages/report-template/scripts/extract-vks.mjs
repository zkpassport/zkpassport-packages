// Rebuilds the verification keys of zkPassport's outer EVM circuits from their published Solidity verifiers, into
// fixtures/zkpassport/vks/<Contract>.vk, in bb's binary layout: log2 of the circuit size, the number of public inputs
// (with the 8 pairing limbs) and the public input offset as 32-byte words, then 28 G1 points (x, y). Each key is checked
// against the VK_HASH constant of its verifier (keccak256 of the key, mod r).
// Usage: node scripts/extract-vks.mjs <circuits checkout> [git revision]
import { execFileSync } from "child_process";
import fs from "fs";
import path from "path";
import { keccak_256 } from "@noble/hashes/sha3.js";

const root = path.join(path.dirname(new URL(import.meta.url).pathname), "..");
const [circuits, rev = "HEAD"] = process.argv.slice(2);
if (!circuits) throw new Error("usage: node scripts/extract-vks.mjs <circuits checkout> [git revision]");
const DIR = "src/solidity/src/ultra-honk-verifiers";
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const ORDER = ["SIGMA_1", "SIGMA_2", "SIGMA_3", "SIGMA_4", "ID_1", "ID_2", "ID_3", "ID_4", "LAGRANGE_FIRST", "LAGRANGE_LAST", "Q_LOOKUP",
  "TABLE_1", "TABLE_2", "TABLE_3", "TABLE_4", "Q_M", "Q_R", "Q_O", "Q_C", "Q_L", "Q_4", "Q_ARITH", "Q_DELTA_RANGE", "Q_ELLIPTIC", "Q_MEMORY",
  "Q_NNF", "Q_POSEIDON_2_EXTERNAL", "Q_POSEIDON_2_INTERNAL"];
const git = (...args) => execFileSync("git", ["-C", circuits, ...args], { encoding: "utf8", maxBuffer: 1 << 28 });
const word = (n) => Buffer.from(BigInt(n).toString(16).padStart(64, "0"), "hex");

const out = path.join(root, "fixtures", "zkpassport", "vks");
let count = 0;
for (const file of git("ls-tree", "--name-only", rev, DIR + "/").trim().split("\n")) {
  const name = path.basename(file, ".sol");
  const sol = git("show", rev + ":" + file);
  const constant = (key) => { const m = new RegExp("constant " + key + " = (\\w+);").exec(sol); if (!m) throw new Error(name + ": no " + key); return m[1]; };
  const points = {};
  for (const m of sol.matchAll(/mstore\((\w+)_([XY])_LOC, (0x[0-9a-f]{64})\)/g)) (points[m[1]] ||= {})[m[2]] = m[3];
  const vk = Buffer.concat([word(constant("LOG_N")), word(constant("NUMBER_PUBLIC_INPUTS")), word(constant("PUBLIC_INPUTS_OFFSET")),
    ...ORDER.flatMap((p) => { if (!points[p]) throw new Error(name + ": no point " + p); return [word(points[p].X), word(points[p].Y)]; })]);
  const hash = BigInt("0x" + Buffer.from(keccak_256(vk)).toString("hex")) % R;
  if (hash !== BigInt(constant("VK_HASH"))) throw new Error(name + ": the rebuilt key does not hash to the verifier's VK_HASH");
  fs.writeFileSync(path.join(out, name + ".vk"), vk);
  count++;
}
console.log("wrote " + count + " verification keys to fixtures/zkpassport/vks, each matching its verifier's VK_HASH");
