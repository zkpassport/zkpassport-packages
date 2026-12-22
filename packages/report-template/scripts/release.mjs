// Builds a template set from scratch: reads the registry roots from the chain, builds the verifier and the template,
// certifies it and writes the three files the SDK loads (report-template.pdf, report-template.json, verifier.mjs).
// A set is only good while its pinned roots are current, so this runs on a schedule and whenever the verifier changes.
// Usage: node scripts/release.mjs <out dir>
//   ZKPV_RELEASE=1                              leave out the test roots, test attestations and the Sepolia registries
//   REPORT_SIGNER_P12, REPORT_SIGNER_PASSPHRASE the signing certificate (default: the throwaway test signer)
//   ETH_RPC_URL                                 an Ethereum mainnet RPC to read the roots from
import { execFileSync } from "child_process";
import path from "path";
import { fileURLToPath } from "url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = process.argv[2];
if (!out) throw new Error("usage: node scripts/release.mjs <out dir>");
const run = (script, ...args) => execFileSync("node", [path.join(root, "scripts", script), ...args], { stdio: "inherit", cwd: root });

run("fetch-roots.mjs");
if (!process.env.ZKPV_RELEASE) run("fetch-roots.mjs", "11155111", "--test");
run("gen-vks.mjs");
run("build.js");
run("make-design-spec.mjs");
run("make-template.mjs");
run("certify.mjs", "build/report-template.pdf", "build/report-template-certified.pdf");
run("export-template-set.mjs", path.resolve(out));
