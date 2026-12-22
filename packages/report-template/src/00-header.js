/* zkPassport proof verifier for Adobe Acrobat, embedded in a PDF as document-level JavaScript.
 * Verifies an UltraHonk ZK proof (keccak transcript) locally. ES5 only: Acrobat DC runs SpiderMonkey 24. */
var ZKPV = (typeof ZKPV !== "undefined" && ZKPV) ? ZKPV : {};
ZKPV.VERSION = "0.9.0";
