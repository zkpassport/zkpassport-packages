// Makes a throwaway signer for tests and local builds: build/test-signer.p12 (passphrase "test") and its root certificate,
// build/test-signer-root.pem. The key is made here and never leaves the machine. Acrobat does not trust it.
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import forge from "node-forge";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
export const TEST_SIGNER = path.join(root, "build", "test-signer.p12");
export const TEST_SIGNER_PASSPHRASE = "test";

function certificate(subject, issuer, publicKey, signingKey, extensions, serial) {
  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = serial;
  cert.validity.notBefore = new Date(Date.now() - 86400000);
  cert.validity.notAfter = new Date(Date.now() + 3650 * 86400000);
  cert.setSubject(subject);
  cert.setIssuer(issuer);
  cert.setExtensions(extensions);
  cert.sign(signingKey, forge.md.sha256.create());
  return cert;
}

export function ensureTestSigner() {
  if (fs.existsSync(TEST_SIGNER)) return TEST_SIGNER;
  const name = (cn) => [{ name: "commonName", value: cn }, { name: "organizationName", value: "zkPassport TEST" }];
  const ca = forge.pki.rsa.generateKeyPair(2048), leaf = forge.pki.rsa.generateKeyPair(2048);
  const rootName = name("zkPassport TEST Root (not for production)");
  const rootCert = certificate(rootName, rootName, ca.publicKey, ca.privateKey,
    [{ name: "basicConstraints", cA: true, critical: true }, { name: "keyUsage", keyCertSign: true, cRLSign: true, critical: true }], "01");
  const leafCert = certificate(name("zkPassport Verified Document (TEST)"), rootName, leaf.publicKey, ca.privateKey,
    [{ name: "basicConstraints", cA: false }, { name: "keyUsage", digitalSignature: true, nonRepudiation: true, critical: true }], "02");
  const p12 = forge.pkcs12.toPkcs12Asn1(leaf.privateKey, [leafCert, rootCert], TEST_SIGNER_PASSPHRASE, { algorithm: "3des" });
  fs.mkdirSync(path.dirname(TEST_SIGNER), { recursive: true });
  fs.writeFileSync(TEST_SIGNER, Buffer.from(forge.asn1.toDer(p12).getBytes(), "binary"));
  fs.writeFileSync(path.join(root, "build", "test-signer-root.pem"), forge.pki.certificateToPem(rootCert));
  return TEST_SIGNER;
}
