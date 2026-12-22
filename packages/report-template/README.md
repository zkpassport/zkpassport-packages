# @zkpassport/report-template

The PDF report that verifies itself. A report carries a ZKPassport outer EVM proof and its own verifier as
document JavaScript. It has two steps in Adobe Acrobat or Acrobat Reader, both on the reader's computer and offline:

1. **Verify checks** checks the proof and compares every value printed in the report with what the proof says.
2. **Verify user** asks for the holder's name, date of birth and document number, decrypts the holder's details with
   them, verifies the report again and shows the details in the User verification section until the PDF is saved,
   printed or closed, or for two minutes.

This package builds the certified template, and fills it: `createReport` in `fill/`.

## How it fits together

1. **Template.** `scripts/make-template.mjs` builds two A4 pages from the design
   (`scripts/make-design-spec.mjs`): static artwork, empty form fields, the verifier and the buttons.
2. **Certification.** `scripts/certify.mjs` signs it with an Acrobat certification signature that allows
   one later change: filling in form fields. The signature covers the verifier and the page.
3. **Fill.** `createReport` writes the proof and the printed values into the form fields, in the holder's
   browser, as an incremental update. The certification stays valid.
4. **Verify.** The verifier (`src/`) checks the proof against the verification keys and registry roots it
   carries, checks each commitment and device attestation, and compares the printed values.

A result can be relied on only in Acrobat, and only if Acrobat shows the PDF as certified by ZKPassport.
Results are never stored: the page goes back to "Not checked" each time the PDF opens.

## The template set

`scripts/export-template-set.mjs` writes three files that belong together:

| File | What it is |
| --- | --- |
| `report-template.pdf` | The certified template |
| `report-template.json` | Where its form fields and row boxes are, so the fill does not parse the PDF |
| `verifier.mjs` | The verifier as a module; the fill derives the printed values with it |

The verifier pins the registry roots and verification keys of the day it was built. A proof made against a
newer root, circuit version or document type is refused until the set is rebuilt and certified again.

```sh
node scripts/release.mjs ../verify-popup/public/report   # roots, keys, build, certify, export
```

- `ZKPV_RELEASE=1` leaves out the test roots, the test attestations and the Sepolia registries.
- `REPORT_SIGNER_P12` and `REPORT_SIGNER_PASSPHRASE` name the signing certificate. The default is the
  throwaway signer that `scripts/test-signer.mjs` makes on the machine, which Acrobat does not trust.
- `node scripts/extract-vks.mjs <circuits checkout> [revision]` rebuilds the verification keys in
  `fixtures/zkpassport/vks` from the published Solidity verifiers, after a circuits release.

## What the verifier accepts

- The 30 outer EVM circuits: chip documents (`outer_evm_count_4..13`), Aadhaar and IDs read by camera.
- A face match, or a camera-read ID, only with a device attestation rooted in Apple's or Google's key, from
  the ZKPassport app, in the production environment.
- Roots of the certificate, circuit and sanctions registries under each registry's own validity rule.

The page lists what the proof itself states, one row per statement, with the holder's details, the data the
proof is bound to, every public value and every commitment.

## Source rules

Everything in `src/` is plain ES5 with typed arrays and no dependencies: Acrobat runs a JavaScript engine
from 2013, with no BigInt and no WebAssembly. `node scripts/check-es5.mjs` enforces it. See
[docs/SPEC.md](docs/SPEC.md) for the module contracts and [docs/AUDIT-2026-12-21.md](docs/AUDIT-2026-12-21.md)
for the audit of the proof verification.

## Test

```sh
bun run test
```

Builds and certifies the template, fills it with test proofs, and runs the verifier against
them in a simulated Acrobat. Set `PYHANKO_PYTHON` to a Python with pyhanko to also have an independent
validator confirm the certification after filling and reject each forgery (`scripts/python`).

## Limits

- The test signer is not trusted by Acrobat. Production needs a document-signing certificate on Adobe's
  trust list, and a scheduled job that runs the release script.
- Disclosure commitments are unsalted, so a guessed identity can be confirmed against a report even when
  its holder details are encrypted. See [docs/salted-commitment-proposal.md](docs/salted-commitment-proposal.md).
- The attestation revocation registry is not deployed yet, so an Android attestation passes only with an
  empty revocation root.
- Checked in a simulated Acrobat and with pyhanko. Real Acrobat on Windows and Mac needs a manual pass
  after each change to the verifier or the page.
