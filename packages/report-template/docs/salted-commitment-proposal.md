# Proposal for zkPassport: salted disclosure commitments

## Problem

The disclosure circuits commit to the disclosed values without a salt. For the DISCLOSE record, `calculate_param_commitment_sha2` in `src/noir/lib/disclose/src/lib.nr` (circuits@ca9d356) is:

```
commitment = sha256(type | u16 length = 180 | disclose_mask[90] | disclosed_bytes[90]) truncated to 31 bytes
```

The commitment is a public input of every outer proof. Anyone who holds a proof and can guess the disclosed values (name, date of birth, passport number) can test the guess with one SHA-256. This makes it impossible to keep a KYC record private once the proof is stored, even if the disclosed values themselves are encrypted: the commitment confirms a guessed identity, and it bypasses any slow key derivation that protects the encrypted copy.

## Change

Add a 32-byte random salt to the DISCLOSE record, made on the phone and kept with the committed inputs:

```
record     = type | u16 length = 212 | salt[32] | disclose_mask[90] | disclosed_bytes[90]
commitment = sha256(record) truncated to 31 bytes
```

- Circuit: `calculate_param_commitment_sha2(salt, disclose_mask, disclosed_bytes)` hashes the salt before the mask. The salt is a private input of the disclose circuit.
- Solidity: `SubVerifier._verifyCommittedInputs` already hashes each record as given (`sha256(committedInputs[offset : offset + length + 3]) >> 8`), so it needs no change. `CommittedInputLen.DISCLOSE_BYTES` becomes 212, and `InputsExtractor.getDiscloseProofInputs` reads the mask and bytes 32 bytes later.
- SDK and utils: generate the salt with a secure random source, add it to the committed inputs, and skip it when decoding.
- The same change applies to the other disclosure records (age, dates, country lists, sanctions) when their values are sensitive.

## Use in the PDF report

The SDK seals the salted record for the bank (`scripts/seal.mjs` in this repo): AES-256-GCM under a key derived with scrypt from the holder's name, date of birth and passport number plus the bank's website and application ID. The salt stays inside the sealed record and is never written to the PDF in clear. Whoever has the holder's details opens the record and checks it against the commitment in the proof; everyone else can only test guesses through the slow key derivation.
