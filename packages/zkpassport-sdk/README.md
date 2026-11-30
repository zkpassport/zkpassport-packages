# ZKPassport SDK

Privacy-preserving identity verification using passports and ID cards.

An integration has two parts: your page asks the user for a proof, and your server verifies it. For the first part, use the **Verify with ZKPassport** button from [`@zkpassport/ui`](https://www.npmjs.com/package/@zkpassport/ui). This package verifies the proofs on your server, and is also what you use to build your own UI when the button does not fit.

Full documentation: [docs.zkpassport.id](https://docs.zkpassport.id).

## Installation

```
npm install @zkpassport/sdk @zkpassport/ui
```

## Requesting a proof

Add the button to your page. It opens ZKPassport's hosted verification page in a popup and hands the proofs back to `onSuccess`:

```tsx
import { VerifyWithZKPassport } from "@zkpassport/ui/react-button"
import { EU_COUNTRIES } from "@zkpassport/sdk"

<VerifyWithZKPassport
  purpose="Prove you are an adult from the EU but not from Scandinavia"
  // Optional: ties the user's unique identifier to a use case;
  // by default it is tied to your domain only
  service={{ scope: "eu-adult-not-scandinavia" }}
  // Disclose the first name, prove 18+, prove EU nationality but not Scandinavian
  // (Norway is already excluded: it is not in the EU)
  query={{
    firstname: { disclose: true },
    age: { min: 18 },
    nationality: { included: EU_COUNTRIES, excluded: ["Sweden", "Denmark"] },
  }}
  onSuccess={async ({ proofs, result }) => {
    // The proofs are NOT verified at this point. A result checked in the browser
    // can be tampered with, so send the proofs and the result to your backend
    // and verify them there (see "Verifying the proofs" below)
    const res = await fetch("/api/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proofs, result }),
    })
    // Returning false shows the button's error state instead of success
    return (await res.json()).registered === true
  }}
/>
```

Without React, `VerifyWithZKPassport.render("#element", options)` from `@zkpassport/ui/button` takes the same options, and a script-tag build is available from `https://cdn.zkpassport.id/ui/v1.js`. See the [`@zkpassport/ui` README](https://www.npmjs.com/package/@zkpassport/ui).

## Verifying the proofs

On your backend, recreate the original query so a tampered request cannot pass, then verify the proofs you received. Create the `ZKPassport` instance with the domain of the page the button runs on:

```ts
import { ZKPassport, EU_COUNTRIES } from "@zkpassport/sdk"

// Replace with your domain
const zkPassport = new ZKPassport("demo.zkpassport.id")

const { query } = zkPassport
  .createQuery()
  .disclose("firstname")
  .gte("age", 18)
  .in("nationality", EU_COUNTRIES)
  .out("nationality", ["Sweden", "Denmark"])
  .done()

const { verified, uniqueIdentifier } = await zkPassport.verify({
  proofs,
  originalQuery: query,
  queryResult: result,
  scope: "eu-adult-not-scandinavia",
})
if (!verified) return { registered: false }

console.log("firstname", result.firstname.disclose.result)
console.log("age over 18", result.age.gte.result)
console.log("nationality in EU", result.nationality.in.result)
console.log("nationality not from Scandinavia", result.nationality.out.result)
// You can also retrieve what were the values originally requested
console.log("age over", result.age.gte.expected)

// The unique identifier stays the same for the same ID, domain and scope,
// so it can act as the account key: store it in your DB with a uniqueness
// constraint, and a duplicate means this person already has an account
await db.users.insert({ zkpassportId: uniqueIdentifier })
return { registered: true }
```

`verify()` checks the proofs locally and defers to the ZKPassport verifier API when the local result is not verified. Set `verifierMode` to `"local"` or `"api"` to force one.

Local verification reads the registry roots on-chain. To use your own Ethereum RPC for those reads instead of the built-in endpoint, pass `config.rpcUrl` to `verify()`, or to `request()` so it is used when verifying the proofs that request receives. The URL must serve the chain the query binds to: Sepolia in dev mode and Ethereum otherwise when unbound.

```typescript
const { verified } = await zkPassport.verify({
  proofs,
  originalQuery: query,
  queryResult: result,
  config: { rpcUrl: "https://your-rpc.example" },
})
```

### Using with Next.js

Render the button in a client component and send the proofs from `onSuccess` to an API route that verifies them:

```tsx
"use client"
import { VerifyWithZKPassport } from "@zkpassport/ui/react-button"

export function VerifyButton() {
  return (
    <VerifyWithZKPassport
      purpose="Prove you are 18+ years old"
      service={{ scope: "age-check" }}
      query={{ age: { min: 18 } }}
      onSuccess={async ({ proofs, result }) => {
        const res = await fetch("/api/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ proofs, result }),
        })
        return (await res.json()).registered === true
      }}
    />
  )
}
```

**App Router:** `app/api/register/route.ts`

```typescript
import { NextResponse } from "next/server"
import { ZKPassport } from "@zkpassport/sdk"

const zkPassport = new ZKPassport("demo.zkpassport.id") // Replace with your domain

export async function POST(request: Request) {
  const { proofs, result } = await request.json()

  // Recreate the original query so a tampered request cannot pass
  const { query } = zkPassport.createQuery().gte("age", 18).done()

  const { verified, uniqueIdentifier } = await zkPassport.verify({
    proofs,
    originalQuery: query,
    queryResult: result,
    scope: "age-check",
  })
  if (!verified) return NextResponse.json({ registered: false })

  // Store uniqueIdentifier in your DB as the user's key
  return NextResponse.json({ registered: true })
}
```

## Building your own UI

Use `request()` only when the button does not fit and you need to render the request yourself. It returns the request URL to show as a QR code or a link, and callbacks for each stage:

```ts
import { ZKPassport, EU_COUNTRIES } from "@zkpassport/sdk"

// Replace with your domain
const zkPassport = new ZKPassport("demo.zkpassport.id")

// Specify your app name, logo and the purpose of the request
// you'll send to your visitors or users
const queryBuilder = await zkPassport.request({
  name: "ZKPassport",
  logo: "https://zkpassport.id/logo.png",
  purpose: "Prove you are an adult from the EU but not from Scandinavia",
  scope: "eu-adult-not-scandinavia",
})

// Build the query; done() returns the request URL and the progress callbacks
const {
  url,
  requestId,
  onRequestReceived,
  onGeneratingProof,
  onProofGenerated,
  onSuccess,
  onReject,
  onError,
} = queryBuilder
  .disclose("firstname")
  .gte("age", 18)
  .in("nationality", EU_COUNTRIES)
  .out("nationality", ["Sweden", "Denmark"])
  .done()

// Generate a QR Code with the url and let your user scan it
// or transform it into a button if the user is on their phone

onRequestReceived(() => {
  // The user scanned the QR code or opened the link; the request is now on their phone
  console.log("Request received")
})

onGeneratingProof(() => {
  // The user accepted the request and the proof is being generated
  console.log("Generating proof")
})

// You probably don't need to use this callback
// It reports the progress as the proofs are generated one by one;
// the full set arrives in onSuccess
onProofGenerated(({ proof, vkeyHash, version, name }) => {
  console.log("Proof generated", name)
})

// That's the callback you're looking for
onSuccess(({ proofs, result }) => {
  // All the proofs have been generated, but they are NOT verified at this point.
  // Send the proofs and the result to your backend and verify them there
  fetch("/api/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ proofs, result }),
  })
})
```

The deprecated `onResult` callback still verifies the proofs for you and returns a `verified` flag along with the `uniqueIdentifier`, but a flag delivered to the browser cannot be trusted. Use `onSuccess` and verify on your backend instead.

## Working on the SDK

The SDK lives in the [zkpassport-packages](https://github.com/zkpassport/zkpassport-packages) monorepo:

```sh
git clone https://github.com/zkpassport/zkpassport-packages.git
cd zkpassport-packages
bun install
cd packages/zkpassport-sdk
bun test
```

### Simulate Websocket Messages

Simulate mobile websocket messages: `bun run scripts/simulate.ts mobile`

Simulate frontend websocket messages: `bun run scripts/simulate.ts frontend`


### Security

ZKPassport has undergone multiple internal audits, but it has not yet had an external audit.
