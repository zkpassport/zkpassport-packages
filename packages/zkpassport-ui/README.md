# ZKPassport UI

The **Verify with ZKPassport** button for [ZKPassport](https://zkpassport.id). Clicking it opens ZKPassport's hosted verification page in a popup, which guides the user through the verification with the ZKPassport app and hands the proofs back to your page. You then verify the proofs on your server with [`@zkpassport/sdk`](https://www.npmjs.com/package/@zkpassport/sdk).

This is the recommended way to integrate ZKPassport, in React, in any other framework, or from a script tag. Full documentation: [docs.zkpassport.id](https://docs.zkpassport.id).

## Installation

```sh
npm install @zkpassport/ui @zkpassport/sdk
```

No API key or account is needed. Your app's name and logo come from your [dashboard](https://dashboard.zkpassport.id) project for the domain the button runs on; an unregistered domain shows the domain itself.

## React

```tsx
import { VerifyWithZKPassport } from "@zkpassport/ui/react-button"
import { EU_COUNTRIES } from "@zkpassport/sdk"

export default function Page() {
  return (
    <VerifyWithZKPassport
      purpose="Prove you are an adult from the EU"
      service={{ scope: "eu-adult" }}
      query={{ age: { min: 18 }, nationality: { included: EU_COUNTRIES } }}
      onSuccess={async ({ proofs, result }) => {
        // The proofs are not verified yet: verify them on your server
        const res = await fetch("/api/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ proofs, result }),
        })
        // Returning false shows the button's error state instead of success
        return (await res.json()).verified === true
      }}
      onError={(error) => {
        if (!error.cancelled) console.error(error.kind, error.message)
      }}
    />
  )
}
```

In the Next.js App Router, the React entry is marked `"use client"`, so import it from a client component.

## Vanilla JS

Works the same in plain JS, Vue, Svelte, Solid, Astro, or any bundler-based stack. `render` takes an element or a selector, and the same options as the React component:

```ts
import { VerifyWithZKPassport } from "@zkpassport/ui/button"
import { EU_COUNTRIES } from "@zkpassport/sdk"

// Renders into an existing element, e.g. <div id="zkpassport"></div>
const handle = VerifyWithZKPassport.render("#zkpassport", {
  purpose: "Prove you are an adult from the EU",
  service: { scope: "eu-adult" },
  query: { age: { min: 18 }, nationality: { included: EU_COUNTRIES } },
  onSuccess: async ({ proofs, result }) => {
    const res = await fetch("/api/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proofs, result }),
    })
    return (await res.json()).verified === true
  },
})

// handle.update(nextOptions)  - swap options
// handle.unmount()            - remove the button
```

## Script tag

Without a bundler, load the button from the CDN. Put both scripts at the end of `<body>`, loader first, so the element exists and the global is defined when `render` runs:

```html
<div id="zkpassport"></div>

<script src="https://cdn.zkpassport.id/ui/v1.js"></script>
<script>
  VerifyWithZKPassport.render("#zkpassport", {
    purpose: "Prove you are 18+ years old",
    service: { scope: "adult" },
    query: { age: { min: 18 } },
    onSuccess: async ({ proofs, result }) => {
      const res = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ proofs, result }),
      })
      return (await res.json()).verified === true
    },
    onError: (error) => {
      if (!error.cancelled) alert(error.message)
    },
  })
</script>
```

`v1` follows the latest release of the current API, 0.x included; a breaking change moves to `v2`. To pin a release instead, use `https://cdn.zkpassport.id/ui/<version>.js`.

## Verify the proofs on your server

A result that only the browser has seen can be tampered with. On your server, recreate the same query with the SDK's query builder, rather than accepting it from the browser, and pass it to `verify()` with the proofs, the result and the scope you gave the button. Create the `ZKPassport` instance with the domain of the page the button runs on.

```ts
import { ZKPassport, EU_COUNTRIES } from "@zkpassport/sdk"

const zkPassport = new ZKPassport("your-domain.com")

// Behind POST /api/verify
export async function verifyProofs({ proofs, result }) {
  const { query } = zkPassport
    .createQuery()
    .gte("age", 18)
    .in("nationality", EU_COUNTRIES)
    .done()

  const { verified, uniqueIdentifier } = await zkPassport.verify({
    proofs,
    originalQuery: query,
    queryResult: result,
    scope: "eu-adult",
  })

  // uniqueIdentifier is the same for the same ID, domain and scope,
  // so it can be the user's key in your database
  return { verified, uniqueIdentifier }
}
```

## Options

| Option | What it does |
| --- | --- |
| `purpose` | Shown to the user in the ZKPassport app. |
| `query` | What to verify, as a plain object (see below). |
| `policyId` | A policy from the [dashboard](https://dashboard.zkpassport.id), instead of `query`. |
| `service` | What your service accepts: `scope`, `devMode`, `validity`, `uniqueIdentifierType` (`"salted"`, `"non-salted"` or `"none"`), `allowedVerificationMethods`. |
| `bind` | Per-user values committed into the proof: `account`, `chainId`, `data`. |
| `mode` | The proof mode: `"fast"` (default), `"compressed"` or `"compressed-evm"` for on-chain verification. |
| `style` | `variant` (`"filled"` or `"outline"`) and `label`. For finer control, set the `--zkp-btn-*` CSS custom properties. |
| `onSuccess` | Receives `{ proofs, result }`. Return `false` or throw to show the error state. |
| `onError` | Receives a `ZKPassportError`. `kind` is `"rejected"`, `"closed"`, `"bridge-lost"`, `"failed"` or `"blocked"`; `cancelled` is true when the user simply did not finish. |

The query has one entry per attribute:

```ts
const query = {
  age: { min: 18 }, // min / max, also on birthdate and expiry_date
  nationality: { included: EU_COUNTRIES, excluded: ["Sweden"] }, // also on issuing_country
  firstname: { disclose: true }, // reveal a value
  sanctions: true,
  facematch: true,
}
```

In React, pass a function as `children` to render your own trigger instead of the default button; it receives `{ status, error, isLoading, verify }`.

## Embedded QR card

`ZKPassportQRCode` (React, from `@zkpassport/ui/react`) and `mount()` (vanilla, from `@zkpassport/ui`) render the QR code inside your own page instead of opening the hosted popup. Use the button unless you need that: the card takes the older option shape (`name`, `logo`, a query-builder callback), and IDs the user saved on the hosted page are not available to it.

```tsx
import { ZKPassportQRCode } from "@zkpassport/ui/react"

<ZKPassportQRCode
  name="Your App"
  logo="https://your-domain.com/logo.png"
  purpose="Prove you are 18+ years old"
  scope="adult"
  query={(queryBuilder) => queryBuilder.gte("age", 18).done()}
  onSuccess={async ({ proofs, result }) => {
    const res = await fetch("/api/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ proofs, result }),
    })
    return (await res.json()).verified === true
  }}
/>
```

```ts
import { mount } from "@zkpassport/ui"

const handle = mount(document.getElementById("zkpassport")!, {
  /* the same options */
})

// handle.update(nextOptions)  - swap options
// handle.retry()              - rebuild the request
// handle.unmount()            - tear it all down
```

## License

Apache-2.0
