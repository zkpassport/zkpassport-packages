# verify-popup

The hosted verification page (`verify.zkpassport.id`). Opened as a popup by
`<VerifyWithZKPassport>` from `@zkpassport/ui`; renders the standard
verification card on the zkpassport origin so saved IDs work across all
relying parties.

## Development

```bash
bun run dev   # http://localhost:5173
```

Point the button at it with `popupUrl="http://localhost:5173"`.

To verify against circuits that are not published yet, serve them from the circuits repo
(`npm run serve-circuits`) and start the popup with `VITE_CIRCUITS_URL=http://<ip>:8000`: it then
verifies in the page (`verifierMode: "local"`) and fetches the manifest and keys from there.

## Verification links

`https://verify.zkpassport.id?vl=<link id>` runs the same verification screens for a link created
in the ZKPassport dashboard. The page loads the request from the dashboard API and posts the
proofs back to it once the phone has answered. For a local API set
`VITE_DASHBOARD_API_URL=http://localhost:3001`.

## Hosted mint page

`https://verify.zkpassport.id/m?chain=<chain>&policy=<credential id>` lets someone mint a
credential without a website in between: they connect a wallet, prove the policy with the app, and
the credential is minted to that wallet, which also pays the network fee. The first wallet to
connect stays the recipient: switching accounts in the wallet afterwards only changes who pays, and
"Use another wallet" on the consent screen picks another recipient. A wallet that already holds the
credential sees until when it is valid. The header shows the name and image from the policy's metadata
URL. Like `/r`, it is its own page (`m.html`, which `vercel.json` rewrites `/m` and `/m/*` to), so
a mint link never runs the popup's session handling.

## Report mode

A request with `report` (the `report` option of `<VerifyWithZKPassport>`) is proved in
`compressed-evm` mode. Once the proof is verified, the popup fills ZKPassport's certified report
template with it and sends the PDF to the website with the result, as `report.pdf` (base64). The
PDF is made in this page, in the holder's browser; nothing is uploaded. It verifies itself in Adobe
Acrobat, and the fill is an incremental update that keeps the template's certification valid
(`createReport` in `@zkpassport/sdk/report`).

`public/report/` holds the template set: `report-template.pdf` (certified), `report-template.json`
(where its form fields are) and `verifier.mjs` (the verifier the template carries, which derives
the printed values). The three come from one build of `packages/report-template` and must be
replaced together:

```bash
# In packages/report-template
node scripts/release.mjs ../verify-popup/public/report
```

The template pins the registry roots of the day it was built, so a proof made against a newer root
is refused until the set is rebuilt. The set in this repo is certified with a test certificate and
also accepts the Sepolia registries' roots, for mock documents.

## The `/r` page

`https://verify.zkpassport.id/r?<request params>` is where a request link lands
when the OS did not hand it to the installed app, so it leads with the store
badges. It is a second Vite entry (`r.html`, `src/r/`) rather than a route in
the SPA, so people on mobile data never download the SDK or the proving
backends to read it. `vercel.json` rewrites `/r` and `/r/*` to `/r.html`.

`/c` request links, which can also open the iOS App Clip, land on `c.html`. The
build makes it from the `/r` page by adding Apple's App Clip tag
(`vite.config.ts`). `vercel.json` rewrites `/c` and `/c/*` to it.
iPhone Safari offers the clip only on the domain the clip is tied to, so
`zkpassport.id/c` shows this page under its own address.

The Play Store link carries the request as an install referrer built from the
canonical `https://zkpassport.id/r?…` URL, the only form the app accepts, so
Android resumes the request once the install finishes.

`public/.well-known/` serves the app-link files that make this host a deep-link
target. Vercel serves an extensionless file as `application/octet-stream`, so
`vercel.json` sets `Content-Type: application/json` on the Apple file; iOS
ignores it otherwise.

## Configuration

- `VITE_RPC_URL_ETHEREUM_SEPOLIA`, `VITE_RPC_URL_ETHEREUM` — RPC endpoints the
  credential flow reads and simulates through (policy, credential balance,
  pre-flight, receipts). Unset means viem's public default for the chain, which
  is rate-limited; set them on the deployment host. `?rpc=` on the popup URL
  overrides the endpoint on localhost only.

The mint step offers browser extension wallets only (EIP-6963 discovery plus
the plain injected provider); WalletConnect is not wired in.

## Deployment

Build with `bun run build` (static output in `dist/`). The host MUST send this
response header on the page and on every asset it loads (the `bb.js` workers
need it too), which `vercel.json` does for the Vercel deployment:

```
Document-Isolation-Policy: isolate-and-credentialless
```

It grants `crossOriginIsolated` (SharedArrayBuffer → multithreaded WASM proving)
without COOP, so the `window.opener` postMessage channel back to the relying
party survives. Chromium supports it; other browsers ignore the header and
proving falls back to single-threaded automatically.

Do NOT set `Cross-Origin-Opener-Policy: same-origin` here — it would sever the
opener relationship and break result delivery to the relying party.

## Security invariant

The RP's identity is derived exclusively from the browser-attested
`event.origin` of the `configure` postMessage — never from message payloads.
In link mode it comes from the dashboard API, which owns the link.
The mobile app's origin trust for `verify.zkpassport.id`
(`ZKPASSPORT_TRUSTED_ORIGINS` in the app) depends on this invariant.

On the hosted mint page there is no RP: nothing is posted to another window, and the
credential goes to the wallet the holder connected.

In credential mode the SDK domain (the `d=` in the request URL, and the domain
the proof is bound to) is the `ZKPassportCredentials` contract's on-chain
`domain()`, read from the contract, never the RP origin. The RP origin only
names the header when the RP sends no `name`.

Dev mode is two separate things, and the RP's option sets neither. The request is
rooted in ZKPassport's testnet registries when the credential's chain is a testnet,
because a deployment's verifier only accepts roots from its own registry set. The
`devMode` sent with `issue()` is the policy evaluator's own on-chain `devMode()`,
which decides only whether mock-document proofs are accepted; an evaluator that is
not in dev mode reverts any submission claiming it.
