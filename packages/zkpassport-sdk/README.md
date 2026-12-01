# ZKPassport SDK

Privacy-preserving identity verification using passports and ID cards.

## Installation

```
npm install @zkpassport/sdk
```

## Documentation

See [docs.zkpassport.id](https://docs.zkpassport.id):

- [Quick Start](https://docs.zkpassport.id/getting-started/quick-start): request proofs and verify them on your server
- [Basic Usage](https://docs.zkpassport.id/getting-started/basic-usage): queries, the lifecycle callbacks, and using the SDK directly
- [Examples](https://docs.zkpassport.id/examples): age, nationality, personhood, KYC and more
- [API Reference](https://docs.zkpassport.id/api)

For a drop-in QR card or verify button, see [`@zkpassport/ui`](https://www.npmjs.com/package/@zkpassport/ui).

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
