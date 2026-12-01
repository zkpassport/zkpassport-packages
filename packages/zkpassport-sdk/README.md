# ZKPassport SDK

Privacy-preserving identity verification using passports and ID cards.

## Installation

```
npm install @zkpassport/sdk
```

## Documentation

For integrating ZKPassport, see [docs.zkpassport.id](https://docs.zkpassport.id).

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
