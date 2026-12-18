# ZKPassport mobile SDK

Lets an iOS, Android or React Native app prove facts about a user's ID, such as "18 or older", without the ZKPassport
app. The SDK shows its own screens: what is asked, the ID scan and chip read, and the proofs. The app sends the proofs
to its server, which checks them with `verify()` from [`@zkpassport/sdk`](https://www.npmjs.com/package/@zkpassport/sdk).

Early version: the API can still change.

## Install

**iOS**: add the Swift package `https://github.com/zkpassport/zkpassport-swift` (in Xcode: File > Add Package
Dependencies), exact version `0.1.4`, and its product `ZKPassport`.

```swift
// Package.swift
dependencies: [.package(url: "https://github.com/zkpassport/zkpassport-swift", exact: "0.1.4")],
// your target
dependencies: [.product(name: "ZKPassport", package: "zkpassport-swift")]
```

**Android**: add JitPack to the repositories in `settings.gradle.kts`, then the library.

```kotlin
maven("https://jitpack.io")
```

```kotlin
implementation("com.github.zkpassport.zkpassport-packages:zkpassport-sdk:mobile-sdk-v0.1.4")
```

**React Native** (Expo): install the package file of the release (not on npm yet), then add `"@zkpassport/react-native"`
to the `plugins` of the Expo config. It takes the iOS and Android SDK of the same version.

```sh
pnpm add https://github.com/zkpassport/zkpassport-packages/releases/download/mobile-sdk-v0.1.4/zkpassport-react-native-0.1.4.tgz
```

## Use it

**In the app**: create one `ZKPassport` for your domain, build a request, and start it.

```swift
import ZKPassport

let zkPassport = ZKPassport(domain: "example.com")
let request = try zkPassport.createRequest(
    query: Query(age: AgeBounds(min: 18)),
    service: Service(scope: "signup", uniqueIdentifierType: .nonSalted)
)
let result = try await request.start(from: viewController) // throws CancellationError when the user closes it
// result.json: send it to your server
```

```kotlin
import id.zkpassport.sdk.ZKPassport
import id.zkpassport.sdk.core.AgeBounds
import id.zkpassport.sdk.core.Query
import id.zkpassport.sdk.core.Service
import id.zkpassport.sdk.core.UniqueIdentifierType
import id.zkpassport.sdk.start

val zkPassport = ZKPassport(context, domain = "example.com")
val request = zkPassport.createRequest(
    query = Query(age = AgeBounds(min = 18u)),
    service = Service(scope = "signup", uniqueIdentifierType = UniqueIdentifierType.NON_SALTED),
)
val result = request.start(activity) // suspends; throws CancellationException when the user closes it
// result.json: send it to your server
```

```ts
import { ZKPassport } from "@zkpassport/react-native"

const zkPassport = new ZKPassport("example.com")
const request = await zkPassport.createRequest({
  query: { age: { min: 18 } },
  service: { scope: "signup", uniqueIdentifierType: "non-salted" },
})
const { proofs, queryResult } = await request.start()
// send { proofs, queryResult } to your server
```

A request can also take `bind` (an account and chain the proofs are tied to), `mode` (`"compressed"` for one proof
that an Aztec contract checks, `"compressed-evm"` for an EVM contract), and a `purpose` shown to the user. In place of
a query, it can take the id of a policy from the ZKPassport dashboard.

**On your server**: check the proofs against the same query and scope.

```ts
import { ZKPassport } from "@zkpassport/sdk"

const zkPassport = new ZKPassport("example.com")
const { verified, uniqueIdentifier } = await zkPassport.verify({
  proofs,
  queryResult,
  originalQuery: zkPassport.createQuery().gte("age", 18).done().query,
  scope: "signup",
})
```

A plain Node ES module cannot `import` this package yet
([#522](https://github.com/zkpassport/zkpassport-packages/issues/522)). There, load it with
`createRequire(import.meta.url)("@zkpassport/sdk")`, from `node:module`.

## What the app needs

**iOS** (iOS 16.4 or newer)
- Entitlements: NFC tag reading (`com.apple.developer.nfc.readersession.formats` with `TAG`), and App Attest
  (`com.apple.developer.devicecheck.appattest-environment` set to `production`, also in Xcode builds) for the face match.
- Info.plist: `NFCReaderUsageDescription`, `NSCameraUsageDescription`, and the chip applications in
  `com.apple.developer.nfc.readersession.iso7816.select-identifiers` (the list is in `react-native/app.plugin.js`).

**Android** (Android 8.0 or newer, 64-bit ARM only)
- `compileSdk` 36 and Kotlin 2.0 or newer.
- JitPack in the repositories (for the prover too). The library adds the NFC, camera and internet permissions itself.

**React Native**
- The plugin sets the iOS entitlements and texts above. A text the app already has is kept: an app that uses the
  camera for something else must also name the ID and face scans in its `NSCameraUsageDescription`.
- Android: `minSdkVersion` 26 and `buildArchs: ["arm64-v8a"]` through `expo-build-properties`.

Test on a real phone: reading a chip needs NFC.

## Known to fail in this version

What works today in your app: proofs from passports and ID cards with a chip. They show that the ID is real, not that
its owner is present: only a face match shows that. Our services accept a face match only from the ZKPassport app for
now, so these fail:

- **Face match**: on Android the check stops with an error before the proof. On iOS the proof is made, but `verify()`
  refuses it.
- **IDs without a chip, Aadhaar and salted unique ids** (`uniqueIdentifierType: "salted"`): they always need a face
  match, so they fail too.

Other limits:

- **Android phones and emulators that are not 64-bit ARM**: the SDK has no library for them and fails at its first
  call.
- **Aztec contracts**: turning a `"compressed"` proof into a contract's inputs (`getAztecVerifierParameters`) needs
  `@zkpassport/sdk` `0.23.0-beta.4`. The latest version on npm does not have it yet.
- **App size on iOS**: apps download Regula's packages (about 110 MB) even without the camera read, because the Swift
  package lists them.

## Privacy

The SDK keeps no ID data on the phone: every check reads the ID again. Its cache holds only public downloads, such as
the prover's setup file and the sanctions list. The app gets only `proofs` and `queryResult`, the fields its request
disclosed, never the raw ID.

## Build from source

| Folder | What it is |
|---|---|
| `ios/` | Swift package: `ZKPassport`, and `ZKPassportCameraRead` (optional: reads an ID without a chip with Regula) |
| `android/` | Android libraries: `zkpassport`, and `camera-read` (optional: reads an ID without a chip with Regula) |
| `react-native/` | Expo module `@zkpassport/react-native`, a thin layer over the iOS and Android SDKs |
| `facematch/` | The face library (Rust), built into the Android library |
| `scripts/` | Build the Rust core (`rust/crates/zkpassport-mobile`) and the native libraries into the SDK |

You need Rust (through rustup), and Xcode for iOS or the Android NDK and JDK 17 for Android. The scripts add the
Rust targets they need.

- **iOS**: `mobile-sdk/scripts/setup-ios.sh` builds the chip reader's OpenSSL (once), the Rust core for iPhone and
  simulator, and its Swift code. Then add `mobile-sdk/ios` to the app as a local Swift package.
- **Android**: `mobile-sdk/scripts/setup-android.sh` builds the Rust core and the face library for 64-bit ARM, and
  the Kotlin code. It uses `ANDROID_NDK_HOME`, or the newest NDK under `ANDROID_HOME`. Then write the libraries to
  `mobile-sdk/android/build/maven` with `./gradlew :zkpassport:publish :camera-read:publish`, and add that folder
  to the app's repositories.
- **React Native**: run both scripts and the Gradle `publish` above, and build the package's JavaScript with
  `node_modules/.bin/tsc -p mobile-sdk/react-native` (after `bun install`). Then add
  `"@zkpassport/react-native": "file:<path>/mobile-sdk/react-native"` to the app's `package.json`, and the full path
  of `mobile-sdk/android/build/maven` to `extraMavenRepos` in `expo-build-properties`. Installed from a checkout,
  the package uses these local builds instead of the released SDK.

Run the script again when the Rust core changes. In Xcode, then choose Product > Clean Build Folder.

## Links

- Example apps and server: [zkpassport-mobile-sdk-example](https://github.com/zkpassport/zkpassport-mobile-sdk-example)
- Releases: [`mobile-sdk-v*` on GitHub](https://github.com/zkpassport/zkpassport-packages/releases?q=mobile-sdk)
- iOS package: [zkpassport-swift](https://github.com/zkpassport/zkpassport-swift)
- Server SDK and docs: [`@zkpassport/sdk`](https://www.npmjs.com/package/@zkpassport/sdk),
  [docs.zkpassport.id](https://docs.zkpassport.id)

## Licence

The mobile SDK is under the Apache-2.0 licence: see [`LICENSE`](LICENSE).

The chip reader in `ios/Sources/ZKPassportChipReader` is based on
[NFCPassportReader](https://github.com/AndyQ/NFCPassportReader) by Andy Qua, under the MIT licence: see its
`LICENSE` file.
