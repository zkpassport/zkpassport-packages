# ZKPassport mobile SDK

Lets an app prove facts about a user's ID, such as "18 or older", without the ZKPassport app. The SDK shows its
own screens: what is asked, the ID scan and chip read, a face scan when needed, and the proofs. The app sends the
proofs to its server, which checks them with `verify()` from `@zkpassport/sdk`.

Early version: the API can still change. The React Native package is a file of the GitHub release, not on npm yet.

| Folder | What it is |
|---|---|
| `ios/` | Swift package: `ZKPassport`, and `ZKPassportCameraRead` (optional: reads an ID without a chip with Regula) |
| `android/` | Android libraries: `zkpassport`, and `camera-read` (optional: reads an ID without a chip with Regula) |
| `react-native/` | Expo module `@zkpassport/react-native`, a thin layer over the iOS and Android SDKs |
| `facematch/` | The face library (Rust), built into the Android library |
| `scripts/` | Build the Rust core (`rust/crates/zkpassport-mobile`) and the native libraries into the SDK |

## Install

**iOS**: add the Swift package `https://github.com/zkpassport/zkpassport-swift` (in Xcode: File > Add Package
Dependencies), exact version `0.1.2`, and its product `ZKPassport`.

```swift
// Package.swift
dependencies: [.package(url: "https://github.com/zkpassport/zkpassport-swift", exact: "0.1.2")],
// your target
dependencies: [.product(name: "ZKPassport", package: "zkpassport-swift")]
```

**Android**: add JitPack to the repositories in `settings.gradle.kts`, then the library.

```kotlin
maven("https://jitpack.io")
```

```kotlin
implementation("com.github.zkpassport.zkpassport-packages:zkpassport-sdk:mobile-sdk-v0.1.2")
```

**React Native** (Expo): install the package file of the release, then add the plugin to the Expo config (see "What
the app needs"). It takes the iOS and Android SDK of the same version.

```sh
pnpm add https://github.com/zkpassport/zkpassport-packages/releases/download/mobile-sdk-v0.1.2/zkpassport-react-native-0.1.2.tgz
```

For IDs without a chip, also add the product `ZKPassportCameraRead` (iOS) or
`com.github.zkpassport.zkpassport-packages:zkpassport-camera-read:mobile-sdk-v0.1.2` with Regula's Maven repository
`https://maven.regulaforensics.com/RegulaDocumentReader` (Android).

## Build from source

You need Rust (through rustup), and Xcode for iOS or the Android NDK and JDK 17 for Android. The scripts add the
Rust targets they need.

- **iOS**: `mobile-sdk/scripts/setup-ios.sh` builds the chip reader's OpenSSL (once), the Rust core for iPhone and
  simulator, and its Swift code. Then add `mobile-sdk/ios` to the app as a local Swift package.
- **Android**: `mobile-sdk/scripts/setup-android.sh` builds the Rust core and the face library for 64-bit ARM, and
  the Kotlin code. It uses `ANDROID_NDK_HOME`, or the newest NDK under `ANDROID_HOME`. Then add
  `mobile-sdk/android` to the app's build with Gradle's `includeBuild` (substitute `id.zkpassport:zkpassport-sdk`
  with `project(":zkpassport")`), or write the libraries to `mobile-sdk/android/build/maven` with
  `./gradlew :zkpassport:publish :camera-read:publish`.
- **React Native**: run both scripts and the Gradle `publish` above, and build the package's JavaScript with
  `node_modules/.bin/tsc -p mobile-sdk/react-native` (after `bun install`). Then add
  `"@zkpassport/react-native": "file:<path>/mobile-sdk/react-native"` to the app's `package.json`, and the full path
  of `mobile-sdk/android/build/maven` to `extraMavenRepos` in `expo-build-properties`. Installed from a checkout,
  the package uses these local builds instead of the released SDK.

Run the script again when the Rust core changes. In Xcode, then choose Product > Clean Build Folder.

## Use it

Create one `ZKPassport` for the client's domain, build a request, and start it. The request is built in the app:
the server checks the proofs against its own copy of the same query and service.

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
```

The result is `{ "proofs": [...], "queryResult": {...} }`, the form `verify()` takes. `createRequest` also takes the
id of a policy from the ZKPassport dashboard in place of a query.

## What the app needs

**iOS** (iOS 16.4 or newer)
- Entitlements: NFC tag reading (`com.apple.developer.nfc.readersession.formats` with `TAG`), and App Attest
  (`com.apple.developer.devicecheck.appattest-environment`) for the face match.
- Info.plist: `NFCReaderUsageDescription`, `NSCameraUsageDescription`, and the chip applications in
  `com.apple.developer.nfc.readersession.iso7816.select-identifiers` (the list is in `react-native/app.plugin.js`).

**Android** (Android 8.0 or newer, 64-bit ARM only)
- `compileSdk` 36 and Kotlin 2.0 or newer.
- The repositories JitPack (for the prover) and, for `camera-read`, Regula's Maven repository. The library adds the
  NFC, camera and internet permissions itself.

**React Native**
- `"@zkpassport/react-native"` in the `plugins` of the Expo config. On iOS it sets the entitlements and texts above.
  A text the app already has is kept: an app that uses the camera for something else must also name the ID and
  face scans in its `NSCameraUsageDescription`.
- Android: `minSdkVersion` 26 and `buildArchs: ["arm64-v8a"]` through `expo-build-properties`.

**IDs without a chip**: the `ZKPassportCameraRead` product or the `camera-read` library, a Regula licence that lists
the app's id, and a `RegulaCameraReader` passed to `start`. In React Native, the plugin option `regulaLicence` (the
licence file's path) and Regula's Maven repository in `extraMavenRepos`.

Test on a real phone: reading a chip needs NFC.

## Privacy

The SDK keeps no ID data on the phone. Its cache holds only public downloads: the prover's setup file and the
sanctions list. The app gets only `proofs` and `queryResult`, the fields its request disclosed, never the raw ID.
Every check reads the ID again.

## Limits

- Face match, IDs without a chip and salted ids verify only from a build that runs as the ZKPassport app
  (`app.zkpassport.zkpassport`): our services do not accept other apps yet. Any other app gets chip proofs only.
- On Android, a face match from a build installed from a computer counts as "development", and `verify()` refuses it.
- iOS apps download Regula's packages (about 110 MB) even without the camera read, because the Swift package lists
  them.

## Licence

The chip reader in `ios/Sources/ZKPassportChipReader` is based on
[NFCPassportReader](https://github.com/AndyQ/NFCPassportReader) by Andy Qua, under the MIT licence: see its
`LICENSE` file.
