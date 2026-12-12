# ZKPassport mobile SDK (v0)

Work in progress, not published. It lets a company's own app prove passport facts without the ZKPassport app.

| Folder | What it is |
|---|---|
| `ios/` | Swift package: `ZKPassport`, and `ZKPassportCameraRead` (optional: reads an ID without a chip with Regula) |
| `android/` | Android libraries: `zkpassport`, and `camera-read` (optional: reads an ID without a chip with Regula) |
| `react-native/` | Expo module `@zkpassport/react-native`, a thin layer over the two native SDKs |
| `examples/ios-host/`, `examples/android-host/`, `examples/react-native-host/` | Example apps that play a client's app |
| `examples/server/` | Example server that plays a client's server |
| `scripts/setup-ios.sh`, `scripts/setup-android.sh` | Build the Rust core into the Swift package or the Android library |

## Run it on an iPhone

1. `sdk/scripts/setup-ios.sh <path to zkpassport-packages>` builds the Rust core from that checkout into the Swift
   package (a few minutes the first time). Run it again when the core changes, then choose Product > Clean
   Build Folder in Xcode. In a new clone, also run `scripts/build-openssl-ios.sh` once: it builds the OpenSSL
   the chip reader needs, and without it Xcode fails with "Could not resolve package dependencies".
2. `cd sdk/examples/server && npm install && npm run dev` starts the server and prints its address. An ID without
   a chip needs a newer `verify()` than the npm release: in the packages checkout run
   `bun install --linker hoisted && bunx turbo run build --filter=@zkpassport/sdk...`
   (without the flat layout, Node can fail to find viem's dependencies when the SDK calls the contract), then start the
   server with `ZKPASSPORT_SDK=<packages checkout>/packages/zkpassport-sdk npm run dev`.
3. Open `sdk/examples/ios-host/ZKPassportHost.xcodeproj` and pick your iPhone. In Product > Scheme > Edit Scheme >
   Run, set Build Configuration to Release, then press Run. Changes in `sdk/ios` are picked up on the next run.
4. In the app, tap "Check registry", enter the server address and tap "Check server". The first time, iOS asks
   to allow local network access.
5. The app builds each request itself. The server checks the proofs against its own copy of the same check
   (`checks` in `server.mjs`, `Check` in `ContentView.swift`): change both together.

The Mac and the iPhone must be on the same Wi-Fi. Logs show in the Xcode console.

Face match, salted ids, Aadhaar and IDs without a chip work only when the app runs as the ZKPassport app:
`verify()` and our checker for TACEO's servers accept a face match only from our apps, and Regula's licence is
bound to that app's id. In Edit Scheme > Run, set Build Configuration to `CameraReadDemo`: the app then runs as
`app.zkpassport.zkpassport` with the licence in `assets/regula/`. Delete the ZKPassport app from the iPhone first.

## Run it on an Android phone

1. `sdk/scripts/setup-android.sh <path to zkpassport-packages>` builds the Rust core into the Android library. It
   needs the Android NDK. Run it again when the core changes.
2. Start the example server as in step 2 above.
3. Connect the phone with USB debugging on, then `cd sdk/android && ./gradlew :host:installDebug`.
4. In the app "SDK Host", tap "Check registry", enter the server address and tap "Check server". On the
   emulator the Mac's address is `http://10.0.2.2:3000`.

The phone must be a 64-bit ARM phone with Android 8.0 or newer, on the same Wi-Fi as the Mac.

The face match checks need Google's answer for the ZKPassport app, which our API can read: install with
`./gradlew :host:installDebug -PfaceMatchDemo` (the app then runs as `app.zkpassport.zkpassport`). Uninstall the
ZKPassport app first: its signing key differs. These checks still fail: Google marks a build installed from a
computer as "development", and `verify()` and our checker for TACEO's servers accept only "production".

## Run it from React Native

`react-native/` gives JavaScript the same three names as the native SDKs: `new ZKPassport(domain)`,
`createRequest` and `request.start()`. The check runs on the native SDKs' own screens. The example app
`examples/react-native-host/` proves age 18+ and shows the proofs.

1. Run both setup scripts (step 1 of the two sections above). Then build the Android SDK into a local Maven
   folder: `cd sdk/android && ./gradlew :zkpassport:publish`. Run it again when `sdk/android` or the core changes.
2. Start the example server as in step 2 above.
3. `cd sdk/examples/react-native-host && npm install && npx expo prebuild`.
4. iPhone: open `ios/SDKHostRN.xcworkspace` in Xcode. In Product > Scheme > Edit Scheme > Run, set Build
   Configuration to Release (prebuild sets Debug, which needs Metro), then Run. Android phone: `npm run android`.
5. In the app "SDK Host RN", enter the server address, tap "Check server", then "Prove age 18+".

What an app needs to use the module:

- `"@zkpassport/react-native"` in the `plugins` of its Expo config. On iOS it sets the NFC entitlement, the chip
  applications, the NFC, camera and Face ID texts, and App Attest for the face match.
- Android: `minSdkVersion` 26 and a 64-bit ARM build.
- For IDs without a chip: the plugin option `regulaLicence` (the path of the licence file) and, on Android,
  Regula's Maven repository in `extraMavenRepos` (see `examples/react-native-host/app.config.js`).

The example does not start on the iOS simulator: there OpenSSL is a dynamic framework, and nothing copies it
into the app. On an iPhone OpenSSL is linked into the app itself.
