plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("maven-publish")
}

android {
    namespace = "id.zkpassport.sdk"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    buildFeatures {
        compose = true
    }

    // The Kotlin generated from the Rust crate, written by mobile-sdk/scripts/setup-android.sh (gitignored)
    sourceSets["main"].kotlin.srcDir("src/main/generated")

    publishing {
        singleVariant("release")
    }
}

// Not on Maven Central yet. `./gradlew :zkpassport:publish` writes the library to mobile-sdk/android/build/maven,
// where the React Native example finds it.
publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "zkpassport-sdk"
            afterEvaluate { from(components["release"]) }
        }
    }
    repositories {
        maven(rootProject.layout.buildDirectory.dir("maven"))
    }
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    // The generated Kotlin calls the Rust library through JNA
    implementation("net.java.dev.jna:jna:5.17.0") { artifact { type = "aar" } }
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // The WebSocket to TACEO's OPRF nodes. The version React Native ships, so a React Native app gets no second one.
    implementation("com.squareup.okhttp3:okhttp:4.9.2")
    implementation("com.github.madztheo:noir_android:1.0.0-1")

    // The screens
    implementation(platform("androidx.compose:compose-bom:2025.05.00"))
    // Listed so that the POM gives a client app the BOM's versions of these and of the libraries they bring
    // (ui-text, for example), not the older ones material3 asks for
    implementation("androidx.compose.animation:animation")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.runtime:runtime")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    // material3 1.4 and newer no longer bring the icons
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.10.1")

    // The ID scan: the camera, and text recognition with its model inside the app (works without Google Play)
    implementation("androidx.camera:camera-camera2:1.5.1")
    implementation("androidx.camera:camera-lifecycle:1.5.1")
    implementation("androidx.camera:camera-view:1.5.1")
    implementation("com.google.mlkit:text-recognition:16.0.1")
    // The Aadhaar QR code, with the ZKPassport app's scanner; its model is inside the app too
    implementation("com.google.mlkit:barcode-scanning:17.3.0")

    // The chip read, with the libraries of the ZKPassport app's reader
    implementation("org.jmrtd:jmrtd:0.8.3")
    implementation("net.sf.scuba:scuba-sc-android:0.0.26")
    implementation("com.madgag.spongycastle:prov:1.58.0.0")
    implementation("dev.keiji.jp2:jp2-android:1.0.5")

    // libfacematch.so is linked against this ONNX Runtime (ORT_VERSION in scripts/build-facematch-android.sh)
    implementation("com.microsoft.onnxruntime:onnxruntime-android:1.22.0")
    // Google confirms the app and the phone for the face match
    implementation("com.google.android.play:integrity:1.3.0")
}
