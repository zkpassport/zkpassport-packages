plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("maven-publish")
}

// The camera read of an ID without a chip, with Regula's Document Reader. A library of its own, because Regula
// adds about 64 MB to an app.
android {
    namespace = "id.zkpassport.sdk.cameraread"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
    }

    publishing {
        singleVariant("release")
    }
}

// Not on Maven Central yet. `./gradlew :camera-read:publish` writes the library to mobile-sdk/android/build/maven,
// next to the SDK, where the React Native example finds it.
publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = "id.zkpassport"
            artifactId = "zkpassport-camera-read"
            version = "0.0.0"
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
    implementation(project(":zkpassport"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // Regula 9.11, newer than the ZKPassport app's 9.9: its tilt screen shows the user how to tilt
    implementation("com.regula.documentreader:api:9.11.13937")
    implementation("com.regula.documentreader.core:fullauth:9.11.17207")
}
