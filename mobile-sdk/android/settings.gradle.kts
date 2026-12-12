pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // The prover library noir_android
        maven("https://jitpack.io")
        // Regula's Document Reader, for the camera read of an ID without a chip
        maven("https://maven.regulaforensics.com/RegulaDocumentReader")
    }
}

rootProject.name = "zkpassport-android"
include(":zkpassport", ":camera-read", ":host")
project(":host").projectDir = file("../examples/android-host")
