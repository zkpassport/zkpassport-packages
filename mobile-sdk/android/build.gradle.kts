// The versions the ZKPassport app builds with
plugins {
    id("com.android.library") version "8.12.0" apply false
    id("com.android.application") version "8.12.0" apply false
    id("org.jetbrains.kotlin.android") version "2.1.20" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.1.20" apply false
}

// JitPack names the libraries com.github.<owner>.<repo>:<artifactId>:<tag or commit>
val onJitPack = System.getenv("JITPACK") == "true"
allprojects {
    group = if (onJitPack) "${System.getenv("GROUP")}.${System.getenv("ARTIFACT")}" else "id.zkpassport"
    version = if (onJitPack) System.getenv("VERSION") else "0.0.0"
    // JitPack serves Gradle's module file without the artifact type of JNA's aar, so apps would get JNA's desktop jar
    // and crash on Android. Without the module file, apps read the POM, which keeps the type.
    tasks.withType<GenerateModuleMetadata>().configureEach { enabled = false }
}
