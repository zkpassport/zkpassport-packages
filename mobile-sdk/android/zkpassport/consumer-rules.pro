# Kept in a client app that shrinks its code: these are found by name at run time.

# The Kotlin of the Rust core calls it through JNA, which maps methods, fields and callbacks by name
-dontwarn java.awt.**
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class id.zkpassport.sdk.core.** { *; }

# Native libraries that call into these classes
-keep class com.noirandroid.lib.** { *; }
-keep class com.gemalto.jp2.** { *; }

# The chip read: Spongy Castle loads its algorithms by class name
-keep class org.spongycastle.** { *; }
-keep class org.jmrtd.** { *; }
-keep class net.sf.scuba.** { *; }
# jmrtd's Bouncy Castle provider does the same, from these two packages only
-keep class org.bouncycastle.jcajce.provider.** { *; }
-keep class org.bouncycastle.jce.provider.** { *; }

# The ID scan: ML Kit creates its registrars from their names in the manifest. firebase-components 19 has this
# rule, but ML Kit still brings 16.1
-keep class * implements com.google.firebase.components.ComponentRegistrar { void <init>(); }

# Optional code of OkHttp 4.9 and Spongy Castle that refers to classes Android does not have
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.jsse.**
-dontwarn org.openjsse.**
-dontwarn javax.naming.**
