// kotlin's plugin on the classpath only for its version: agp's built-in kotlin then compiles with it, as in the app
plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
}
