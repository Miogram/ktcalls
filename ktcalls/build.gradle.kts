plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "cn.ellerotta.ktcalls"
    compileSdk = 37

    defaultConfig {
        minSdk = 31
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(libs.webrtc.android)
    implementation(libs.bouncycastle.tls)

    testImplementation(libs.junit)
    testImplementation(kotlin("test-junit"))
    testImplementation(libs.org.json)
}
