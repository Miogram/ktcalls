plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
}

// the module's group only: the root project is also named ktcalls, and two cn.ellerotta.ktcalls:ktcalls in the app's
// composite leave the dependency unresolved
group = "cn.ellerotta.ktcalls"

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

    // the checks miogram's release lint ran over this module while it was part of the app (its journal 1024)
    lint {
        checkOnly += setOf("NewApi", "WrongConstant")
        abortOnError = true
    }

    publishing {
        singleVariant("release")
    }
}

// the release aar for builds that cannot include this repository (the app's public mirror)
afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                pom {
                    licenses {
                        license {
                            name.set("GNU General Public License v3.0 only")
                            url.set("https://www.gnu.org/licenses/gpl-3.0.txt")
                            distribution.set("repo")
                        }
                    }
                }
            }
        }
    }
}

dependencies {
    implementation(libs.bouncycastle.tls)

    testImplementation(libs.junit)
    testImplementation(kotlin("test-junit"))
    testImplementation(libs.org.json)
}
