plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.rust.android)
    `maven-publish`
}

// the module's group only: the root project is also named ktcalls, and two cn.ellerotta.ktcalls:ktcalls in the app's
// composite leave the dependency unresolved
group = "cn.ellerotta.ktcalls"

android {
    namespace = "cn.ellerotta.ktcalls"
    compileSdk = 37
    ndkVersion = "29.0.14206865"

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

// the rust of srtp (src/main/rust, journal 0011): the four android abis into the aar by rust-android-gradle, as miogram's
// core/pixels builds its own
val cargoBinary = providers.gradleProperty("cargo").orNull
    ?: System.getenv("CARGO")
    ?: File(System.getProperty("user.home"), ".cargo/bin/cargo").takeIf { it.exists() }?.path
    ?: "cargo"
val cargoOutput = providers.environmentVariable("CARGO_TARGET_DIR").orNull
    ?: layout.buildDirectory.dir("cargo").get().asFile.path

cargo {
    module = "src/main/rust"
    libname = "ktcalls"
    targets = listOf("arm", "arm64", "x86", "x86_64")
    profile = "release"
    pythonCommand = "python3"
    cargoCommand = cargoBinary
    targetDirectory = cargoOutput
    extraCargoBuildArguments = listOf("--locked", "--lib", "--target-dir", cargoOutput)
}

// the host's build of the same library for the jvm tests only: a task of its own, which no apk, aar or publication
// depends on, so the host library never goes into one
val hostLibrary = File(cargoOutput, "release/" + System.mapLibraryName("ktcalls"))
val cargoHostLibrary = tasks.register<Exec>("cargoHostLibrary") {
    workingDir = file("src/main/rust")
    commandLine(cargoBinary, "build", "--release", "--locked", "--lib", "--target-dir", cargoOutput)
    inputs.dir("src/main/rust/src")
    inputs.files("src/main/rust/Cargo.toml", "src/main/rust/Cargo.lock")
    outputs.file(hostLibrary)
}

tasks.withType<Test>().configureEach {
    dependsOn(cargoHostLibrary)
    inputs.file(hostLibrary).withPathSensitivity(PathSensitivity.NONE)
    systemProperty("ktcalls.library", hostLibrary.path)
}

dependencies {
    implementation(libs.bouncycastle.tls)

    testImplementation(libs.junit)
    testImplementation(kotlin("test-junit"))
    testImplementation(libs.org.json)
}
