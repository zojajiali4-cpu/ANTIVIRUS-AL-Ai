plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

// Release signing is enabled only in a protected CI job that supplies all
// four keystore values. Pull-request builds remain unsigned preflight builds.
val releaseStoreFilePath = providers.environmentVariable("ALAI_RELEASE_STORE_FILE").orNull
val releaseStorePassword = providers.environmentVariable("ALAI_RELEASE_STORE_PASSWORD").orNull
val releaseKeyAlias = providers.environmentVariable("ALAI_RELEASE_KEY_ALIAS").orNull
val releaseKeyPassword = providers.environmentVariable("ALAI_RELEASE_KEY_PASSWORD").orNull
val releaseVersionCode = providers.environmentVariable("ALAI_VERSION_CODE").orNull?.toIntOrNull() ?: 5
val releaseVersionName = providers.environmentVariable("ALAI_VERSION_NAME").orNull
    ?.takeIf { it.matches(Regex("[0-9]+\\.[0-9]+\\.[0-9]+")) } ?: "0.4.01"
if (releaseVersionCode <= 0) throw GradleException("ALAI_VERSION_CODE must be a positive integer.")

val releaseSigningConfigured = listOf(
    releaseStoreFilePath,
    releaseStorePassword,
    releaseKeyAlias,
    releaseKeyPassword
).all { !it.isNullOrBlank() }

android {
    namespace = "com.antivirusalai"
    compileSdk = 36
    ndkVersion = "30.0.16248370"
    defaultConfig {
        applicationId = "com.antivirusalai"
        minSdk = 26
        targetSdk = 36
        versionCode = releaseVersionCode
        versionName = releaseVersionName
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("String", "ALAI_API_BASE_URL", "\"https://antivirus-al-ai-api.zojajiali4.workers.dev\"")
        buildConfigField("String", "ALAI_MONTHLY_PRODUCT_ID", "\"alai_plus_monthly\"")
        buildConfigField("String", "ALAI_QUARTERLY_PRODUCT_ID", "\"alai_plus_quarterly\"")
        buildConfigField("String", "ALAI_ANNUAL_PRODUCT_ID", "\"alai_plus_annual\"")
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
        externalNativeBuild {
            cmake {
                cppFlags += listOf("-std=c++17")
            }
        }
    }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging { resources { excludes += "/META-INF/{AL2.0,LGPL2.1}" } }
    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }
    signingConfigs {
        if (releaseSigningConfigured) {
            create("publisherRelease") {
                storeFile = file(requireNotNull(releaseStoreFilePath))
                storePassword = requireNotNull(releaseStorePassword)
                keyAlias = requireNotNull(releaseKeyAlias)
                keyPassword = requireNotNull(releaseKeyPassword)
            }
        }
    }
    buildTypes {
        getByName("release") {
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("publisherRelease")
            }
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation(libs.androidx.activity.compose)
    implementation(libs.poolakey)
    implementation("androidx.documentfile:documentfile:1.0.1")
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    implementation(libs.androidx.compose.animation.core)
    implementation("androidx.lifecycle:lifecycle-livedata-ktx:2.9.4")
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    debugImplementation(libs.androidx.compose.ui.tooling)
    testImplementation(libs.junit)
    testImplementation("org.json:json:20240303")
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
}
