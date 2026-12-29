import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val localProps = Properties().apply {
    val f = rootProject.file("local.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
fun cfgProp(name: String): String? =
    System.getenv(name)?.takeIf { it.isNotBlank() } ?: localProps.getProperty(name)?.takeIf { it.isNotBlank() }

android {
    namespace = "com.btproximity"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.btproximity"
        minSdk = 26
        targetSdk = 35
        versionCode = 58
        versionName = "3.39"
    }
    signingConfigs {
        create("release") {
            val ksPath = cfgProp("BTP_KEYSTORE_PATH")
            if (ksPath != null && file(ksPath).exists()) {
                storeFile = file(ksPath)
                storePassword = cfgProp("BTP_KEYSTORE_PASSWORD")
                keyAlias = cfgProp("BTP_KEY_ALIAS")
                keyPassword = cfgProp("BTP_KEY_PASSWORD")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            val relCfg = signingConfigs.getByName("release")
            signingConfig = if (relCfg.storeFile != null) relCfg else signingConfigs.getByName("debug")
        }
    }
    gradle.taskGraph.whenReady {
        val packagingRelease = allTasks.any {
            it.name in setOf("packageRelease", "bundleRelease", "assembleRelease")
        }
        val relCfg = signingConfigs.getByName("release")
        if (packagingRelease && relCfg.storeFile == null && cfgProp("BTP_ALLOW_DEBUG_RELEASE_SIGNING") != "1") {
            throw org.gradle.api.GradleException("Release signing keystore is required (set BTP_KEYSTORE_PATH or BTP_ALLOW_DEBUG_RELEASE_SIGNING=1).")
        }
    }
    buildFeatures {
        compose = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    testImplementation("junit:junit:4.13.2")
}
