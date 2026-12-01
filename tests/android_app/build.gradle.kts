plugins {
    id("com.android.application") version "9.3.1"
}

android {
    namespace = "dev.polkey.testapp"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.polkey.testapp"
        minSdk = 34
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("androidx.credentials:credentials:1.6.0")
}
