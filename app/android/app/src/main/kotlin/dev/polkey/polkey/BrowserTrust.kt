package dev.polkey.polkey

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

object BrowserTrust {
    private val browsers = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.brave.browser",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "com.sec.android.app.sbrowser",
        "com.vivaldi.browser",
        "com.opera.browser",
        "com.duckduckgo.mobile.android",
    )

    private val stores = setOf("com.android.vending", "com.sec.android.app.samsungapps")

    fun isTrusted(context: Context, packageName: String): Boolean {
        if (packageName !in browsers) return false
        val manager = context.packageManager
        return try {
            val info = manager.getApplicationInfo(packageName, 0)
            val preinstalled = info.flags and ApplicationInfo.FLAG_SYSTEM != 0
            preinstalled || installer(manager, packageName) in stores
        } catch (error: PackageManager.NameNotFoundException) {
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun installer(manager: PackageManager, packageName: String): String? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            manager.getInstallSourceInfo(packageName).installingPackageName
        } else {
            manager.getInstallerPackageName(packageName)
        }
}
