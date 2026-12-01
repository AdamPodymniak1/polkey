package dev.polkey.polkey

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import android.util.Base64
import androidx.annotation.RequiresApi
import java.security.MessageDigest

@RequiresApi(31)
object AppCaller {
    private const val ORIGIN = "android:apk-key-hash:"

    fun origin(signing: SigningInfo): String? {
        if (signing.hasMultipleSigners()) return null
        val signer = signing.apkContentsSigners?.singleOrNull() ?: return null
        val hash = MessageDigest.getInstance("SHA-256").digest(signer.toByteArray())
        return ORIGIN + Base64.encodeToString(hash, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    fun verifiedDomains(context: Context, packageName: String): List<String> {
        val manager = context.getSystemService(DomainVerificationManager::class.java) ?: return emptyList()
        val state = try {
            manager.getDomainVerificationUserState(packageName)
        } catch (error: PackageManager.NameNotFoundException) {
            null
        } ?: return emptyList()
        return state.hostToStateMap
            .filterValues { it == DomainVerificationUserState.DOMAIN_STATE_VERIFIED }
            .keys
            .sorted()
    }

    fun label(context: Context, packageName: String): String = try {
        val packages = context.packageManager
        packages.getApplicationLabel(packages.getApplicationInfo(packageName, 0)).toString()
    } catch (error: PackageManager.NameNotFoundException) {
        packageName
    }
}
