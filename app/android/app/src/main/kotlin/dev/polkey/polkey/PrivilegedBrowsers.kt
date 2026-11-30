package dev.polkey.polkey

import android.content.Context
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo

@RequiresApi(28)
object PrivilegedBrowsers {
    private const val LIST = "privileged_browsers.json"

    fun origin(context: Context, caller: CallingAppInfo): String? {
        if (!caller.isOriginPopulated()) return null
        val allowed = context.assets.open(LIST).bufferedReader().use { it.readText() }
        return try {
            caller.getOrigin(allowed)?.removeSuffix("/")
        } catch (error: IllegalStateException) {
            null
        } catch (error: IllegalArgumentException) {
            null
        }
    }
}
