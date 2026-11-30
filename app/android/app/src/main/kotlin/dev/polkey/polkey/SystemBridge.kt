package dev.polkey.polkey

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.credentials.CredentialManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.Settings
import android.view.autofill.AutofillManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream

private const val REQUEST_SAVE = 7101
private const val REQUEST_OPEN = 7102
private const val CLIPBOARD_MS = 30000L
private const val MAX_FILE_BYTES = 600 * 1024
private val clipboardHandler = Handler(Looper.getMainLooper())

class SystemBridge(private val activity: Activity, messenger: BinaryMessenger) : MethodChannel.MethodCallHandler {
    private val channel = MethodChannel(messenger, "polkey/system")
    private var pending: MethodChannel.Result? = null
    private var content: String? = null

    init {
        channel.setMethodCallHandler(this)
    }

    fun dispose() {
        channel.setMethodCallHandler(null)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "copySecret" -> {
                copySecret(call.argument<String>("text") ?: "")
                result.success(null)
            }
            "saveText" -> {
                val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE, call.argument<String>("name"))
                content = call.argument<String>("content")
                launch(intent, REQUEST_SAVE, result)
            }
            "openText" -> {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("*/*")
                launch(intent, REQUEST_OPEN, result)
            }
            "autofillEnabled" -> {
                val manager = activity.getSystemService(AutofillManager::class.java)
                result.success(manager?.hasEnabledAutofillServices() == true)
            }
            "openAutofillSettings" -> {
                val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE)
                    .setData(Uri.parse("package:" + activity.packageName))
                try {
                    activity.startActivity(intent)
                    result.success(null)
                } catch (error: ActivityNotFoundException) {
                    result.error("system", "Autofill settings are not available", null)
                }
            }
            "passkeyProviderState" -> result.success(passkeyProviderState())
            "openPasskeySettings" -> {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    result.error("system", "Passkey providers need Android 14", null)
                    return
                }
                val intent = Intent(Settings.ACTION_CREDENTIAL_PROVIDER)
                    .setData(Uri.parse("package:" + activity.packageName))
                try {
                    activity.startActivity(intent)
                    result.success(null)
                } catch (error: ActivityNotFoundException) {
                    result.error("system", "Passkey provider settings are not available", null)
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun passkeyProviderState(): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return "unsupported"
        val manager = activity.getSystemService(CredentialManager::class.java) ?: return "unsupported"
        return try {
            val component = ComponentName(activity, PolkeyCredentialService::class.java)
            if (manager.isEnabledCredentialProviderService(component)) "enabled" else "disabled"
        } catch (error: RuntimeException) {
            "unknown"
        }
    }

    private fun launch(intent: Intent, code: Int, result: MethodChannel.Result) {
        if (pending != null) {
            result.error("system", "Another file dialog is open", null)
            return
        }
        pending = result
        try {
            activity.startActivityForResult(intent, code)
        } catch (error: ActivityNotFoundException) {
            pending = null
            content = null
            result.error("system", "No file picker is available", null)
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != REQUEST_SAVE && requestCode != REQUEST_OPEN) return false
        val result = pending ?: return true
        val text = content
        pending = null
        content = null
        val target = if (resultCode == Activity.RESULT_OK) data?.data else null
        try {
            if (requestCode == REQUEST_SAVE) {
                if (target == null || text == null) {
                    result.success(false)
                    return true
                }
                val stream = activity.contentResolver.openOutputStream(target, "wt")
                    ?: throw IllegalStateException("The file cannot be written")
                stream.use { it.write(text.toByteArray(Charsets.UTF_8)) }
                result.success(true)
            } else {
                result.success(if (target == null) null else read(target))
            }
        } catch (error: Exception) {
            result.error("system", error.message ?: "File access failed", null)
        }
        return true
    }

    private fun read(source: Uri): String {
        val stream = activity.contentResolver.openInputStream(source)
            ?: throw IllegalStateException("The file cannot be read")
        stream.use { input ->
            val collected = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                collected.write(buffer, 0, count)
                if (collected.size() > MAX_FILE_BYTES) throw IllegalStateException("The file is too large")
            }
            return collected.toString("UTF-8")
        }
    }

    private fun copySecret(text: String) {
        val clipboard = activity.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Polkey", text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val extras = PersistableBundle()
            val key = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ClipDescription.EXTRA_IS_SENSITIVE
            } else {
                "android.content.extra.IS_SENSITIVE"
            }
            extras.putBoolean(key, true)
            clip.description.extras = extras
        }
        clipboard.setPrimaryClip(clip)
        clipboardHandler.removeCallbacksAndMessages(null)
        clipboardHandler.postDelayed({
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }, CLIPBOARD_MS)
    }
}
