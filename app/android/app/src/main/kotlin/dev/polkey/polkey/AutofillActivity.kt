package dev.polkey.polkey

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class AutofillActivity : FlutterActivity() {
    companion object {
        const val EXTRA_SITE = "dev.polkey.polkey.SITE"
        const val EXTRA_USERNAME = "dev.polkey.polkey.USERNAME"
        const val EXTRA_USERNAME_IDS = "dev.polkey.polkey.USERNAME_IDS"
        const val EXTRA_PASSWORD_IDS = "dev.polkey.polkey.PASSWORD_IDS"
    }

    private var usb: UsbBridge? = null
    private var system: SystemBridge? = null
    private var channel: MethodChannel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        setResult(Activity.RESULT_CANCELED)
    }

    override fun getDartEntrypointFunctionName(): String = "autofillMain"

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        usb = UsbBridge(this, messenger)
        system = SystemBridge(this, messenger)
        channel = MethodChannel(messenger, "polkey/autofill").also { bridge ->
            bridge.setMethodCallHandler { call, result ->
                when (call.method) {
                    "request" -> result.success(
                        mapOf(
                            "site" to intent.getStringExtra(EXTRA_SITE),
                            "username" to intent.getStringExtra(EXTRA_USERNAME),
                        )
                    )
                    "complete" -> {
                        complete(call.argument<String>("login"), call.argument<String>("password"))
                        result.success(null)
                    }
                    "cancel" -> {
                        setResult(Activity.RESULT_CANCELED)
                        finish()
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            }
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        channel?.setMethodCallHandler(null)
        usb?.dispose()
        system?.dispose()
        channel = null
        usb = null
        system = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    @Suppress("DEPRECATION")
    private fun ids(name: String): List<AutofillId> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(name, AutofillId::class.java) ?: emptyList()
        } else {
            intent.getParcelableArrayListExtra<AutofillId>(name) ?: emptyList()
        }

    @Suppress("DEPRECATION")
    private fun complete(login: String?, password: String?) {
        val passwordIds = ids(EXTRA_PASSWORD_IDS)
        if (login == null || password == null || passwordIds.isEmpty()) {
            finish()
            return
        }
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1)
        presentation.setTextViewText(android.R.id.text1, login)
        val dataset = Dataset.Builder(presentation)
        for (id in ids(EXTRA_USERNAME_IDS)) dataset.setValue(id, AutofillValue.forText(login))
        for (id in passwordIds) dataset.setValue(id, AutofillValue.forText(password))
        val reply = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build())
        setResult(Activity.RESULT_OK, reply)
        finish()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (system?.onActivityResult(requestCode, resultCode, data) == true) return
        super.onActivityResult(requestCode, resultCode, data)
    }
}
