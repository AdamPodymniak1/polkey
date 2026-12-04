package dev.polkey.polkey

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.domerrors.UnknownError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class PasskeyActivity : FlutterActivity() {
    companion object {
        const val EXTRA_KIND = "dev.polkey.polkey.PASSKEY_KIND"
        const val KIND_CREATE = "create"
        const val KIND_GET = "get"
    }

    private var usb: UsbBridge? = null
    private var nfc: NfcBridge? = null
    private var system: SystemBridge? = null
    private var channel: MethodChannel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        setResult(Activity.RESULT_CANCELED)
    }

    override fun getDartEntrypointFunctionName(): String = "passkeyMain"

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        usb = UsbBridge(this, messenger)
        nfc = NfcBridge(this, messenger)
        system = SystemBridge(this, messenger)
        channel = MethodChannel(messenger, "polkey/passkey").also { bridge ->
            bridge.setMethodCallHandler { call, result ->
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    result.success(refusal("NotSupportedError", "Passkey providers need Android 14."))
                    return@setMethodCallHandler
                }
                when (call.method) {
                    "request" -> result.success(describe())
                    "complete" -> {
                        complete(call.argument<String>("json"))
                        result.success(null)
                    }
                    "fail" -> {
                        fail(call.argument<String>("name"), call.argument<String>("message"))
                        result.success(null)
                    }
                    "cancel" -> {
                        cancel()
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
        nfc?.dispose()
        system?.dispose()
        channel = null
        usb = null
        nfc = null
        system = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    private val creating: Boolean
        get() = intent.getStringExtra(EXTRA_KIND) == KIND_CREATE

    private fun refusal(name: String, message: String): Map<String, Any?> =
        mapOf("errorName" to name, "error" to message)

    @RequiresApi(34)
    private fun describe(): Map<String, Any?> {
        val caller: CallingAppInfo
        val json: String
        val hash: ByteArray?
        if (creating) {
            val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                ?: return refusal("UnknownError", "The request is missing.")
            val credential = request.callingRequest as? CreatePublicKeyCredentialRequest
                ?: return refusal("NotSupportedError", "Only passkeys are supported.")
            caller = request.callingAppInfo
            json = credential.requestJson
            hash = credential.clientDataHash
        } else {
            val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
                ?: return refusal("UnknownError", "The request is missing.")
            val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull()
                ?: return refusal("NotSupportedError", "Only passkeys are supported.")
            caller = request.callingAppInfo
            json = option.requestJson
            hash = option.clientDataHash
        }
        val request = mapOf("kind" to if (creating) KIND_CREATE else KIND_GET, "json" to json)
        if (caller.isOriginPopulated()) {
            val origin = PrivilegedBrowsers.origin(this, caller)
                ?: return refusal("SecurityError", "Polkey does not trust this web browser.")
            return request + mapOf("origin" to origin, "clientDataHash" to hash)
        }
        val origin = AppCaller.origin(caller.signingInfo)
            ?: return refusal("SecurityError", "Polkey cannot identify this app.")
        return request + mapOf(
            "origin" to origin,
            "packageName" to caller.packageName,
            "appName" to AppCaller.label(this, caller.packageName),
            "domains" to AppCaller.verifiedDomains(this, caller.packageName),
        )
    }

    private fun answer(reply: Intent) {
        setResult(Activity.RESULT_OK, reply)
        finish()
    }

    @RequiresApi(34)
    private fun complete(json: String?) {
        if (json == null) {
            fail("UnknownError", "The key returned nothing.")
            return
        }
        val reply = Intent()
        if (creating) {
            PendingIntentHandler.setCreateCredentialResponse(reply, CreatePublicKeyCredentialResponse(json))
        } else {
            PendingIntentHandler.setGetCredentialResponse(reply, GetCredentialResponse(PublicKeyCredential(json)))
        }
        answer(reply)
    }

    private fun domError(name: String?): DomError = when (name) {
        "InvalidStateError" -> InvalidStateError()
        "NotAllowedError" -> NotAllowedError()
        "NotSupportedError" -> NotSupportedError()
        "SecurityError" -> SecurityError()
        else -> UnknownError()
    }

    @RequiresApi(34)
    private fun fail(name: String?, message: String?) {
        if (creating) {
            report(CreatePublicKeyCredentialDomException(domError(name), message))
        } else {
            report(GetPublicKeyCredentialDomException(domError(name), message))
        }
    }

    @RequiresApi(34)
    private fun cancel() {
        if (creating) {
            report(CreateCredentialCancellationException("The user cancelled the request."))
        } else {
            report(GetCredentialCancellationException("The user cancelled the request."))
        }
    }

    @RequiresApi(34)
    private fun report(error: CreateCredentialException) {
        val reply = Intent()
        PendingIntentHandler.setCreateCredentialException(reply, error)
        answer(reply)
    }

    @RequiresApi(34)
    private fun report(error: GetCredentialException) {
        val reply = Intent()
        PendingIntentHandler.setGetCredentialException(reply, error)
        answer(reply)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (system?.onActivityResult(requestCode, resultCode, data) == true) return
        super.onActivityResult(requestCode, resultCode, data)
    }
}
