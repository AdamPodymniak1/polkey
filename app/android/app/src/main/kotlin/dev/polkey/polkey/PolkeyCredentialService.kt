package dev.polkey.polkey

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.util.concurrent.atomic.AtomicInteger

@RequiresApi(34)
class PolkeyCredentialService : CredentialProviderService() {
    private val requests = AtomicInteger()

    private fun screen(kind: String): PendingIntent {
        val intent = Intent(this, PasskeyActivity::class.java)
            .putExtra(PasskeyActivity.EXTRA_KIND, kind)
        return PendingIntent.getActivity(
            applicationContext,
            requests.incrementAndGet(),
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun served(caller: CallingAppInfo?): Boolean = when {
        caller == null -> true
        caller.isOriginPopulated() -> PrivilegedBrowsers.origin(this, caller) != null
        else -> AppCaller.verifiedDomains(this, caller.packageName).isNotEmpty()
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        try {
            val supported = request is BeginCreatePublicKeyCredentialRequest &&
                served(request.callingAppInfo)
            val response = BeginCreateCredentialResponse.Builder()
            if (supported) {
                response.addCreateEntry(
                    CreateEntry.Builder(getString(R.string.passkey_account), screen(PasskeyActivity.KIND_CREATE))
                        .setDescription(getString(R.string.passkey_description))
                        .build()
                )
            }
            callback.onResult(response.build())
        } catch (error: Exception) {
            callback.onError(CreateCredentialUnknownException(error.message))
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        try {
            val response = BeginGetCredentialResponse.Builder()
            if (served(request.callingAppInfo)) {
                val option = request.beginGetCredentialOptions
                    .filterIsInstance<BeginGetPublicKeyCredentialOption>()
                    .firstOrNull()
                if (option != null) {
                    response.addCredentialEntry(
                        PublicKeyCredentialEntry.Builder(
                            applicationContext,
                            getString(R.string.passkey_account),
                            screen(PasskeyActivity.KIND_GET),
                            option,
                        )
                            .setDisplayName(getString(R.string.passkey_description))
                            .build()
                    )
                }
            }
            callback.onResult(response.build())
        } catch (error: Exception) {
            callback.onError(GetCredentialUnknownException(error.message))
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }
}
