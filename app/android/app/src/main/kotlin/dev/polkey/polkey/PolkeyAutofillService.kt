package dev.polkey.polkey

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import java.util.concurrent.atomic.AtomicInteger

class PolkeyAutofillService : AutofillService() {
    @Suppress("DEPRECATION")
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val client = structure?.activityComponent?.packageName
        val form = if (structure != null && client != null && BrowserTrust.isTrusted(this, client)) {
            LoginForm.find(structure)
        } else {
            null
        }
        if (form == null) {
            callback.onSuccess(null)
            return
        }

        val intent = Intent(this, AutofillActivity::class.java)
            .putExtra(AutofillActivity.EXTRA_SITE, form.site)
            .putExtra(AutofillActivity.EXTRA_USERNAME, form.usernames.firstNotNullOfOrNull { it.value } ?: "")
            .putParcelableArrayListExtra(AutofillActivity.EXTRA_USERNAME_IDS, ArrayList(form.usernames.map { it.id }))
            .putParcelableArrayListExtra(AutofillActivity.EXTRA_PASSWORD_IDS, ArrayList(form.passwords.map { it.id }))
        var flags = PendingIntent.FLAG_CANCEL_CURRENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) flags = flags or PendingIntent.FLAG_MUTABLE
        val sender = PendingIntent.getActivity(this, requests.incrementAndGet(), intent, flags).intentSender

        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1)
        presentation.setTextViewText(android.R.id.text1, "Polkey: " + form.site)
        val dataset = Dataset.Builder(presentation)
        for (field in form.usernames + form.passwords) dataset.setValue(field.id, null)
        dataset.setAuthentication(sender)
        callback.onSuccess(FillResponse.Builder().addDataset(dataset.build()).build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    private companion object {
        val requests = AtomicInteger()
    }
}
