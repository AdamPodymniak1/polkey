package dev.polkey.testapp

import android.app.Activity
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.util.Base64
import android.util.Log
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

private const val DOMAIN = "polkey.test"
private const val FOREIGN_DOMAIN = "www.kayak.pl"
private const val TAG = "PolkeyTest"

class MainActivity : Activity() {
    private lateinit var log: TextView
    private val manager by lazy { CredentialManager.create(this) }
    private val saved by lazy { getSharedPreferences("passkey", MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 96, 48, 48)
        }
        for ((label, action) in listOf<Pair<String, () -> Unit>>(
            "Create passkey" to { create(DOMAIN) },
            "Sign in" to { signIn(DOMAIN) },
            "Foreign domain (must fail)" to { create(FOREIGN_DOMAIN) },
        )) {
            column.addView(Button(this).apply {
                text = label
                setOnClickListener { action() }
            })
        }
        log = TextView(this).apply { textSize = 14f }
        column.addView(log)
        setContentView(ScrollView(this).apply { addView(column) })
        say("Origin: ${origin()}")
    }

    private fun say(line: String) {
        Log.i(TAG, line)
        log.append("$line\n")
    }

    private fun encode(data: ByteArray): String =
        Base64.encodeToString(data, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun decode(text: String): ByteArray = Base64.decode(text, Base64.URL_SAFE)

    private fun random(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun origin(): String {
        val signing = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo!!
        return "android:apk-key-hash:" + encode(sha256(signing.apkContentsSigners.single().toByteArray()))
    }

    private fun check(label: String, passed: Boolean) = say("${if (passed) "OK" else "FAIL"}  $label")

    private fun checkClientData(response: JSONObject, type: String, challenge: String): ByteArray {
        val raw = decode(response.getString("clientDataJSON"))
        val data = JSONObject(String(raw))
        check("type", data.getString("type") == type)
        check("challenge", data.getString("challenge") == challenge)
        check("origin", data.getString("origin") == origin())
        check("package", data.optString("androidPackageName") == packageName)
        return raw
    }

    private fun create(domain: String) {
        val challenge = encode(random(32))
        val request = JSONObject()
            .put("challenge", challenge)
            .put("rp", JSONObject().put("id", domain).put("name", "Polkey Test"))
            .put("user", JSONObject().put("id", encode(random(16))).put("name", "tester").put("displayName", "Tester"))
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("authenticatorSelection", JSONObject()
                .put("authenticatorAttachment", "platform")
                .put("residentKey", "required")
                .put("userVerification", "required"))
            .put("attestation", "none")
        say("Creating a passkey for $domain")
        manager.createCredentialAsync(this, CreatePublicKeyCredentialRequest(request.toString()), CancellationSignal(), mainExecutor,
            object : CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                override fun onResult(result: CreateCredentialResponse) {
                    if (domain != DOMAIN) return check("foreign domain refused", false)
                    val reply = JSONObject((result as CreatePublicKeyCredentialResponse).registrationResponseJson)
                    val response = reply.getJSONObject("response")
                    checkClientData(response, "webauthn.create", challenge)
                    val authData = decode(response.getString("authenticatorData"))
                    check("domain hash", authData.copyOf(32).contentEquals(sha256(domain.toByteArray())))
                    saved.edit().putString("id", reply.getString("id")).putString("key", response.getString("publicKey")).apply()
                    say("Passkey saved")
                }

                override fun onError(e: CreateCredentialException) {
                    say("${e.javaClass.simpleName}: ${e.type} ${e.message}")
                    if (domain != DOMAIN) say("The foreign domain did not get a passkey")
                }
            })
    }

    private fun signIn(domain: String) {
        val id = saved.getString("id", null) ?: return say("Create a passkey first")
        val challenge = encode(random(32))
        val request = JSONObject()
            .put("challenge", challenge)
            .put("rpId", domain)
            .put("userVerification", "required")
            .put("allowCredentials", JSONArray().put(JSONObject().put("type", "public-key").put("id", id)))
        say("Signing in to $domain")
        val options = GetCredentialRequest(listOf(GetPublicKeyCredentialOption(request.toString())))
        manager.getCredentialAsync(this, options, CancellationSignal(), mainExecutor,
            object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                override fun onResult(result: GetCredentialResponse) {
                    val reply = JSONObject((result.credential as PublicKeyCredential).authenticationResponseJson)
                    val response = reply.getJSONObject("response")
                    val clientData = checkClientData(response, "webauthn.get", challenge)
                    val authData = decode(response.getString("authenticatorData"))
                    check("domain hash", authData.copyOf(32).contentEquals(sha256(domain.toByteArray())))
                    check("user verified", authData[32].toInt() and 0x04 != 0)
                    val key = KeyFactory.getInstance("EC")
                        .generatePublic(X509EncodedKeySpec(decode(saved.getString("key", "")!!)))
                    val verifier = Signature.getInstance("SHA256withECDSA")
                    verifier.initVerify(key)
                    verifier.update(authData + sha256(clientData))
                    check("signature", verifier.verify(decode(response.getString("signature"))))
                }

                override fun onError(e: GetCredentialException) {
                    say("${e.javaClass.simpleName}: ${e.type} ${e.message}")
                }
            })
    }
}
