package dev.polkey.polkey

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import android.nfc.tech.IsoDep
import java.io.IOException
import java.util.ArrayDeque

private val KEY_AID = byteArrayOf(0xF0.toByte(), 0x50, 0x4F, 0x4C, 0x4B, 0x45, 0x59, 0x01)
private const val CHUNK = 232
private const val OPEN_TIMEOUT_MS = 60_000L
private const val ABSENT_TIMEOUT_MS = 90_000L
private const val POLL_MS = 25L
private const val FULL_RETRY_MS = 30L
private const val SW_OK = 0x9000
private const val SW_FULL = 0x6985

class NfcBridge(private val activity: Activity, messenger: BinaryMessenger) :
    MethodChannel.MethodCallHandler, EventChannel.StreamHandler {

    private val adapter: NfcAdapter? = NfcAdapter.getDefaultAdapter(activity)
    private val methods = MethodChannel(messenger, "polkey/nfc")
    private val events = EventChannel(messenger, "polkey/nfc/data")
    private val main = Handler(Looper.getMainLooper())
    private val lock = Object()
    private val outbound = ArrayDeque<ByteArray>()
    private var sink: EventChannel.EventSink? = null
    private var pending: MethodChannel.Result? = null
    private var openTimeout: Runnable? = null
    private var absentTimeout: Runnable? = null

    @Volatile
    private var active = false

    init {
        methods.setMethodCallHandler(this)
        events.setStreamHandler(this)
    }

    fun dispose() {
        close()
        methods.setMethodCallHandler(null)
        events.setStreamHandler(null)
    }

    override fun onListen(arguments: Any?, eventSink: EventChannel.EventSink?) {
        sink = eventSink
    }

    override fun onCancel(arguments: Any?) {
        sink = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "available" -> result.success(adapter?.isEnabled == true)
            "open" -> open(result)
            "write" -> write(call.argument<ByteArray>("data"), result)
            "vibrate" -> {
                vibrate()
                result.success(null)
            }
            "close" -> {
                close()
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    private fun open(result: MethodChannel.Result) {
        val nfc = adapter
        if (nfc == null || !nfc.isEnabled) {
            result.error("nfc", "NFC is off or not available on this phone", null)
            return
        }
        close()
        active = true
        pending = result
        val extras = Bundle()
        extras.putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 10_000)
        val flags = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK or NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS
        try {
            nfc.enableReaderMode(activity, { tag -> onTag(tag) }, flags, extras)
        } catch (error: IllegalStateException) {
            close()
            result.error("nfc", "NFC could not be started: ${error.message}", null)
            return
        }
        val timeout = Runnable {
            val waiting = pending ?: return@Runnable
            pending = null
            close()
            waiting.error("nfc", "No key was held to the phone", null)
        }
        openTimeout = timeout
        main.postDelayed(timeout, OPEN_TIMEOUT_MS)
    }

    private fun write(data: ByteArray?, result: MethodChannel.Result) {
        if (!active || data == null) {
            result.error("nfc", "The NFC connection is closed", null)
            return
        }
        synchronized(lock) {
            var offset = 0
            while (offset < data.size) {
                val size = minOf(CHUNK, data.size - offset)
                outbound.add(data.copyOfRange(offset, offset + size))
                offset += size
            }
        }
        result.success(null)
    }

    private fun onTag(tag: Tag) {
        val iso = IsoDep.get(tag) ?: return
        if (!active) return
        var present = false
        try {
            iso.connect()
            iso.timeout = 4000
            val answer = iso.transceive(selectCommand())
            if (status(answer) != SW_OK) return
            present = true
            main.post {
                absentTimeout?.let { main.removeCallbacks(it) }
                absentTimeout = null
                if (active) sink?.success("present")
                openTimeout?.let { main.removeCallbacks(it) }
                openTimeout = null
                pending?.success(null)
                pending = null
            }
            pump(iso)
        } catch (error: IOException) {
            return
        } finally {
            try {
                iso.close()
            } catch (error: IOException) {
                Unit
            }
            if (present && active) main.post { markAbsent() }
        }
    }

    private fun markAbsent() {
        if (!active) return
        sink?.success("lost")
        absentTimeout?.let { main.removeCallbacks(it) }
        val timeout = Runnable {
            if (!active) return@Runnable
            close()
            sink?.endOfStream()
        }
        absentTimeout = timeout
        main.postDelayed(timeout, ABSENT_TIMEOUT_MS)
    }

    private fun pump(iso: IsoDep) {
        while (active && iso.isConnected) {
            var busy = false
            val piece = synchronized(lock) { outbound.peekFirst() }
            if (piece != null) {
                val sw = status(iso.transceive(writeCommand(piece)))
                if (sw == SW_OK) {
                    synchronized(lock) { outbound.pollFirst() }
                    busy = true
                } else if (sw == SW_FULL) {
                    Thread.sleep(FULL_RETRY_MS)
                } else {
                    throw IOException("The key refused a write")
                }
            }
            val reply = iso.transceive(READ_COMMAND)
            if (reply.size < 3 || status(reply) != SW_OK) throw IOException("The key refused a read")
            val size = reply.size - 3
            if (size > 0) {
                val data = reply.copyOfRange(1, 1 + size)
                main.post { if (active) sink?.success(data) }
                busy = true
            }
            if (reply[0].toInt() != 0) busy = true
            if (!busy) Thread.sleep(POLL_MS)
        }
    }

    private fun close() {
        val wasActive = active
        active = false
        openTimeout?.let { main.removeCallbacks(it) }
        absentTimeout?.let { main.removeCallbacks(it) }
        openTimeout = null
        absentTimeout = null
        synchronized(lock) { outbound.clear() }
        pending?.error("nfc", "The NFC connection was closed", null)
        pending = null
        if (wasActive) {
            try {
                adapter?.disableReaderMode(activity)
            } catch (error: IllegalStateException) {
                Unit
            }
        }
    }

    private fun vibrate() {
        val effect = VibrationEffect.createOneShot(150, VibrationEffect.DEFAULT_AMPLITUDE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val manager = activity.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
            manager?.defaultVibrator?.vibrate(effect)
        } else {
            @Suppress("DEPRECATION")
            (activity.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator)?.vibrate(effect)
        }
    }

    private fun status(reply: ByteArray): Int {
        if (reply.size < 2) return 0
        return ((reply[reply.size - 2].toInt() and 0xFF) shl 8) or (reply[reply.size - 1].toInt() and 0xFF)
    }

    private fun selectCommand(): ByteArray =
        byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, KEY_AID.size.toByte()) + KEY_AID + byteArrayOf(0x00)

    private fun writeCommand(piece: ByteArray): ByteArray =
        byteArrayOf(0x80.toByte(), 0x20, 0x00, 0x00, piece.size.toByte()) + piece

    private companion object {
        val READ_COMMAND = byteArrayOf(0x80.toByte(), 0x21, 0x00, 0x00, 0x00)
    }
}
