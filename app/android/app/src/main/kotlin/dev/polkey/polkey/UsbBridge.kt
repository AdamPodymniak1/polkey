package dev.polkey.polkey

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

private const val VENDOR_ID = 0x303A
private const val ACTION_PERMISSION = "dev.polkey.polkey.USB_PERMISSION"
private const val SET_LINE_CODING = 0x20
private const val SET_CONTROL_LINE_STATE = 0x22
private const val CLASS_REQUEST_OUT = 0x21
private const val WRITE_CHUNK = 4096

private class CdcPorts(
    val control: UsbInterface,
    val data: UsbInterface,
    val input: UsbEndpoint,
    val output: UsbEndpoint,
)

private class Link(val device: UsbDevice, val connection: UsbDeviceConnection, val ports: CdcPorts) {
    @Volatile
    var open = true
    var reader: Thread? = null
}

class UsbBridge(private val activity: Activity, messenger: BinaryMessenger) :
    MethodChannel.MethodCallHandler, EventChannel.StreamHandler {

    private val manager = activity.getSystemService(Context.USB_SERVICE) as UsbManager
    private val methods = MethodChannel(messenger, "polkey/usb")
    private val events = EventChannel(messenger, "polkey/usb/data")
    private val main = Handler(Looper.getMainLooper())
    private val writer = Executors.newSingleThreadExecutor()
    private var sink: EventChannel.EventSink? = null
    private var link: Link? = null
    private var pending: MethodChannel.Result? = null
    private var pendingDevice: String? = null

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                ACTION_PERMISSION -> permissionAnswered()
                UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                    val current = link ?: return
                    if (!manager.deviceList.containsKey(current.device.deviceName)) lost(current)
                }
            }
        }
    }

    init {
        val filter = IntentFilter(ACTION_PERMISSION)
        filter.addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activity.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            activity.registerReceiver(receiver, filter)
        }
        methods.setMethodCallHandler(this)
        events.setStreamHandler(this)
    }

    fun dispose() {
        close()
        activity.unregisterReceiver(receiver)
        methods.setMethodCallHandler(null)
        events.setStreamHandler(null)
        writer.shutdown()
    }

    override fun onListen(arguments: Any?, eventSink: EventChannel.EventSink?) {
        sink = eventSink
    }

    override fun onCancel(arguments: Any?) {
        sink = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "list" -> result.success(
                manager.deviceList.values
                    .filter { it.vendorId == VENDOR_ID && findPorts(it) != null }
                    .map { mapOf("id" to it.deviceName, "name" to (it.productName ?: "Polkey")) }
            )
            "open" -> requestOpen(call.argument<String>("id"), result)
            "write" -> write(call.argument<ByteArray>("data"), result)
            "close" -> {
                close()
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    private fun requestOpen(id: String?, result: MethodChannel.Result) {
        val device = manager.deviceList[id]
        if (device == null || device.vendorId != VENDOR_ID) {
            result.error("usb", "The device is no longer connected", null)
            return
        }
        if (manager.hasPermission(device)) {
            openNow(device, result)
            return
        }
        pending?.error("usb", "Superseded by another request", null)
        pending = result
        pendingDevice = device.deviceName
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
        val intent = Intent(ACTION_PERMISSION).setPackage(activity.packageName)
        manager.requestPermission(device, PendingIntent.getBroadcast(activity, 0, intent, flags))
    }

    private fun permissionAnswered() {
        val result = pending ?: return
        val device = manager.deviceList[pendingDevice]
        pending = null
        pendingDevice = null
        if (device != null && manager.hasPermission(device)) {
            openNow(device, result)
        } else {
            result.error("usb", "USB permission was not granted", null)
        }
    }

    private fun findPorts(device: UsbDevice): CdcPorts? {
        var control: UsbInterface? = null
        for (index in 0 until device.interfaceCount) {
            val candidate = device.getInterface(index)
            if (candidate.interfaceClass == UsbConstants.USB_CLASS_COMM) control = candidate
            if (candidate.interfaceClass != UsbConstants.USB_CLASS_CDC_DATA) continue
            var input: UsbEndpoint? = null
            var output: UsbEndpoint? = null
            for (number in 0 until candidate.endpointCount) {
                val endpoint = candidate.getEndpoint(number)
                if (endpoint.type != UsbConstants.USB_ENDPOINT_XFER_BULK) continue
                if (endpoint.direction == UsbConstants.USB_DIR_IN) input = endpoint else output = endpoint
            }
            val owner = control
            if (owner != null && input != null && output != null) {
                return CdcPorts(owner, candidate, input, output)
            }
        }
        return null
    }

    private fun openNow(device: UsbDevice, result: MethodChannel.Result) {
        close()
        val ports = findPorts(device)
        val connection = if (ports != null) manager.openDevice(device) else null
        if (ports == null || connection == null) {
            result.error("usb", "Could not open the USB device", null)
            return
        }
        if (!connection.claimInterface(ports.control, true) || !connection.claimInterface(ports.data, true)) {
            connection.close()
            result.error("usb", "The serial interface is in use", null)
            return
        }
        val lineCoding = byteArrayOf(0x00, 0xC2.toByte(), 0x01, 0x00, 0x00, 0x00, 0x08)
        connection.controlTransfer(
            CLASS_REQUEST_OUT, SET_LINE_CODING, 0, ports.control.id, lineCoding, lineCoding.size, 1000
        )
        connection.controlTransfer(CLASS_REQUEST_OUT, SET_CONTROL_LINE_STATE, 1, ports.control.id, null, 0, 1000)
        val opened = Link(device, connection, ports)
        link = opened
        opened.reader = Thread { readLoop(opened) }.also { it.start() }
        result.success(null)
    }

    private fun readLoop(current: Link) {
        val buffer = ByteArray(current.ports.input.maxPacketSize * 64)
        while (current.open) {
            val count = current.connection.bulkTransfer(current.ports.input, buffer, buffer.size, 100)
            if (count > 0) {
                val chunk = buffer.copyOf(count)
                main.post { if (link === current) sink?.success(chunk) }
            } else if (count < 0) {
                try {
                    Thread.sleep(5)
                } catch (error: InterruptedException) {
                    return
                }
            }
        }
    }

    private fun write(data: ByteArray?, result: MethodChannel.Result) {
        val current = link
        if (current == null || data == null) {
            result.error("usb", "The USB connection is closed", null)
            return
        }
        writer.execute {
            var offset = 0
            while (current.open && offset < data.size) {
                val size = minOf(WRITE_CHUNK, data.size - offset)
                val sent = current.connection.bulkTransfer(current.ports.output, data, offset, size, 2000)
                if (sent <= 0) break
                offset += sent
            }
            val complete = offset == data.size
            main.post {
                if (complete) result.success(null) else result.error("usb", "USB write failed", null)
            }
        }
    }

    private fun lost(current: Link) {
        if (link !== current) return
        close()
        sink?.endOfStream()
    }

    private fun close() {
        val current = link ?: return
        link = null
        current.open = false
        current.reader?.join(500)
        writer.execute {
            current.connection.controlTransfer(
                CLASS_REQUEST_OUT, SET_CONTROL_LINE_STATE, 0, current.ports.control.id, null, 0, 500
            )
            current.connection.releaseInterface(current.ports.data)
            current.connection.releaseInterface(current.ports.control)
            current.connection.close()
        }
    }
}
