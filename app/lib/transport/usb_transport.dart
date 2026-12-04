import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';

import 'line_buffer.dart';
import 'transport.dart';

class UsbDeviceEntry {
  const UsbDeviceEntry(this.id, this.name);
  final String id;
  final String name;
}

class UsbTransport implements LineTransport {
  UsbTransport._(this.label);

  static const MethodChannel _methods = MethodChannel('polkey/usb');
  static const EventChannel _events = EventChannel('polkey/usb/data');

  @override
  final String label;
  @override
  bool get isBluetooth => false;
  @override
  bool get isNfc => false;

  final StreamController<String> _lines = StreamController<String>();
  final LineBuffer _buffer = LineBuffer();
  StreamSubscription<dynamic>? _data;
  bool _closed = false;

  static Future<List<UsbDeviceEntry>> list() async {
    final devices = await _methods.invokeListMethod<Map<dynamic, dynamic>>('list') ?? [];
    return devices
        .map((d) => UsbDeviceEntry(d['id'] as String, (d['name'] as String?) ?? 'Polkey'))
        .toList();
  }

  static Future<UsbTransport> open(UsbDeviceEntry device) async {
    final transport = UsbTransport._(device.name);
    transport._data = _events.receiveBroadcastStream().listen(
      (event) {
        for (final line in transport._buffer.add(event as Uint8List)) {
          if (!transport._lines.isClosed) transport._lines.add(line);
        }
      },
      onDone: transport.close,
      onError: (_) => transport.close(),
    );
    try {
      await _methods.invokeMethod<void>('open', {'id': device.id});
    } on PlatformException catch (error) {
      await transport.close();
      throw TransportException(error.message ?? 'Could not open the USB device');
    }
    return transport;
  }

  @override
  Stream<String> get lines => _lines.stream;

  @override
  Future<void> write(String line) async {
    if (_closed) throw const TransportException('The USB connection is closed');
    try {
      await _methods.invokeMethod<void>('write', {'data': utf8.encode('$line\n')});
    } on PlatformException catch (error) {
      throw TransportException(error.message ?? 'USB write failed');
    }
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    try {
      await _methods.invokeMethod<void>('close');
    } on PlatformException {
      return;
    } finally {
      await _data?.cancel();
      unawaited(_lines.close());
    }
  }
}
