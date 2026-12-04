import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:universal_ble/universal_ble.dart';

import 'line_buffer.dart';
import 'transport.dart';

const String polkeyService = '1f58e6d8-7ced-4bae-9a84-469113d44da4';
const String polkeyInput = '1f58e6d9-7ced-4bae-9a84-469113d44da4';
const String polkeyOutput = '1f58e6da-7ced-4bae-9a84-469113d44da4';

class BleTransport implements LineTransport {
  BleTransport._(this._deviceId, this.label);

  final String _deviceId;
  @override
  final String label;
  @override
  bool get isBluetooth => true;
  @override
  bool get isNfc => false;

  final StreamController<String> _lines = StreamController<String>();
  final LineBuffer _buffer = LineBuffer();
  StreamSubscription<Uint8List>? _values;
  StreamSubscription<bool>? _connection;
  int _chunk = 20;
  bool _closed = false;

  static Future<BleTransport> connect(String deviceId, String name) async {
    final transport = BleTransport._(deviceId, name);
    try {
      await UniversalBle.connect(deviceId, timeout: const Duration(seconds: 20));
      if (BleCapabilities.hasSystemPairingApi &&
          !(await UniversalBle.isPaired(deviceId) ?? false)) {
        await UniversalBle.pair(deviceId, timeout: const Duration(seconds: 60));
      }
      try {
        final mtu = await UniversalBle.requestMtu(deviceId, 515);
        transport._chunk = max(20, min(512, mtu - 3));
      } on Object {
        transport._chunk = 20;
      }
      final services = await UniversalBle.discoverServices(deviceId);
      if (!services.any((s) => s.uuid.toLowerCase() == polkeyService)) {
        throw const TransportException('This device does not offer the Polkey service');
      }
      transport._values = UniversalBle.characteristicValueStream(
              deviceId, polkeyOutput, serviceId: polkeyService)
          .listen((value) {
        for (final line in transport._buffer.add(value)) {
          if (!transport._lines.isClosed) transport._lines.add(line);
        }
      });
      await UniversalBle.subscribeNotifications(deviceId, polkeyService, polkeyOutput);
      transport._connection = UniversalBle.connectionStream(deviceId).listen((connected) {
        if (!connected) transport.close();
      });
      return transport;
    } on Object catch (error) {
      await transport.close();
      if (error is TransportException) rethrow;
      throw TransportException('Bluetooth connection failed: $error');
    }
  }

  @override
  Stream<String> get lines => _lines.stream;

  @override
  Future<void> write(String line) async {
    final data = Uint8List.fromList(utf8.encode('$line\n'));
    for (var offset = 0; offset < data.length; offset += _chunk) {
      final part = Uint8List.sublistView(data, offset, min(offset + _chunk, data.length));
      for (var attempt = 0;; attempt++) {
        if (_closed) throw const TransportException('The Bluetooth connection is closed');
        try {
          await UniversalBle.write(_deviceId, polkeyService, polkeyInput, part);
          break;
        } on Object catch (error) {
          if (attempt >= 5) {
            await close();
            throw TransportException('Bluetooth write failed: $error');
          }
          await Future<void>.delayed(Duration(milliseconds: 100 * (attempt + 1)));
        }
      }
    }
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _values?.cancel();
    await _connection?.cancel();
    try {
      await UniversalBle.disconnect(_deviceId);
    } on Object {
      return;
    } finally {
      unawaited(_lines.close());
    }
  }
}
