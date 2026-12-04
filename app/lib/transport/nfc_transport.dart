import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'line_buffer.dart';
import 'transport.dart';

class NfcTransport implements LineTransport {
  NfcTransport._();

  static const MethodChannel _methods = MethodChannel('polkey/nfc');
  static const EventChannel _events = EventChannel('polkey/nfc/data');

  @override
  String get label => 'NFC';
  @override
  bool get isBluetooth => false;
  @override
  bool get isNfc => true;

  final ValueNotifier<bool> present = ValueNotifier<bool>(true);
  final StreamController<String> _lines = StreamController<String>();
  final LineBuffer _buffer = LineBuffer();
  StreamSubscription<dynamic>? _data;
  bool _closed = false;

  static Future<bool> available() async {
    try {
      return await _methods.invokeMethod<bool>('available') ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  static Future<void> vibrate() async {
    try {
      await _methods.invokeMethod<void>('vibrate');
    } on MissingPluginException {
      return;
    } on PlatformException {
      return;
    }
  }

  static Future<NfcTransport> open() async {
    final transport = NfcTransport._();
    transport._data = _events.receiveBroadcastStream().listen(
      transport._onEvent,
      onDone: transport.close,
      onError: (_) => transport.close(),
    );
    try {
      await _methods.invokeMethod<void>('open');
    } on PlatformException catch (error) {
      await transport.close();
      throw TransportException(error.message ?? 'Could not start NFC');
    }
    return transport;
  }

  void _onEvent(dynamic event) {
    if (event is Uint8List) {
      for (final line in _buffer.add(event)) {
        if (!_lines.isClosed) _lines.add(line);
      }
    } else if (event == 'present') {
      present.value = true;
    } else if (event == 'lost') {
      present.value = false;
    }
  }

  @override
  Stream<String> get lines => _lines.stream;

  @override
  Future<void> write(String line) async {
    if (_closed) throw const TransportException('The NFC connection is closed');
    try {
      await _methods.invokeMethod<void>('write', {'data': utf8.encode('$line\n')});
    } on PlatformException catch (error) {
      throw TransportException(error.message ?? 'NFC write failed');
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
