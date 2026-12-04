import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:polkey/session/device_session.dart';
import 'package:polkey/transport/nfc_transport.dart';
import 'package:polkey/transport/transport.dart';

import 'fake_device.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const methods = MethodChannel('polkey/nfc');
  const events = EventChannel('polkey/nfc/data');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  late List<MethodCall> calls;
  late MockStreamHandlerEventSink? sink;
  late String? openError;

  setUp(() {
    calls = [];
    sink = null;
    openError = null;
    messenger.setMockMethodCallHandler(methods, (call) async {
      calls.add(call);
      switch (call.method) {
        case 'available':
          return true;
        case 'open':
          if (openError != null) throw PlatformException(code: 'nfc', message: openError);
          return null;
        default:
          return null;
      }
    });
    messenger.setMockStreamHandler(
        events,
        MockStreamHandler.inline(
          onListen: (arguments, eventSink) => sink = eventSink,
          onCancel: (arguments) => sink = null,
        ));
  });

  tearDown(() {
    messenger.setMockMethodCallHandler(methods, null);
    messenger.setMockStreamHandler(events, null);
  });

  test('NFC availability follows the platform answer', () async {
    expect(await NfcTransport.available(), isTrue);
    messenger.setMockMethodCallHandler(methods, null);
    expect(await NfcTransport.available(), isFalse);
  });

  test('a failed start becomes a transport error', () async {
    openError = 'No key was held to the phone';
    await expectLater(
        NfcTransport.open(),
        throwsA(isA<TransportException>()
            .having((e) => e.message, 'message', 'No key was held to the phone')));
  });

  test('lines are written with a newline and read back whole', () async {
    final transport = await NfcTransport.open();
    expect(transport.isNfc, isTrue);
    expect(transport.isBluetooth, isFalse);
    final received = <String>[];
    transport.lines.listen(received.add);

    await transport.write('DH_INIT:00');
    final write = calls.lastWhere((c) => c.method == 'write');
    expect(utf8.decode((write.arguments as Map)['data'] as List<int>), 'DH_INIT:00\n');

    sink!.success(Uint8List.fromList(utf8.encode('ENC:ab')));
    sink!.success(Uint8List.fromList(utf8.encode('cd\nENC:ef\n')));
    await Future<void>.delayed(Duration.zero);
    expect(received, ['ENC:abcd', 'ENC:ef']);
    await transport.close();
    expect(calls.map((c) => c.method), contains('close'));
    await expectLater(transport.write('x'), throwsA(isA<TransportException>()));
  });

  test('losing and regaining the key is reported and shown to the user', () async {
    final transport = await NfcTransport.open();
    final session = DeviceSession(MemoryPinStore(), handshakeTimeout: const Duration(milliseconds: 200));
    await session.attach(transport);
    expect(session.isNfc, isTrue);
    expect(session.isWireless, isTrue);
    expect(session.linkHint, isNull);

    sink!.success('lost');
    await Future<void>.delayed(Duration.zero);
    expect(transport.present.value, isFalse);
    expect(session.linkHint, isNotNull);

    sink!.success('present');
    await Future<void>.delayed(Duration.zero);
    expect(session.linkHint, isNull);
    await session.detach();
  });

  test('the phone vibrates when the key may be taken away, but only over NFC', () async {
    final transport = await NfcTransport.open();
    final session = DeviceSession(MemoryPinStore(), handshakeTimeout: const Duration(milliseconds: 200));
    await session.signalRemovable();
    expect(calls.where((c) => c.method == 'vibrate'), isEmpty);
    await session.attach(transport);
    await session.signalRemovable();
    expect(calls.where((c) => c.method == 'vibrate').length, 1);
    await session.detach();
  });
}
