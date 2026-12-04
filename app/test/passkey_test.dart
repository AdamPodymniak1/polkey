import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:polkey/passkey/passkey_screen.dart';
import 'package:polkey/protocol/tunnel.dart';
import 'package:polkey/session/device_session.dart';
import 'package:polkey/session/models.dart';
import 'package:polkey/ui/settings_tab.dart';
import 'package:polkey/webauthn/cbor.dart';
import 'package:polkey/webauthn/ctap.dart';
import 'package:polkey/webauthn/provider.dart';
import 'package:polkey/webauthn/rp.dart';

import 'fake_device.dart';

class SoftKey {
  SoftKey._(this._process, this._lines);
  final Process _process;
  final StreamIterator<String> _lines;
  final List<Uint8List> requests = [];

  static Future<SoftKey> start(Map<String, Object?> settings) async {
    final repository = Platform.environment['POLKEY_REPO'] ?? '..';
    final process = await Process.start(
        'node', ['$repository/tests/extension/soft_bridge.js', jsonEncode(settings)]);
    process.stderr.transform(utf8.decoder).listen(stderr.write);
    final lines = StreamIterator(
        process.stdout.transform(utf8.decoder).transform(const LineSplitter()));
    return SoftKey._(process, lines);
  }

  Future<Map<String, dynamic>> ask(Map<String, Object?> message) async {
    _process.stdin.writeln(jsonEncode(message));
    if (!await _lines.moveNext()) throw StateError('the software key stopped');
    return jsonDecode(_lines.current) as Map<String, dynamic>;
  }

  Future<Uint8List> transport(Uint8List request) async {
    requests.add(request);
    final reply = await ask({'data': base64.encode(request)});
    return base64.decode(reply['data'] as String);
  }

  Future<bool> verify(String spki, List<int> data, String signature, int algorithm) async {
    final reply = await ask({
      'verify': {
        'spki': spki,
        'data': base64.encode(data),
        'signature': signature,
        'algorithm': algorithm
      }
    });
    return reply['valid'] == true;
  }

  void stop() => _process.kill();
}

class ScriptedUi implements PasskeyUi {
  ScriptedUi([List<String>? pins, this.choice = 0]) : pins = [...?pins];
  final List<String> pins;
  final int? choice;
  final List<int> asked = [];
  final List<String> notices = [];
  List<PasskeyAccount>? accounts;

  @override
  void notice(String text) => notices.add(text);

  @override
  Future<String?> askPin(int retries) async {
    asked.add(retries);
    return pins.isEmpty ? null : pins.removeAt(0);
  }

  @override
  Future<int?> chooseAccount(List<PasskeyAccount> list) async {
    accounts = list;
    return choice;
  }
}

const String origin = 'https://login.example.com';
const PasskeyContext context = PasskeyContext(rpId: 'example.com', origin: origin);

int _counter = 0;

String random(int length) {
  _counter++;
  return toBase64Url(List.generate(length, (i) => (i * 31 + _counter * 7 + i ~/ 13) & 0xff));
}

CreationRequest creation([Map<String, Object?> extra = const {}, String name = 'anna']) =>
    CreationRequest(jsonDecode(jsonEncode({
      'challenge': random(32),
      'rp': {'id': 'example.com', 'name': 'Example'},
      'user': {'id': toBase64Url(utf8.encode(name)), 'name': '$name@example.com', 'displayName': name},
      'pubKeyCredParams': [
        {'type': 'public-key', 'alg': -7}
      ],
      'authenticatorSelection': {'residentKey': 'required', 'userVerification': 'preferred'},
      ...extra,
    })) as Map<String, dynamic>);

AssertionRequest assertion([Map<String, Object?> extra = const {}]) =>
    AssertionRequest(jsonDecode(jsonEncode({
      'challenge': random(32),
      'rpId': 'example.com',
      ...extra,
    })) as Map<String, dynamic>);

Map<String, Object> descriptor(Object? id) => {'type': 'public-key', 'id': id!};

Matcher fails(String name) =>
    throwsA(isA<PasskeyException>().having((error) => error.name, 'name', name));

void main() {
  final list = PublicSuffixList.parse(File('assets/public_suffix_list.txt').readAsStringSync());

  group('CBOR', () {
    test('known vectors and canonical key order', () {
      expect(bytesToHex(cborEncode(1000)), '1903e8');
      expect(bytesToHex(cborEncode(-257)), '390100');
      expect(bytesToHex(cborEncode(<Object, Object>{'bb': 1, -1: 2, 3: 3, 'a': 4, 1: 5})),
          'a501050303200261610462626201');
      final decoded = cborDecode(cborEncode({1: Uint8List.fromList([1, 2]), 2: [true, null, 'ż']}));
      expect(decoded, {1: [1, 2], 2: [true, null, 'ż']});
    });

    test('malformed input is rejected', () {
      for (final bad in ['', '18', '42ff', '9f01ff', 'fb3ff0000000000000', 'a201010102', '0000',
        'a14100f6', '9affffffff', 'c000', '62c328', '${'81' * 40}00']) {
        expect(() => cborDecode(hexToBytes(bad)), throwsFormatException, reason: bad);
      }
    });
  });

  test('relying party identifiers', () {
    String? check(String? rp, String from) => resolveRpId(rp, from, list);
    expect(check(null, origin), 'login.example.com');
    expect(check('example.com', origin), 'example.com');
    expect(check('example.co.uk', 'https://www.example.co.uk'), 'example.co.uk');
    expect(check('user.github.io', 'https://user.github.io'), 'user.github.io');
    expect(check('localhost', 'http://localhost:8080'), 'localhost');
    expect(check('www.ck', 'https://sub.www.ck'), 'www.ck');
    expect(check('xn--bcher-kva.de', 'https://www.xn--bcher-kva.de'), 'xn--bcher-kva.de');
    for (final (rp, from) in [
      ('com', 'https://example.com'), ('co.uk', 'https://example.co.uk'),
      ('github.io', 'https://user.github.io'), ('test.ck', 'https://a.test.ck'),
      ('example.com', 'https://evilexample.com'), ('example.com', 'https://example.com.evil.org'),
      ('login.example.com', 'https://example.com'), ('example.com', 'http://example.com'),
      ('1.1', 'https://1.1.1.1'), ('example.com:443', 'https://example.com'),
      ('Example.com', 'https://example.com'), ('.example.com', 'https://www.example.com'),
      ('example.com', 'android:apk-key-hash:abc'), ('example.com', 'https://example.com/path'),
    ]) {
      expect(check(rp, from), isNull, reason: '$rp on $from');
    }
  });

  test('apps need a domain verified by Android', () {
    String? check(String? rp, Set<String> verified) => resolveAppRpId(rp, verified, list);
    expect(check('www.kayak.pl', {'www.kayak.pl', 'kay.ac'}), 'www.kayak.pl');
    for (final (rp, verified) in [
      (null, {'example.com'}), ('example.com', <String>{}),
      ('example.com', {'www.example.com'}), ('www.example.com', {'example.com'}),
      ('example.com', {'*.example.com'}), ('com', {'com'}), ('co.uk', {'co.uk'}),
      ('github.io', {'github.io'}), ('localhost', {'localhost'}), ('1.1.1.1', {'1.1.1.1'}),
      ('Example.com', {'Example.com'}), ('example.com/', {'example.com/'}),
    ]) {
      expect(check(rp, verified), isNull, reason: '$rp with $verified');
    }
  });

  test('algorithm numbers are read however a server writes them', () {
    final request = CreationRequest(jsonDecode(
        '{"challenge":"AAAA","rp":{"id":"example.com"},"user":{"id":"AAAA","name":"u"},'
        '"pubKeyCredParams":[{"type":"public-key","alg":-7.0},{"type":"public-key","alg":-257},'
        '{"type":"public-key","alg":"-8"},{"type":"public-key","alg":-7.5},'
        '{"type":"public-key","alg":true},{"type":"other","alg":-48}]}') as Map<String, dynamic>);
    expect(request.algorithms, [-7, -257, -8]);
    expect(request.algorithms, everyElement(isA<int>()));
  });

  group('requests', () {
    const appOrigin = 'android:apk-key-hash:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU';
    final hash = Uint8List(32);
    Map<String, dynamic> fromApp(List<String> domains) => {
          'origin': appOrigin,
          'packageName': 'com.example.app',
          'appName': 'Example',
          'domains': domains,
          'clientDataHash': hash,
        };

    test('a browser keeps its hash', () {
      final context = PasskeyContext.fromRequest(
          {'origin': origin, 'clientDataHash': hash}, 'example.com', list);
      expect(context.clientDataHash, hash);
      expect(context.packageName, isNull);
    });

    test('an app cannot supply its own hash', () {
      final context =
          PasskeyContext.fromRequest(fromApp(['example.com']), 'example.com', list);
      expect(context.clientDataHash, isNull);
      expect(context.packageName, 'com.example.app');
      expect(context.origin, appOrigin);
    });

    test('an app is refused without a verified domain', () {
      for (final rp in ['example.org', null]) {
        expect(() => PasskeyContext.fromRequest(fromApp(['example.com']), rp, list),
            throwsA(isA<PasskeyException>().having((e) => e.name, 'name', 'SecurityError')));
      }
    });

    test('a browser origin of an app is refused as a web page', () {
      expect(
          () => PasskeyContext.fromRequest({'origin': appOrigin}, 'example.com', list),
          throwsA(isA<PasskeyException>()));
    });
  });

  group('provider', () {
    late SoftKey key;
    PasskeyProvider provider(ScriptedUi ui) => PasskeyProvider(CtapClient(key.transport), ui);

    tearDown(() => key.stop());

    Future<void> verifySignIn(Map<String, Object?> made, AssertionRequest request,
        Map<String, Object?> result, {Uint8List? hash}) async {
      final response = result['response'] as Map;
      final registered = made['response'] as Map;
      final clientData = base64Url.decode(base64Url.normalize(response['clientDataJSON'] as String));
      final authData = base64Url.decode(base64Url.normalize(response['authenticatorData'] as String));
      expect(jsonDecode(utf8.decode(clientData))['challenge'], toBase64Url(request.challenge));
      expect(
          await key.verify(
              registered['publicKey'] as String,
              [...authData, ...(hash ?? sha256(clientData))],
              response['signature'] as String,
              registered['publicKeyAlgorithm'] as int),
          isTrue);
    }

    test('every algorithm registers and signs in', () async {
      key = await SoftKey.start({});
      for (final algorithm in [-7, -8, -257, -48, -49, -50]) {
        final made = await provider(ScriptedUi()).create(
            creation({
              'pubKeyCredParams': [
                {'type': 'public-key', 'alg': algorithm}
              ],
              'extensions': {'credProps': true},
            }, 'u$algorithm'),
            context);
        expect((made['response'] as Map)['publicKeyAlgorithm'], algorithm);
        expect((made['clientExtensionResults'] as Map)['credProps'], {'rk': true});
        expect((made['response'] as Map)['transports'], ['nfc', 'usb']);
        final request = assertion({'allowCredentials': [descriptor(made['id'])]});
        final result = await provider(ScriptedUi()).get(request, context);
        expect(result['id'], made['id']);
        await verifySignIn(made, request, result);
      }
    });

    test('the hash of a browser is signed instead of own client data', () async {
      key = await SoftKey.start({});
      final hash = Uint8List.fromList(List.generate(32, (i) => i));
      final privileged = PasskeyContext(rpId: 'example.com', origin: origin, clientDataHash: hash);
      final made = await provider(ScriptedUi()).create(creation(), privileged);
      final request = assertion({'allowCredentials': [descriptor(made['id'])]});
      final result = await provider(ScriptedUi()).get(request, privileged);
      await verifySignIn(made, request, result, hash: hash);
    });

    test('an app signs its package and may ask for a platform passkey', () async {
      key = await SoftKey.start({});
      const app = PasskeyContext(
          rpId: 'example.com',
          origin: 'android:apk-key-hash:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU',
          packageName: 'com.example.app',
          appName: 'Example');
      final platform = creation({
        'authenticatorSelection': {'authenticatorAttachment': 'platform', 'residentKey': 'required'}
      });
      await expectLater(provider(ScriptedUi()).create(platform, context),
          throwsA(isA<PasskeyException>().having((e) => e.name, 'name', 'NotSupportedError')));
      final made = await provider(ScriptedUi()).create(platform, app);
      final request = assertion({'allowCredentials': [descriptor(made['id'])]});
      final result = await provider(ScriptedUi()).get(request, app);
      await verifySignIn(made, request, result);
      final clientData = jsonDecode(utf8.decode(base64Url.decode(base64Url
          .normalize((result['response'] as Map)['clientDataJSON'] as String)))) as Map;
      expect(clientData['origin'], app.origin);
      expect(clientData['androidPackageName'], 'com.example.app');
    });

    test('PIN is asked again after a mistake and can be refused', () async {
      key = await SoftKey.start({'pin': '123456'});
      final ui = ScriptedUi(['000000', '123456']);
      final made = await provider(ui).create(creation(), context);
      expect(ui.asked, [8, 7]);
      expect(ui.notices, contains('Wrong PIN'));
      await expectLater(provider(ScriptedUi()).get(assertion(), context), fails('NotAllowedError'));
      final request = assertion({'userVerification': 'required'});
      final result = await provider(ScriptedUi(['123456'])).get(request, context);
      await verifySignIn(made, request, result);
      final silent = ScriptedUi();
      await provider(silent).get(
          assertion({
            'userVerification': 'discouraged',
            'allowCredentials': [descriptor(made['id'])]
          }),
          context);
      expect(silent.asked, isEmpty);
    });

    test('long lists are searched and excluded keys reported', () async {
      key = await SoftKey.start({'pin': '123456'});
      ScriptedUi ui() => ScriptedUi(['123456']);
      final made = await provider(ui()).create(creation(), context);
      for (final position in [0, 9, 19]) {
        final ids = [for (var i = 0; i < 20; i++) descriptor(random(64))]
          ..insert(position, descriptor(made['id']));
        await expectLater(
            provider(ui()).create(creation({'excludeCredentials': ids}, 'other'), context),
            fails('InvalidStateError'));
        final request = assertion({'allowCredentials': ids});
        final result = await provider(ui()).get(request, context);
        expect(result['id'], made['id']);
        await verifySignIn(made, request, result);
      }
      await expectLater(
          provider(ui()).get(
              assertion({'allowCredentials': [for (var i = 0; i < 20; i++) descriptor(random(64))]}),
              context),
          fails('NotAllowedError'));
      expect(key.requests.every((request) => request.length <= maxCtapRequest), isTrue);
    });

    test('accounts are offered and the chosen one signs', () async {
      key = await SoftKey.start({'pin': '123456'});
      final made = [
        for (final name in ['anna', 'bartek', 'celina'])
          await provider(ScriptedUi(['123456'])).create(creation({}, name), context)
      ];
      for (var choice = 0; choice < 3; choice++) {
        final ui = ScriptedUi(['123456'], choice);
        final request = assertion();
        final result = await provider(ui).get(request, context);
        expect(ui.accounts!.map((a) => a.displayName), ['celina', 'bartek', 'anna']);
        await verifySignIn(made[2 - choice], request, result);
      }
      await expectLater(
          provider(ScriptedUi(['123456'], null)).get(assertion(), context), fails('NotAllowedError'));
    });

    test('fingerprint falls back to the PIN', () async {
      key = await SoftKey.start({'pin': '123456', 'fingerprint': true});
      final ui = ScriptedUi();
      final made = await provider(ui).create(creation(), context);
      expect(ui.asked, isEmpty);
      for (final code in [0x2b, 0x3c, 0x3f]) {
        await key.ask({'fingerprintError': code});
        final fallback = ScriptedUi(['123456']);
        final request = assertion({'userVerification': 'required'});
        final result = await provider(fallback).get(request, context);
        expect(fallback.asked.length, 1);
        await verifySignIn(made, request, result);
      }
    });

    test('a PIN-only provider never asks for the fingerprint', () async {
      key = await SoftKey.start({'pin': '123456', 'fingerprint': true});
      final ui = ScriptedUi(['123456', '123456']);
      final onlyPin = PasskeyProvider(CtapClient(key.transport), ui, pinOnly: true);
      final made = await onlyPin.create(creation(), context);
      expect(ui.asked.length, 1);
      final request = assertion({'userVerification': 'required'});
      final result = await onlyPin.get(request, context);
      expect(ui.asked.length, 2);
      await verifySignIn(made, request, result);
      expect(ui.notices.where((text) => text.contains('fingerprint')), isEmpty);
    });

    test('prf values repeat and differ per input', () async {
      key = await SoftKey.start({'pin': '123456'});
      final made = await provider(ScriptedUi(['123456']))
          .create(creation({'extensions': {'prf': {}}}), context);
      expect((made['clientExtensionResults'] as Map)['prf'], {'enabled': true});
      Future<Map> values() async {
        final result = await provider(ScriptedUi(['123456'])).get(
            assertion({
              'extensions': {
                'prf': {
                  'eval': {'first': toBase64Url([1, 2, 3]), 'second': toBase64Url([4])}
                }
              }
            }),
            context);
        return ((result['clientExtensionResults'] as Map)['prf'] as Map)['results'] as Map;
      }

      final one = await values();
      final two = await values();
      expect(one, two);
      expect(one['first'], isNot(one['second']));
    });

    test('refusals become WebAuthn errors', () async {
      key = await SoftKey.start({});
      await expectLater(
          provider(ScriptedUi()).create(
              creation({
                'pubKeyCredParams': [
                  {'type': 'public-key', 'alg': -35}
                ]
              }),
              context),
          fails('NotSupportedError'));
      await expectLater(
          provider(ScriptedUi()).create(
              creation({'authenticatorSelection': {'authenticatorAttachment': 'platform'}}), context),
          fails('NotSupportedError'));
      await expectLater(
          provider(ScriptedUi())
              .create(creation({'authenticatorSelection': {'userVerification': 'required'}}), context),
          fails('NotAllowedError'));
      expect(() => CreationRequest({'challenge': '!!'}), throwsA(isA<PasskeyException>()));
    });
  });

  group('tunnel', () {
    late MemoryPinStore pins;
    late DeviceIdentity identity;
    late DeviceSession session;
    late FakeDevice device;

    Future<void> settle() => Future<void>.delayed(const Duration(milliseconds: 60));

    setUp(() async {
      pins = MemoryPinStore();
      identity = DeviceIdentity();
      pins.identity = identity.publicHex;
      session = DeviceSession(pins);
      device = FakeDevice(identity);
      await session.attach(device);
      await settle();
      device.event('SYS', 'BOOT', {'pin_set': true, 'storage_tampered': false});
      await settle();
      device.received.clear();
    });

    test('requests, keepalive and chunked answers', () async {
      expect(session.connected, isTrue);
      expect(session.phase, SessionPhase.pin);
      final states = <int>[];
      final answer = session.ctap(Uint8List.fromList([2, 1, 2]), onKeepalive: states.add);
      await settle();
      final command = device.received.single;
      expect(command['cmd'], 'CTAP');
      expect(base64.decode(command['data'] as String), [2, 1, 2]);
      await expectLater(session.ctap(Uint8List.fromList([4])), throwsA(isA<CommandException>()));
      final id = command['id'];
      device.event('CTAP', 'KEEPALIVE', {'id': id, 'status': 2});
      device.event('CTAP', 'RESPONSE', {'id': (id as int) + 1, 'seq': 0, 'last': true, 'data': 'AQ=='});
      device.event('CTAP', 'RESPONSE', {'id': id, 'seq': 0, 'last': false, 'data': base64.encode([0, 1])});
      device.event('CTAP', 'RESPONSE', {'id': id, 'seq': 1, 'last': true, 'data': base64.encode([2])});
      expect(await answer, [0, 1, 2]);
      expect(states, [2]);
      expect(session.log.any((entry) => entry.contains('CTAP')), isFalse);
      expect(session.phase, SessionPhase.pin);
    });

    test('refusals, cancellation and lost connection', () async {
      for (final code in ['BUSY', 'NOT_ALLOWED', 'TOO_LARGE', 'BAD_REQUEST']) {
        final answer = session.ctap(Uint8List.fromList([4]));
        final expectation = expectLater(
            answer, throwsA(isA<CommandException>().having((e) => e.code, 'code', code)));
        await settle();
        device.event('CTAP', code, {'id': device.received.last['id']});
        await expectation;
      }
      var answer = session.ctap(Uint8List.fromList([4]));
      var expectation = expectLater(answer, throwsA(isA<CommandException>()));
      await settle();
      device.error('SECURITY', 'PIN_REQ');
      await expectation;
      answer = session.ctap(Uint8List.fromList([4]));
      expectation = expectLater(answer, throwsA(isA<CommandException>()));
      await settle();
      device.event('CTAP', 'RESPONSE',
          {'id': device.received.last['id'], 'seq': 3, 'last': true, 'data': 'AA=='});
      await expectation;
      answer = session.ctap(Uint8List.fromList([1, 0]));
      await settle();
      await session.cancelCtap();
      await settle();
      expect(device.received.last['cmd'], 'CTAP_CANCEL');
      expectation = expectLater(answer, throwsA(isA<CommandException>()));
      await device.unplug();
      await expectation;
      expect(session.connected, isFalse);
      await expectLater(session.ctap(Uint8List.fromList([4])), throwsA(isA<CommandException>()));
    });

    test('an oversized request is not sent', () async {
      await expectLater(session.ctap(Uint8List(maxCtapRequest + 1)), throwsA(isA<CommandException>()));
      await settle();
      expect(device.received, isEmpty);
    });
  });

  group('settings', () {
    const channel = MethodChannel('polkey/system');

    for (final (answer, text) in [
      ('enabled', 'is an enabled passkey provider'),
      ('disabled', 'Enable Polkey as a passkey provider'),
      ('unknown', 'does not tell the app'),
      ('error', 'does not tell the app'),
      ('unsupported', null),
    ]) {
      testWidgets('provider state $answer', (tester) async {
        final calls = <String>[];
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
          calls.add(call.method);
          if (call.method == 'autofillEnabled') return false;
          if (call.method == 'passkeyProviderState') {
            if (answer == 'error') throw PlatformException(code: 'error');
            return answer;
          }
          return null;
        });
        await tester.pumpWidget(MaterialApp(
            home: Scaffold(body: SettingsTab(session: DeviceSession(MemoryPinStore())))));
        await tester.pump();
        if (text == null) {
          expect(find.text('Passkeys on this phone'), findsNothing);
        } else {
          expect(find.textContaining(text), findsOneWidget);
          await tester.tap(find.text('Passkey provider settings'));
          await tester.pump();
          expect(calls, contains('openPasskeySettings'));
        }
      });
    }
  });

  group('screen', () {
    const channel = MethodChannel('polkey/passkey');
    final calls = <MethodCall>[];

    Future<void> open(WidgetTester tester, Map<String, Object?> request) async {
      calls.clear();
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return call.method == 'request' ? request : null;
      });
      await tester.pumpWidget(MaterialApp(
          home: PasskeyScreen(
              session: DeviceSession(MemoryPinStore()),
              autoConnect: (session, wanted) async {},
              suffixList: () async =>
                  File('assets/public_suffix_list.txt').readAsStringSync())));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 200)));
      await tester.pump(const Duration(milliseconds: 100));
    }

    Map<String, Object?> request(String rpId) => {
          'kind': 'get',
          'origin': 'https://login.example.com',
          'json': jsonEncode({'challenge': 'AAAA', 'rpId': rpId}),
        };

    testWidgets('a foreign domain is refused', (tester) async {
      await open(tester, request('example.org'));
      expect(find.textContaining('may not use'), findsOneWidget);
      await tester.tap(find.text('Close'));
      await tester.pump();
      expect(calls.last.method, 'fail');
      expect((calls.last.arguments as Map)['name'], 'SecurityError');
    });

    testWidgets('a refusal from Android is shown', (tester) async {
      await open(tester, {'errorName': 'SecurityError', 'error': 'Only trusted browsers.'});
      expect(find.text('Only trusted browsers.'), findsOneWidget);
    });

    Map<String, Object?> appRequest(String rpId) => {
          'kind': 'get',
          'origin': 'android:apk-key-hash:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU',
          'packageName': 'com.example.app',
          'appName': 'Example',
          'domains': ['example.com'],
          'json': jsonEncode({'challenge': 'AAAA', 'rpId': rpId}),
        };

    testWidgets('a verified app is named with its package', (tester) async {
      await open(tester, appRequest('example.com'));
      expect(find.text('example.com'), findsOneWidget);
      expect(find.text('app Example (com.example.app)'), findsOneWidget);
    });

    testWidgets('an unverified app domain is explained', (tester) async {
      await open(tester, appRequest('example.org'));
      expect(find.text('Android has not verified that Example belongs to example.org.'),
          findsOneWidget);
    });

    testWidgets('a valid request shows the site and can be cancelled', (tester) async {
      await open(tester, request('example.com'));
      expect(find.text('example.com'), findsOneWidget);
      expect(find.text('Sign in with a passkey'), findsOneWidget);
      await tester.tap(find.byTooltip('Cancel'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));
      expect(calls.last.method, 'cancel');
    });
  });
}
