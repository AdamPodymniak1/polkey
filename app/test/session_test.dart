import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:polkey/protocol/tunnel.dart';
import 'package:polkey/session/device_session.dart';
import 'package:polkey/session/models.dart';

import 'fake_device.dart';

Future<void> settle() => Future<void>.delayed(const Duration(milliseconds: 60));

void main() {
  late MemoryPinStore pins;
  late DeviceIdentity identity;
  late DeviceSession session;

  setUp(() {
    pins = MemoryPinStore();
    identity = DeviceIdentity();
    session = DeviceSession(pins, handshakeTimeout: const Duration(milliseconds: 500));
  });

  Future<FakeDevice> unlocked({bool bluetooth = false}) async {
    final device = FakeDevice(identity, isBluetooth: bluetooth);
    pins.identity = identity.publicHex;
    await session.attach(device);
    await settle();
    device.event('SYS', 'BOOT', {'pin_set': true, 'storage_tampered': false});
    await settle();
    device.event('SECURITY', 'PIN_OK', {'pin_change_required': false});
    await settle();
    expect(session.phase, SessionPhase.ready);
    device.received.clear();
    return device;
  }

  test('an unknown device has to be paired before anything is sent', () async {
    final device = FakeDevice(identity);
    await session.attach(device);
    await settle();
    expect(session.phase, SessionPhase.pairing);
    expect(session.identityChanged, isFalse);
    expect(session.pairingCode, pairingCodeFor(hexToBytes(identity.publicHex)));
    expect(device.received, isEmpty);
    await session.verifyPin('1234');
    expect(device.received, isEmpty);
    expect(pins.identity, isNull);
    await session.confirmPairing();
    await settle();
    expect(pins.identity, identity.publicHex);
    expect(device.received.single['cmd'], 'RESTART_SYSTEM');
  });

  test('a changed identity is announced and can be refused', () async {
    pins.identity = DeviceIdentity().publicHex;
    final before = pins.identity;
    final device = FakeDevice(identity);
    await session.attach(device);
    await settle();
    expect(session.phase, SessionPhase.pairing);
    expect(session.identityChanged, isTrue);
    await session.rejectPairing();
    expect(session.phase, SessionPhase.disconnected);
    expect(device.closed, isTrue);
    expect(device.received, isEmpty);
    expect(pins.identity, before);
  });

  test('a bad signature ends the connection', () async {
    final device = FakeDevice(identity)..corruptSignature = true;
    await session.attach(device);
    await settle();
    expect(session.phase, SessionPhase.disconnected);
    expect(session.failure, contains('Handshake rejected'));
    expect(pins.identity, isNull);
  });

  test('a silent device times out', () async {
    await session.attach(FakeDevice(identity)..silent = true);
    await Future<void>.delayed(const Duration(milliseconds: 700));
    expect(session.phase, SessionPhase.disconnected);
    expect(session.failure, contains('did not answer'));
  });

  test('plaintext and replayed events are not trusted', () async {
    final device = FakeDevice(identity);
    pins.identity = identity.publicHex;
    await session.attach(device);
    await settle();
    device.plain('{"type":"event","module":"SECURITY","event":"PIN_OK"}');
    await settle();
    expect(session.phase, isNot(SessionPhase.ready));
    device.event('SECURITY', 'PIN_OK');
    await settle();
    expect(session.phase, SessionPhase.ready);
    final accepted = device.lastFrame!;
    device.event('SECURITY', 'SESSION_EXPIRED');
    await settle();
    expect(session.phase, SessionPhase.pin);
    device.plain(accepted);
    await settle();
    expect(session.phase, SessionPhase.pin);
  });

  test('a busy or taken session disconnects with an explanation', () async {
    for (final code in ['SESSION_BUSY', 'SESSION_TAKEN']) {
      final device = await unlocked(bluetooth: true);
      device.plain('{"type":"error","module":"SYS","error_code":"$code"}');
      await settle();
      expect(session.phase, SessionPhase.disconnected);
      expect(session.failure, deviceErrors[code]);
    }
  });

  test('locking clears everything that was read', () async {
    final device = await unlocked();
    device.event('PASS', 'LIST', {
      'items': [
        {'website': 'bank.example', 'login': 'bob', 'status': 'WEAK'}
      ]
    });
    device.event('TOTP', 'CODES', {'codes': {'mail': '123456'}});
    device.event('FIDO2', 'LIST', {
      'websites': ['a.example'],
      'discoverable_credentials_used': 1,
      'discoverable_credentials_remaining': 999
    });
    await settle();
    expect(session.passwords.single.weak, isTrue);
    expect(session.totpCodes['mail'], '123456');
    expect(session.passkeys, ['a.example']);
    expect(session.log.join(), isNot(contains('123456')));
    device.event('SECURITY', 'SESSION_EXPIRED');
    await settle();
    expect(session.passwords, isEmpty);
    expect(session.totpCodes, isEmpty);
    expect(session.passkeys, isEmpty);
    expect(session.log, isEmpty);
  });

  test('detaching tells the device and closes the link', () async {
    final device = await unlocked();
    await session.detach();
    expect(device.received.last['cmd'], 'DISCONNECT');
    expect(device.closed, isTrue);
    expect(session.phase, SessionPhase.disconnected);
  });

  test('a password is returned once and never logged', () async {
    final device = await unlocked();
    device.onCommand = (command) {
      if (command['cmd'] != 'GET_PASS') return;
      device.event('PASS', 'AWAITING_HARDWARE_APPROVAL');
      device.error('AUTH', 'UNKNOWN_FINGER');
      device.event('PASS', 'TRANSMITTED', {'password': 'S3cret!value'});
    };
    expect(await session.requestPassword('bank.example', 'bob', reveal: false), 'S3cret!value');
    expect(session.log.join(), isNot(contains('S3cret!value')));
    expect(session.log.join(), contains('********'));
    expect(session.busy, isFalse);
  });

  test('a revealed password for another entry is refused', () async {
    final device = await unlocked();
    device.onCommand = (command) {
      if (command['cmd'] != 'SHOW_PASS') return;
      device.event('PASS', 'DISPLAYED', {'site': 'other', 'login': 'bob', 'password': 'x'});
    };
    await expectLater(session.requestPassword('bank.example', 'bob', reveal: true),
        throwsA(isA<CommandException>()));
  });

  test('device errors and disconnection end a pending request', () async {
    final device = await unlocked();
    device.onCommand = (command) {
      if (command['cmd'] == 'GET_PASS') device.error('AUTH', 'TOUCH_TIMEOUT');
    };
    await expectLater(
        session.requestPassword('a', 'b', reveal: false),
        throwsA(isA<CommandException>().having((e) => e.code, 'code', 'TOUCH_TIMEOUT')));
    device.onCommand = (command) {
      if (command['cmd'] == 'GET_PASS') unawaited(device.unplug());
    };
    await expectLater(
        session.requestPassword('a', 'b', reveal: false),
        throwsA(isA<CommandException>().having((e) => e.code, 'code', 'DISCONNECTED')));
  });

  test('only one sensitive operation runs at a time', () async {
    final device = await unlocked();
    device.onCommand = (_) {};
    final first = session.requestPassword('a', 'b', reveal: false);
    final expectation = expectLater(first, throwsA(isA<CommandException>()));
    await expectLater(session.requestPassword('c', 'd', reveal: false),
        throwsA(isA<CommandException>()));
    await session.detach();
    await expectation;
  });

  test('saving without a password asks the device to generate one', () async {
    final device = await unlocked();
    await session.savePassword('s', 'l', '');
    await session.savePassword('s', 'l', 'own');
    expect(device.received[0], {'cmd': 'SAVE_PASS', 'site': 's', 'login': 'l', 'autogen': true});
    expect(device.received[1], {'cmd': 'SAVE_PASS', 'site': 's', 'login': 'l', 'pass': 'own'});
  });

  test('a backup is exported and verified', () async {
    final device = await unlocked();
    final archive = List.generate(900, (i) => (i % 16).toRadixString(16)).join();
    var damaged = false;
    device.onCommand = (command) {
      if (command['cmd'] != 'BACKUP_EXPORT') return;
      device.event('BACKUP', 'EXPORT_START',
          {'total_len': archive.length, 'total_chunks': 4, 'sha256': sha256Hex(archive)});
      for (var i = 0; i < 4; i++) {
        final end = (i + 1) * 256 < archive.length ? (i + 1) * 256 : archive.length;
        var part = archive.substring(i * 256, end);
        if (damaged && i == 2) part = 'f' * part.length;
        device.event('BACKUP', 'EXPORT_CHUNK', {'seq': i, 'data': part});
      }
      device.event('BACKUP', 'EXPORT_DONE', {'total_chunks': 4});
    };
    expect(await session.exportBackup('passphrase1'), archive);
    damaged = true;
    await expectLater(session.exportBackup('passphrase1'),
        throwsA(isA<CommandException>().having((e) => e.message, 'message', contains('Checksum'))));
  });

  test('a backup is uploaded in order', () async {
    final device = await unlocked();
    final archive = 'ab' * 3000;
    final uploaded = StringBuffer();
    device.onCommand = (command) {
      switch (command['cmd']) {
        case 'BACKUP_IMPORT_BEGIN':
          expect(command['total_len'], archive.length);
          expect(command['sha256'], sha256Hex(archive));
          device.event('BACKUP', 'IMPORT_READY');
        case 'BACKUP_IMPORT_CHUNK':
          uploaded.write(command['data']);
        case 'BACKUP_IMPORT_COMMIT':
          device.event('BACKUP', 'IMPORT_DONE', {'imported': 3, 'skipped': 1});
      }
    };
    expect(await session.importBackup(' $archive\n', 'passphrase1', overwrite: false),
        'Restored 3 item(s), skipped 1.');
    expect(uploaded.toString(), archive);
    await expectLater(session.importBackup('not hex', 'x', overwrite: false),
        throwsA(isA<CommandException>()));
  });

  test('a failed import is aborted', () async {
    final device = await unlocked();
    device.onCommand = (command) {
      if (command['cmd'] == 'BACKUP_IMPORT_BEGIN') device.event('BACKUP', 'IMPORT_READY');
      if (command['cmd'] == 'BACKUP_IMPORT_COMMIT') {
        device.error('BACKUP', 'IMPORT_FAILED', 'DECRYPT_FAILED_OR_WRONG_PASSPHRASE');
      }
    };
    await expectLater(session.importBackup('abcd', 'wrong', overwrite: true),
        throwsA(isA<CommandException>()));
    await settle();
    expect(device.received.last['cmd'], 'BACKUP_IMPORT_ABORT');
  });

  test('the vault is read once the device reports its features', () async {
    final device = await unlocked();
    device.event('SYS', 'HELP_MENU', {
      'commands': ['LIST_FIDO'],
      'features': {'password_manager': false}
    });
    await settle();
    expect(device.received.map((c) => c['cmd']), ['STORAGE_INFO', 'LIST_FIDO']);
  });

  test('a required PIN change postpones reading the vault', () async {
    final device = FakeDevice(identity);
    pins.identity = identity.publicHex;
    await session.attach(device);
    await settle();
    device.event('SECURITY', 'PIN_OK', {'pin_change_required': true});
    await settle();
    device.received.clear();
    device.event('SYS', 'HELP_MENU', {'commands': <String>[], 'features': <String, Object>{}});
    await settle();
    expect(device.received, isEmpty);
    device.event('AUTH', 'PIN_UPDATED');
    await settle();
    expect(device.received.map((c) => c['cmd']), contains('LIST_PASS'));
  });

  test('features and bluetooth status follow the device', () async {
    final device = await unlocked();
    device.event('SYS', 'HELP_MENU', {
      'commands': ['LIST_FIDO'],
      'features': {'password_manager': false, 'user_auth': 'button'}
    });
    device.event('BLE', 'STATUS',
        {'enabled': true, 'running': true, 'connected': false, 'pairing': false, 'bonds': 2});
    await settle();
    expect(session.features.passwordManager, isFalse);
    expect(session.features.fingerprint, isFalse);
    expect(session.features.bluetooth, isFalse);
    expect(session.bluetooth!.bonds, 2);
  });
}
