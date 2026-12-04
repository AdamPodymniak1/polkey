import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart';

import '../protocol/tunnel.dart';
import '../transport/nfc_transport.dart';
import '../transport/transport.dart';
import 'models.dart';
import 'pin_store.dart';

enum SessionPhase { disconnected, connecting, pairing, newPin, pin, ready }

const int maxCtapRequest = 4096;
const int _maxCtapResponse = 65536;

const Map<String, String> _ctapFailures = {
  'BUSY': 'The key is busy with another operation.',
  'NOT_ALLOWED': 'The key does not allow this command over this connection.',
  'TOO_LARGE': 'The request is too large for this connection.',
  'BAD_REQUEST': 'The key rejected the request.',
  'UNAVAILABLE': 'Passkeys are not available on this key.',
};

class _CtapCall {
  _CtapCall(this.id, this.onKeepalive);
  final int id;
  final void Function(int status)? onKeepalive;
  final Completer<Uint8List> reply = Completer<Uint8List>();
  final BytesBuilder data = BytesBuilder();
  int next = 0;
  Timer? timer;
}

class DeviceSession extends ChangeNotifier {
  DeviceSession(
    this._pins, {
    this.handshakeTimeout = const Duration(seconds: 10),
    TunnelHandshake Function()? createHandshake,
  }) : _createHandshake = createHandshake ?? TunnelHandshake.new;

  static const int _importChunk = 2048;
  static const int _logLimit = 300;

  final PinStore _pins;
  final Duration handshakeTimeout;
  final TunnelHandshake Function() _createHandshake;

  final StreamController<DeviceMessage> _messages = StreamController.broadcast();
  final StreamController<String> _notices = StreamController.broadcast();

  LineTransport? _transport;
  StreamSubscription<String>? _lines;
  TunnelHandshake? _handshake;
  Tunnel? _tunnel;
  Tunnel? _candidate;
  Timer? _handshakeTimer;
  Future<void> _sending = Future.value();
  bool _busy = false;
  _CtapCall? _ctap;
  int _ctapCounter = 0;
  int _generation = 0;

  SessionPhase phase = SessionPhase.disconnected;
  String? failure;
  String? pairingCode;
  bool identityChanged = false;
  bool storageTampered = false;
  bool pinChangeRequired = false;
  DeviceFeatures features = const DeviceFeatures();
  String? touchPrompt;
  String? blePasskey;
  List<PasswordEntry> passwords = const [];
  List<String> passkeys = const [];
  int? passkeysUsed;
  int? passkeysFree;
  Map<String, String> totpCodes = const {};
  StorageStats? stats;
  BluetoothInfo? bluetooth;
  String? diagnostics;
  final List<String> log = [];

  Stream<DeviceMessage> get messages => _messages.stream;
  Stream<String> get notices => _notices.stream;
  bool get isBluetooth => _transport?.isBluetooth ?? false;
  bool get isNfc => _transport?.isNfc ?? false;
  bool get isWireless => isBluetooth || isNfc;
  Future<void> signalRemovable() async {
    final transport = _transport;
    if (transport is NfcTransport) await NfcTransport.vibrate();
  }

  String? get linkHint {
    final transport = _transport;
    if (transport is NfcTransport && !transport.present.value) {
      return 'Hold the key to the back of the phone.';
    }
    return null;
  }
  String get deviceLabel => _transport?.label ?? '';
  bool get busy => _busy;
  bool get connected => _tunnel != null;

  Future<void> attach(LineTransport transport) async {
    await detach();
    final generation = ++_generation;
    _transport = transport;
    if (transport is NfcTransport) transport.present.addListener(notifyListeners);
    failure = null;
    phase = SessionPhase.connecting;
    notifyListeners();
    _lines = transport.lines.listen(
      (line) => _onLine(line, generation),
      onDone: () {
        if (generation == _generation) _drop('The device was disconnected.');
      },
    );
    final handshake = _createHandshake();
    _handshake = handshake;
    _handshakeTimer = Timer(handshakeTimeout, () {
      if (generation == _generation && _tunnel == null && _candidate == null) {
        _drop('The device did not answer the handshake.');
      }
    });
    try {
      await transport.write(handshake.initLine);
    } on TransportException catch (error) {
      await _drop(error.message);
    }
  }

  Future<void> detach() async {
    if (_transport == null) return;
    if (_tunnel != null) {
      await send({'cmd': 'DISCONNECT'})
          .timeout(const Duration(seconds: 2), onTimeout: () {});
    }
    await _drop(null);
  }

  Future<void> _drop(String? reason) async {
    final transport = _transport;
    if (transport == null) return;
    _generation++;
    _transport = null;
    if (transport is NfcTransport) transport.present.removeListener(notifyListeners);
    _finishCtap(error: 'The connection to the key was closed.');
    _handshakeTimer?.cancel();
    _handshake = null;
    _tunnel?.destroy();
    _candidate?.destroy();
    _tunnel = null;
    _candidate = null;
    _clearData();
    storageTampered = false;
    pairingCode = null;
    failure = reason;
    phase = SessionPhase.disconnected;
    final lines = _lines;
    _lines = null;
    _messages.add(const DeviceMessage(isError: true, module: 'APP', code: 'DISCONNECTED'));
    notifyListeners();
    await lines?.cancel();
    await transport.close();
  }

  void _clearData() {
    touchPrompt = null;
    blePasskey = null;
    pinChangeRequired = false;
    passwords = const [];
    passkeys = const [];
    passkeysUsed = null;
    passkeysFree = null;
    totpCodes = const {};
    stats = null;
    bluetooth = null;
    diagnostics = null;
    log.clear();
  }

  Future<void> _onLine(String line, int generation) async {
    if (generation != _generation) return;
    if (line.startsWith('DH_ACK:')) {
      await _onHandshake(line, generation);
      return;
    }
    if (line.startsWith('ENC:')) {
      final text = _tunnel?.open(line);
      if (text == null) return;
      final message = _parse(text);
      if (message != null && _onCtap(message)) return;
      _record(text, message);
      if (message != null) _onMessage(message);
      return;
    }
    final message = _parse(line);
    if (message != null &&
        message.isError &&
        (message.code == 'SESSION_BUSY' || message.code == 'SESSION_TAKEN')) {
      await _drop(deviceErrors[message.code]);
      return;
    }
    if (line.startsWith('[ERR] ECDH') && _tunnel == null) {
      await _drop('The device rejected the handshake.');
      return;
    }
    _append('[unencrypted] $line');
    notifyListeners();
  }

  DeviceMessage? _parse(String text) {
    try {
      return DeviceMessage.fromJson(jsonDecode(text));
    } on FormatException {
      return null;
    }
  }

  void _record(String text, DeviceMessage? message) {
    if (message == null) {
      _append(text);
      return;
    }
    if (message.isEvent('BACKUP', 'EXPORT_CHUNK')) return;
    final secret = message.data.keys.any(
        (k) => k == 'password' || k == 'generated_password' || k == 'codes' || k == 'code');
    if (!secret) {
      _append(text);
      return;
    }
    final copy = jsonDecode(text) as Map<String, dynamic>;
    final data = copy['data'] as Map<String, dynamic>;
    for (final key in ['password', 'generated_password', 'codes', 'code']) {
      if (data.containsKey(key)) data[key] = '********';
    }
    _append(jsonEncode(copy));
  }

  void _append(String entry) {
    log.add(entry);
    if (log.length > _logLimit) log.removeRange(0, log.length - _logLimit);
  }

  Future<void> _onHandshake(String line, int generation) async {
    final handshake = _handshake;
    if (handshake == null) return;
    _handshake = null;
    final Tunnel candidate;
    try {
      candidate = handshake.complete(line);
    } on Object catch (error) {
      await _drop('Handshake rejected: $error');
      return;
    }
    _handshakeTimer?.cancel();
    final stored = await _pins.load();
    if (generation != _generation) return;
    if (stored == candidate.identity) {
      await _activate(candidate);
      return;
    }
    _candidate = candidate;
    pairingCode = candidate.pairingCode;
    identityChanged = stored != null;
    phase = SessionPhase.pairing;
    notifyListeners();
  }

  Future<void> confirmPairing() async {
    final candidate = _candidate;
    if (candidate == null) return;
    final generation = _generation;
    await _pins.save(candidate.identity);
    if (generation != _generation) return;
    _candidate = null;
    await _activate(candidate);
  }

  Future<void> rejectPairing() => _drop('Pairing cancelled.');

  Future<void> _activate(Tunnel tunnel) async {
    _tunnel = tunnel;
    pairingCode = null;
    await send({'cmd': 'RESTART_SYSTEM'});
  }

  Future<void> send(Map<String, Object?> command) {
    final generation = _generation;
    return _sending = _sending.then((_) async {
      final tunnel = _tunnel;
      final transport = _transport;
      if (generation != _generation || tunnel == null || transport == null) return;
      try {
        await transport.write(tunnel.seal(jsonEncode(command)));
      } on TransportException catch (error) {
        if (generation == _generation) unawaited(_drop(error.message));
      }
    });
  }

  void _onMessage(DeviceMessage message) {
    if (message.isError) {
      _onError(message);
    } else {
      _onEvent(message);
    }
    _messages.add(message);
    notifyListeners();
  }

  void _onError(DeviceMessage message) {
    switch (message.code) {
      case 'PIN_REQ':
        _lock(SessionPhase.pin);
      case 'NEW_PIN_REQ':
        _lock(SessionPhase.newPin);
      case 'UNKNOWN_FINGER':
        break;
      case 'PIN_CHANGE_REQ':
        pinChangeRequired = true;
      default:
        touchPrompt = null;
    }
    _notices.add(describeError(message));
  }

  void _lock(SessionPhase next) {
    _clearData();
    phase = next;
  }

  void _onEvent(DeviceMessage message) {
    final data = message.data;
    switch ('${message.module}/${message.code}') {
      case 'SYS/BOOT':
        storageTampered = data['storage_tampered'] == true;
        _lock(data['pin_set'] == true ? SessionPhase.pin : SessionPhase.newPin);
      case 'SECURITY/SESSION_EXPIRED':
        _lock(SessionPhase.pin);
        _notices.add('Session expired.');
      case 'SECURITY/PIN_OK':
        phase = SessionPhase.ready;
        pinChangeRequired = data['pin_change_required'] == true;
        send({'cmd': 'help'});
      case 'AUTH/PIN_CREATED':
        phase = SessionPhase.pin;
        _notices.add('PIN created.');
      case 'SYS/HELP_MENU':
        final flags = data['features'];
        final commands = data['commands'];
        features = DeviceFeatures(
          passwordManager: flags is! Map || flags['password_manager'] != false,
          fingerprint: flags is! Map || flags['user_auth'] != 'button',
          bluetooth: commands is List && commands.contains('BLE_STATUS'),
        );
        if (!pinChangeRequired) unawaited(refreshVault());
      case 'AUTH/TOUCH_REQUIRED':
        touchPrompt = 'Confirm on the device: ${data['operation'] ?? ''}';
      case 'AUTH/TOUCH_ACCEPTED':
        touchPrompt = null;
      case 'AUTH/PIN_DELAY':
        _notices.add('Wait ${data['seconds']} s, then touch the device.');
      case 'PASS/AWAITING_HARDWARE_APPROVAL':
        touchPrompt = 'Confirm on the device';
      case 'PASS/TRANSMITTED' || 'PASS/DISPLAYED':
        touchPrompt = null;
      case 'PASS/LIST':
        passwords = _passwordList(data['items']);
      case 'PASS/SAVED':
        _changed('Password saved.', 'LIST_PASS');
      case 'PASS/UPDATED':
        _changed('Password updated.', 'LIST_PASS');
      case 'PASS/DELETED':
        _changed('Password deleted.', 'LIST_PASS');
      case 'TOTP/CODES':
        final codes = data['codes'];
        totpCodes = codes is Map
            ? {for (final entry in codes.entries) '${entry.key}': '${entry.value}'}
            : const {};
      case 'TOTP/SAVED':
        _changed('Authenticator saved.', null);
        refreshTotp();
      case 'TOTP/DELETED':
        _changed('Authenticator deleted.', null);
        refreshTotp();
      case 'FIDO2/LIST':
        final sites = data['websites'];
        passkeys = sites is List ? sites.map((s) => '$s').toList() : const [];
        passkeysUsed = _integer(data['discoverable_credentials_used']);
        passkeysFree = _integer(data['discoverable_credentials_remaining']);
      case 'FIDO2/DELETED':
        _changed('Passkey deleted.', 'LIST_FIDO');
      case 'STORAGE/STATS':
        stats = StorageStats(
          _integer(data['total_bytes']) ?? 0,
          _integer(data['used_bytes']) ?? 0,
          _integer(data['free_bytes']) ?? 0,
          data['usage_percent'] is num ? data['usage_percent'] as num : 0,
          _integer(data['passwords_count']) ?? 0,
          _integer(data['passkeys_count']) ?? 0,
        );
      case 'STORAGE/PURGE_COMPLETE':
        _changed('Vault purged.', 'LIST_PASS');
        send({'cmd': 'LIST_FIDO'});
      case 'SYS/SETTINGS_UPDATED':
        touchPrompt = null;
        _notices.add('Algorithm updated.');
      case 'SYS/DIAGNOSTICS_COMPLETE':
        diagnostics = '${data['passed']}/${data['total']} passed';
      case 'AUTH/FINGERPRINT_ENROLLED':
        _changed('Fingerprint enrolled.', null);
      case 'AUTH/PIN_UPDATED':
        pinChangeRequired = false;
        _changed('PIN updated.', null);
        unawaited(refreshVault());
      case 'SYS/FACTORY_RESET_COMPLETE':
        _notices.add('Factory reset complete.');
        _lock(SessionPhase.newPin);
        send({'cmd': 'RESTART_SYSTEM'});
      case 'BLE/STATUS':
        bluetooth = BluetoothInfo(
          enabled: data['enabled'] == true,
          running: data['running'] == true,
          connected: data['connected'] == true,
          pairing: data['pairing'] == true,
          bonds: _integer(data['bonds']) ?? 0,
        );
      case 'BLE/ENABLED':
        _changed('Bluetooth enabled. The device is restarting.', null);
      case 'BLE/DISABLED':
        _changed('Bluetooth disabled. The device is restarting.', null);
      case 'BLE/PAIRING_STARTED':
        _changed('Pairing is open for 60 seconds.', null);
      case 'BLE/PASSKEY':
        blePasskey = '${data['code']}';
      case 'BLE/PAIRED':
        blePasskey = null;
        _notices.add('Bluetooth device paired.');
        send({'cmd': 'BLE_STATUS'});
      case 'BLE/PAIRING_FAILED':
        blePasskey = null;
        _notices.add('Bluetooth pairing failed.');
      case 'BLE/PAIRING_ENDED':
        blePasskey = null;
        _notices.add('Bluetooth pairing closed.');
      case 'BLE/FORGOTTEN':
        _changed('Bluetooth pairings removed.', null);
        send({'cmd': 'BLE_STATUS'});
    }
  }

  void _changed(String notice, String? refresh) {
    touchPrompt = null;
    _notices.add(notice);
    if (refresh != null) send({'cmd': refresh});
  }

  static int? _integer(Object? value) => value is num ? value.toInt() : null;

  static List<PasswordEntry> _passwordList(Object? items) {
    if (items is! List) return const [];
    return items
        .whereType<Map<String, dynamic>>()
        .map((i) => PasswordEntry('${i['website']}', '${i['login']}', i['status'] == 'WEAK'))
        .toList();
  }

  Future<void> createPin(String pin) => send({'cmd': 'CREATE_PIN', 'pin': pin});
  Future<void> verifyPin(String pin) => send({'cmd': 'VERIFY_PIN', 'pin': pin});
  Future<void> changePin(String current, String next) =>
      send({'cmd': 'UPDATE_PIN', 'current_pin': current, 'new_pin': next});

  Future<void> refreshVault() async {
    await send({'cmd': 'STORAGE_INFO'});
    if (features.passwordManager) await send({'cmd': 'LIST_PASS'});
    await send({'cmd': 'LIST_FIDO'});
  }

  Future<void> refreshTotp() => send({
        'cmd': 'GET_TOTP',
        'epoch': DateTime.now().millisecondsSinceEpoch ~/ 1000,
      });

  Future<void> savePassword(String site, String login, String password) => send({
        'cmd': 'SAVE_PASS',
        'site': site,
        'login': login,
        if (password.isEmpty) 'autogen': true else 'pass': password,
      });

  Future<void> updatePassword(PasswordEntry entry, String password) => send({
        'cmd': 'UPDATE_PASS',
        'site': entry.site,
        'login': entry.login,
        if (password.isEmpty) 'autogen': true else 'pass': password,
      });

  Future<void> deletePassword(PasswordEntry entry) =>
      send({'cmd': 'DELETE_PASS', 'site': entry.site, 'login': entry.login});

  Future<void> deletePasskey(String site) => send({'cmd': 'DELETE_FIDO', 'site': site});

  Future<void> saveTotp(String name, String secret) =>
      send({'cmd': 'SAVE_TOTP', 'name': name, 'secret': secret.replaceAll(RegExp(r'\s'), '')});

  Future<void> deleteTotp(String name) => send({'cmd': 'DELETE_TOTP', 'name': name});

  Future<Uint8List> ctap(
    Uint8List request, {
    void Function(int status)? onKeepalive,
    Duration timeout = const Duration(seconds: 120),
  }) async {
    if (_tunnel == null) throw const CommandException('The device is not connected.');
    if (_ctap != null) throw const CommandException('Another operation is in progress.');
    if (request.length > maxCtapRequest) {
      throw CommandException(_ctapFailures['TOO_LARGE']!, 'TOO_LARGE');
    }
    final call = _CtapCall(++_ctapCounter, onKeepalive);
    _ctap = call;
    call.timer = Timer(timeout, () => _finishCtap(error: 'The key did not answer.'));
    final result = call.reply.future;
    result.ignore();
    await send({'cmd': 'CTAP', 'id': call.id, 'data': base64.encode(request)});
    return result;
  }

  Future<void> cancelCtap() async {
    final call = _ctap;
    if (call != null) await send({'cmd': 'CTAP_CANCEL', 'id': call.id});
  }

  void _finishCtap({Uint8List? response, String? error, String? code}) {
    final call = _ctap;
    if (call == null) return;
    _ctap = null;
    call.timer?.cancel();
    if (response != null) {
      call.reply.complete(response);
    } else {
      call.reply.completeError(CommandException(error!, code));
    }
  }

  bool _onCtap(DeviceMessage message) {
    if (_ctap != null &&
        message.isError &&
        const {'PIN_REQ', 'NEW_PIN_REQ', 'UNKNOWN_CMD'}.contains(message.code)) {
      _finishCtap(error: 'The firmware of the key does not support passkeys over this connection.');
      return true;
    }
    if (message.module != 'CTAP') return false;
    if (message.isError) {
      _finishCtap(error: _ctapFailures[message.code] ?? 'Error: ${message.code}', code: message.code);
      return true;
    }
    final call = _ctap;
    final data = message.data;
    if (call == null || data['id'] != call.id) return true;
    if (message.code == 'KEEPALIVE') {
      final status = _integer(data['status']);
      if (status != null) call.onKeepalive?.call(status);
    } else if (message.code == 'RESPONSE') {
      Uint8List? part;
      try {
        part = data['data'] is String ? base64.decode(data['data'] as String) : null;
      } on FormatException {
        part = null;
      }
      if (part == null || data['seq'] != call.next || call.data.length + part.length > _maxCtapResponse) {
        _finishCtap(error: 'The answer of the key arrived damaged.');
        return true;
      }
      call.next++;
      call.data.add(part);
      if (data['last'] == true) _finishCtap(response: call.data.takeBytes());
    } else {
      _finishCtap(error: _ctapFailures[message.code] ?? message.code, code: message.code);
    }
    return true;
  }

  Future<DeviceMessage> _expect(
    bool Function(DeviceMessage) matches,
    Map<String, Object?> command,
    Duration timeout,
  ) async {
    final reply = _messages.stream.firstWhere(matches).timeout(
          timeout,
          onTimeout: () => const DeviceMessage(isError: true, module: 'APP', code: 'TIMEOUT'),
        );
    await send(command);
    final message = await reply;
    if (message.isError) throw CommandException(describeError(message), message.code);
    return message;
  }

  static bool _isFailure(DeviceMessage m, Set<String> modules) =>
      m.isError &&
      m.code != 'UNKNOWN_FINGER' &&
      (modules.contains(m.module) || m.module == 'APP' || m.module == 'SYS');

  Future<T> _exclusive<T>(Future<T> Function() action) async {
    if (_busy) throw const CommandException('Another operation is in progress.');
    if (_tunnel == null) throw const CommandException('The device is not connected.');
    _busy = true;
    try {
      return await action();
    } finally {
      _busy = false;
    }
  }

  Future<String> requestPassword(String site, String login, {required bool reveal}) {
    return _exclusive(() async {
      final event = reveal ? 'DISPLAYED' : 'TRANSMITTED';
      final message = await _expect(
        (m) => m.isEvent('PASS', event) || _isFailure(m, {'PASS', 'AUTH'}),
        {'cmd': reveal ? 'SHOW_PASS' : 'GET_PASS', 'site': site, 'login': login},
        const Duration(seconds: 30),
      );
      if (reveal && (message.data['site'] != site || message.data['login'] != login)) {
        throw const CommandException('The device answered for a different entry.');
      }
      final password = message.data['password'];
      if (password is! String || password.isEmpty) {
        throw const CommandException('The device returned no password.');
      }
      return password;
    });
  }

  Future<String> generatePassword(String site, String login) {
    return _exclusive(() async {
      final message = await _expect(
        (m) => m.isEvent('PASS', 'SAVED') || _isFailure(m, {'PASS', 'AUTH', 'STORAGE'}),
        {'cmd': 'SAVE_PASS', 'site': site, 'login': login, 'autogen': true},
        const Duration(seconds: 30),
      );
      final password = message.data['generated_password'];
      if (password is! String || password.isEmpty) {
        throw const CommandException('The device returned no password.');
      }
      return password;
    });
  }

  Future<List<PasswordEntry>> listPasswords() {
    return _exclusive(() async {
      final message = await _expect(
        (m) => m.isEvent('PASS', 'LIST') || _isFailure(m, {'PASS', 'AUTH'}),
        {'cmd': 'LIST_PASS'},
        const Duration(seconds: 20),
      );
      return _passwordList(message.data['items']);
    });
  }

  Future<String> exportBackup(String passphrase, {void Function(double)? onProgress}) {
    return _exclusive(() async {
      List<String?>? chunks;
      var totalLength = 0;
      var checksum = '';
      var received = 0;
      final collector = _messages.stream.listen((m) {
        if (m.isEvent('BACKUP', 'EXPORT_START')) {
          final count = _integer(m.data['total_chunks']) ?? 0;
          if (count > 0 && count <= 8192) chunks = List<String?>.filled(count, null);
          totalLength = _integer(m.data['total_len']) ?? 0;
          checksum = '${m.data['sha256']}';
        } else if (m.isEvent('BACKUP', 'EXPORT_CHUNK')) {
          final list = chunks;
          final index = _integer(m.data['seq']);
          if (list == null || index == null || index < 0 || index >= list.length) return;
          if (list[index] == null) received++;
          list[index] = '${m.data['data']}';
          onProgress?.call(received / list.length);
        }
      });
      try {
        await _expect(
          (m) => m.isEvent('BACKUP', 'EXPORT_DONE') || _isFailure(m, {'BACKUP', 'AUTH'}),
          {'cmd': 'BACKUP_EXPORT', 'passphrase': passphrase},
          const Duration(seconds: 120),
        );
      } finally {
        await collector.cancel();
      }
      final list = chunks;
      if (list == null || list.contains(null)) {
        throw const CommandException('Incomplete transfer from the device.');
      }
      final archive = list.join();
      if (archive.length != totalLength) {
        throw const CommandException('Incomplete transfer from the device.');
      }
      if (sha256Hex(archive) != checksum) {
        throw const CommandException('Checksum mismatch, try again.');
      }
      return archive;
    });
  }

  Future<String> importBackup(
    String archive,
    String passphrase, {
    required bool overwrite,
    void Function(double)? onProgress,
  }) {
    return _exclusive(() async {
      final text = archive.trim();
      if (text.isEmpty || !RegExp(r'^[0-9a-fA-F]+$').hasMatch(text)) {
        throw const CommandException('That does not look like a valid backup file.');
      }
      try {
        await _expect(
          (m) => m.isEvent('BACKUP', 'IMPORT_READY') || _isFailure(m, {'BACKUP', 'AUTH'}),
          {'cmd': 'BACKUP_IMPORT_BEGIN', 'total_len': text.length, 'sha256': sha256Hex(text)},
          const Duration(seconds: 15),
        );
        for (var offset = 0; offset < text.length; offset += _importChunk) {
          final end = offset + _importChunk < text.length ? offset + _importChunk : text.length;
          await send({'cmd': 'BACKUP_IMPORT_CHUNK', 'data': text.substring(offset, end)});
          onProgress?.call(end / text.length);
        }
        final done = await _expect(
          (m) => m.isEvent('BACKUP', 'IMPORT_DONE') || _isFailure(m, {'BACKUP', 'AUTH'}),
          {'cmd': 'BACKUP_IMPORT_COMMIT', 'passphrase': passphrase, 'overwrite': overwrite},
          const Duration(seconds: 120),
        );
        return 'Restored ${done.data['imported'] ?? 0} item(s), '
            'skipped ${done.data['skipped'] ?? 0}.';
      } on CommandException {
        await send({'cmd': 'BACKUP_IMPORT_ABORT'});
        rethrow;
      }
    });
  }

  @override
  void dispose() {
    unawaited(_drop(null));
    super.dispose();
  }
}
