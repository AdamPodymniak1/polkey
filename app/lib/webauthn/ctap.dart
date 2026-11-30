import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import '../protocol/tunnel.dart';
import 'cbor.dart';

const int pinProtocol = 1;
const int permissionRegister = 0x01;
const int permissionAssert = 0x02;

typedef CtapTransport = Future<Uint8List> Function(Uint8List request);

class CtapException implements Exception {
  const CtapException(this.code);
  final int code;
  @override
  String toString() => 'The key answered with error 0x${code.toRadixString(16).padLeft(2, '0')}';
}

class AuthenticatorInfo {
  AuthenticatorInfo(Map<Object, Object?> reply) {
    final options = reply[4];
    bool option(String name) => options is Map && options[name] == true;
    clientPin = option('clientPin');
    builtInVerification = option('uv');
    scopedTokens = option('pinUvAuthToken');
    forcePinChange = reply[12] == true;
    maxCredentialCount = reply[7] is int ? reply[7] as int : 1;
    maxCredentialIdLength = reply[8] is int ? reply[8] as int : 1023;
    transports = _strings(reply[9]) ?? const ['usb'];
    extensions = _strings(reply[2]) ?? const [];
    final list = reply[10];
    algorithms = list is List
        ? [for (final entry in list) if (entry is Map && entry['alg'] is int) entry['alg'] as int]
        : const [];
  }

  static List<String>? _strings(Object? value) =>
      value is List ? value.whereType<String>().toList() : null;

  late final bool clientPin;
  late final bool builtInVerification;
  late final bool scopedTokens;
  late final bool forcePinChange;
  late final int maxCredentialCount;
  late final int maxCredentialIdLength;
  late final List<String> transports;
  late final List<String> extensions;
  late final List<int> algorithms;
}

Uint8List _cbc(bool encrypt, Uint8List key, Uint8List data) {
  if (data.isEmpty || data.length % 16 != 0) {
    throw const FormatException('Data is not a whole number of blocks');
  }
  final cipher = CBCBlockCipher(AESEngine())
    ..init(encrypt, ParametersWithIV(KeyParameter(key), Uint8List(16)));
  final out = Uint8List(data.length);
  for (var offset = 0; offset < data.length; offset += 16) {
    cipher.processBlock(data, offset, out, offset);
  }
  return out;
}

class HmacSecretInput {
  HmacSecretInput(this.input, this._secret);
  final Map<int, Object> input;
  final Uint8List _secret;
  Uint8List decrypt(Uint8List output) => _cbc(false, _secret, output);
}

class _Agreement {
  _Agreement(this.publicKey, this.secret);
  final Map<int, Object> publicKey;
  final Uint8List secret;
}

class CtapClient {
  CtapClient(this._transport, {Random? random}) : _random = random ?? Random.secure();

  final CtapTransport _transport;
  final Random _random;
  AuthenticatorInfo? _info;

  Future<Map<Object, Object?>> command(int code, [Map<int, Object?>? parameters]) async {
    final request = joinBytes([
      [code],
      if (parameters != null) cborEncode(parameters),
    ]);
    final response = await _transport(request);
    if (response.isEmpty) throw const FormatException('Empty answer from the key');
    if (response[0] != 0) throw CtapException(response[0]);
    if (response.length == 1) return const {};
    final value = cborDecode(Uint8List.sublistView(response, 1));
    if (value is! Map<Object, Object?>) throw const FormatException('Unexpected answer from the key');
    return value;
  }

  Future<AuthenticatorInfo> info() async => _info ??= AuthenticatorInfo(await command(0x04));

  Future<_Agreement> _agreement() async {
    final reply = await command(0x06, {1: pinProtocol, 2: 2});
    final key = reply[1];
    if (key is! Map || key[-2] is! Uint8List || key[-3] is! Uint8List) {
      throw const FormatException('The key sent no key agreement key');
    }
    final peer = P256.decodePublic(joinBytes([
      [4],
      key[-2] as Uint8List,
      key[-3] as Uint8List,
    ]));
    final scalar = P256.randomScalar(_random);
    final shared = (peer * scalar)!;
    final secret = sha256(P256.toBytes32(shared.x!.toBigInteger()!));
    final own = P256.publicKey(scalar);
    return _Agreement({
      1: 2,
      3: -25,
      -1: 1,
      -2: Uint8List.fromList(own.sublist(1, 33)),
      -3: Uint8List.fromList(own.sublist(33)),
    }, secret);
  }

  Future<int> pinRetries() async {
    final retries = (await command(0x06, {1: pinProtocol, 2: 1}))[3];
    return retries is int ? retries : 0;
  }

  Uint8List _token(Map<Object, Object?> reply, Uint8List secret) {
    final encrypted = reply[2];
    if (encrypted is! Uint8List) throw const FormatException('The key sent no token');
    return _cbc(false, secret, encrypted);
  }

  Future<Uint8List> pinToken(String pin, int permissions, String rpId) async {
    final scoped = (await info()).scopedTokens;
    final agreement = await _agreement();
    final hash = Uint8List.fromList(sha256(utf8.encode(pin)).sublist(0, 16));
    final reply = await command(0x06, {
      1: pinProtocol,
      2: scoped ? 9 : 5,
      3: agreement.publicKey,
      6: _cbc(true, agreement.secret, hash),
      if (scoped) 9: permissions,
      if (scoped) 10: rpId,
    });
    return _token(reply, agreement.secret);
  }

  Future<Uint8List> verificationToken(int permissions, String rpId) async {
    final agreement = await _agreement();
    final reply = await command(0x06, {
      1: pinProtocol,
      2: 6,
      3: agreement.publicKey,
      9: permissions,
      10: rpId,
    });
    return _token(reply, agreement.secret);
  }

  static Uint8List authenticate(Uint8List token, Uint8List hash) =>
      Uint8List.fromList(hmacSha256(token, hash).sublist(0, 16));

  Future<HmacSecretInput> hmacSecretInput(List<Uint8List> salts) async {
    final agreement = await _agreement();
    final encrypted = _cbc(true, agreement.secret, joinBytes(salts));
    final tag = Uint8List.fromList(hmacSha256(agreement.secret, encrypted).sublist(0, 16));
    return HmacSecretInput({1: agreement.publicKey, 2: encrypted, 3: tag}, agreement.secret);
  }
}
