import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';
import 'package:polkey/protocol/tunnel.dart';
import 'package:polkey/session/pin_store.dart';
import 'package:polkey/transport/transport.dart';

class MemoryPinStore implements PinStore {
  String? identity;
  @override
  Future<String?> load() async => identity;
  @override
  Future<void> save(String value) async => identity = value;
  @override
  Future<void> clear() async => identity = null;
}

class DeviceIdentity {
  DeviceIdentity() : secret = P256.randomScalar(Random.secure());
  final BigInt secret;
  String get publicHex => bytesToHex(P256.publicKey(secret));
}

class FakeDevice implements LineTransport {
  FakeDevice(this.identity, {this.isBluetooth = false});

  final DeviceIdentity identity;
  @override
  final bool isBluetooth;
  @override
  bool get isNfc => false;
  @override
  String get label => 'fake';

  final StreamController<String> _lines = StreamController<String>();
  final List<Map<String, dynamic>> received = [];
  void Function(Map<String, dynamic> command)? onCommand;
  bool corruptSignature = false;
  bool silent = false;
  bool closed = false;
  Uint8List? _receiveKey;
  Uint8List? _sendKey;
  int _sendCounter = 0;
  int _receiveCounter = -1;
  String? lastFrame;

  @override
  Stream<String> get lines => _lines.stream;

  @override
  Future<void> write(String line) async {
    if (closed) throw const TransportException('closed');
    if (silent) return;
    if (line.startsWith('DH_INIT:')) {
      _handshake(hexToBytes(line.substring(8)));
      return;
    }
    final parts = line.substring(4).split(':');
    final nonce = hexToBytes(parts[0]);
    final counter = ByteData.sublistView(nonce).getUint64(4);
    if (counter <= _receiveCounter) throw StateError('counter went backwards');
    _receiveCounter = counter;
    final plain = _gcm(false, _receiveKey!, nonce, hexToBytes(parts[1]));
    final command = jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
    received.add(command);
    onCommand?.call(command);
  }

  void _handshake(Uint8List hostPublic) {
    final ephemeral = P256.randomScalar(Random.secure());
    final devicePublic = P256.publicKey(ephemeral);
    final transcript = Uint8List.fromList(
        [...utf8.encode(tunnelLabel), ...hostPublic, ...devicePublic]);
    final random = FortunaRandom()
      ..seed(KeyParameter(Uint8List.fromList(
          List.generate(32, (_) => Random.secure().nextInt(256)))));
    final signer = ECDSASigner(SHA256Digest())
      ..init(
          true,
          ParametersWithRandom(
              PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(identity.secret, P256.domain)),
              random));
    final signature = signer.generateSignature(transcript) as ECSignature;
    final raw = [...P256.toBytes32(signature.r), ...P256.toBytes32(signature.s)];
    if (corruptSignature) raw[5] ^= 1;
    final shared = (P256.decodePublic(hostPublic) * ephemeral)!;
    final base = sha256(P256.toBytes32(shared.x!.toBigInteger()!));
    _receiveKey = hmacSha256(base, [...utf8.encode('h2d'), ...transcript]);
    _sendKey = hmacSha256(base, [...utf8.encode('d2h'), ...transcript]);
    _sendCounter = 0;
    _receiveCounter = -1;
    plain('DH_ACK:${bytesToHex(devicePublic)}:${identity.publicHex}:${bytesToHex(raw)}');
  }

  static Uint8List _gcm(bool encrypt, Uint8List key, Uint8List nonce, Uint8List input) {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(encrypt, AEADParameters(KeyParameter(key), 128, nonce, Uint8List(0)));
    return cipher.process(input);
  }

  void plain(String line) => _lines.add(line);

  void event(String module, String name, [Map<String, Object?>? data]) =>
      _seal({'type': 'event', 'module': module, 'event': name, 'data': ?data});

  void error(String module, String code, [String? message]) =>
      _seal({'type': 'error', 'module': module, 'error_code': code, 'message': ?message});

  void replay() => plain(lastFrame!);

  void _seal(Map<String, Object?> message) {
    final nonce = Uint8List(12);
    ByteData.sublistView(nonce).setUint64(4, _sendCounter++);
    final body = _gcm(true, _sendKey!, nonce, Uint8List.fromList(utf8.encode(jsonEncode(message))));
    lastFrame = 'ENC:${bytesToHex(nonce)}:${bytesToHex(body)}';
    plain(lastFrame!);
  }

  Future<void> unplug() async {
    closed = true;
    await _lines.close();
  }

  @override
  Future<void> close() async {
    if (closed) return;
    closed = true;
    unawaited(_lines.close());
  }
}
