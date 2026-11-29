import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

const String tunnelLabel = 'polkey-tunnel-v2';

class TunnelException implements Exception {
  const TunnelException(this.message);
  final String message;
  @override
  String toString() => message;
}

String bytesToHex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

final RegExp _hexPattern = RegExp(r'^(?:[0-9a-fA-F]{2})*$');

Uint8List hexToBytes(String hex) {
  if (!_hexPattern.hasMatch(hex)) {
    throw const TunnelException('Malformed hexadecimal data');
  }
  final out = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

Uint8List sha256(List<int> data) => SHA256Digest().process(Uint8List.fromList(data));

Uint8List hmacSha256(Uint8List key, List<int> data) {
  final mac = HMac(SHA256Digest(), 64)..init(KeyParameter(key));
  return mac.process(Uint8List.fromList(data));
}

String sha256Hex(String text) => bytesToHex(sha256(utf8.encode(text)));

String pairingCodeFor(List<int> identity) {
  final hex = bytesToHex(sha256(identity).sublist(0, 4)).toUpperCase();
  return '${hex.substring(0, 4)}-${hex.substring(4)}';
}

class P256 {
  static final ECDomainParameters domain = ECDomainParameters('prime256v1');
  static final BigInt prime = BigInt.parse(
      'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
      radix: 16);
  static final BigInt b = BigInt.parse(
      '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
      radix: 16);

  static BigInt toInteger(List<int> bytes) =>
      bytes.fold(BigInt.zero, (value, byte) => (value << 8) | BigInt.from(byte));

  static Uint8List toBytes32(BigInt value) {
    final out = Uint8List(32);
    var rest = value;
    for (var i = 31; i >= 0; i--) {
      out[i] = (rest & BigInt.from(0xff)).toInt();
      rest >>= 8;
    }
    return out;
  }

  static ECPoint decodePublic(Uint8List encoded) {
    if (encoded.length != 65 || encoded[0] != 0x04) {
      throw const TunnelException('Invalid public key');
    }
    final x = toInteger(encoded.sublist(1, 33));
    final y = toInteger(encoded.sublist(33));
    if (x >= prime || y >= prime) {
      throw const TunnelException('Invalid public key');
    }
    final left = (y * y) % prime;
    final right = (x * x * x - BigInt.from(3) * x + b) % prime;
    if (left != right) {
      throw const TunnelException('Public key is not on the curve');
    }
    return domain.curve.createPoint(x, y);
  }

  static BigInt randomScalar(Random random) {
    while (true) {
      final candidate = toInteger(List<int>.generate(32, (_) => random.nextInt(256)));
      if (candidate > BigInt.zero && candidate < domain.n) return candidate;
    }
  }

  static Uint8List publicKey(BigInt scalar) => (domain.G * scalar)!.getEncoded(false);
}

class TunnelHandshake {
  TunnelHandshake({BigInt? privateScalar})
      : _scalar = privateScalar ?? P256.randomScalar(Random.secure()) {
    hostPublic = P256.publicKey(_scalar!);
  }

  BigInt? _scalar;
  late final Uint8List hostPublic;

  String get initLine => 'DH_INIT:${bytesToHex(hostPublic)}';

  Tunnel complete(String ackLine) {
    final scalar = _scalar;
    if (scalar == null || !ackLine.startsWith('DH_ACK:')) {
      throw const TunnelException('Malformed handshake reply');
    }
    final parts = ackLine.substring(7).trim().split(':');
    if (parts.length != 3) {
      throw const TunnelException('Malformed handshake reply');
    }
    final devicePublic = hexToBytes(parts[0]);
    final identity = hexToBytes(parts[1]);
    final signature = hexToBytes(parts[2]);
    if (devicePublic.length != 65 || identity.length != 65 || signature.length != 64) {
      throw const TunnelException('Malformed handshake reply');
    }

    final transcript = Uint8List.fromList(
        [...utf8.encode(tunnelLabel), ...hostPublic, ...devicePublic]);

    final verifier = ECDSASigner(SHA256Digest())
      ..init(false, PublicKeyParameter<ECPublicKey>(
          ECPublicKey(P256.decodePublic(identity), P256.domain)));
    final genuine = verifier.verifySignature(
        transcript,
        ECSignature(P256.toInteger(signature.sublist(0, 32)),
            P256.toInteger(signature.sublist(32))));
    if (!genuine) {
      throw const TunnelException('Device signature is not valid');
    }

    final shared = P256.decodePublic(devicePublic) * scalar;
    if (shared == null || shared.isInfinity) {
      throw const TunnelException('Key agreement failed');
    }
    final base = sha256(P256.toBytes32(shared.x!.toBigInteger()!));
    _scalar = null;

    return Tunnel._(
      hmacSha256(base, [...utf8.encode('h2d'), ...transcript]),
      hmacSha256(base, [...utf8.encode('d2h'), ...transcript]),
      bytesToHex(identity),
      pairingCodeFor(identity),
    );
  }
}

class Tunnel {
  Tunnel._(this._sendKey, this._receiveKey, this.identity, this.pairingCode);

  final Uint8List _sendKey;
  final Uint8List _receiveKey;
  final String identity;
  final String pairingCode;
  int _sendCounter = 0;
  int _receiveCounter = -1;

  static Uint8List _process(bool encrypt, Uint8List key, Uint8List nonce, Uint8List input) {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(encrypt, AEADParameters(KeyParameter(key), 128, nonce, Uint8List(0)));
    return cipher.process(input);
  }

  String seal(String text) {
    final nonce = Uint8List(12);
    ByteData.sublistView(nonce).setUint64(4, _sendCounter++);
    final sealed = _process(true, _sendKey, nonce, Uint8List.fromList(utf8.encode(text)));
    return 'ENC:${bytesToHex(nonce)}:${bytesToHex(sealed)}';
  }

  String? open(String line) {
    if (!line.startsWith('ENC:')) return null;
    final parts = line.substring(4).trim().split(':');
    if (parts.length != 2 || parts[0].length != 24 || parts[1].length < 32) return null;
    try {
      final nonce = hexToBytes(parts[0]);
      final view = ByteData.sublistView(nonce);
      final counter = view.getUint64(4);
      if (view.getUint32(0) != 0 || counter < 0 || counter <= _receiveCounter) return null;
      final plain = _process(false, _receiveKey, nonce, hexToBytes(parts[1]));
      _receiveCounter = counter;
      return utf8.decode(plain, allowMalformed: true).trim();
    } on Object {
      return null;
    }
  }

  void destroy() {
    _sendKey.fillRange(0, _sendKey.length, 0);
    _receiveKey.fillRange(0, _receiveKey.length, 0);
  }
}
