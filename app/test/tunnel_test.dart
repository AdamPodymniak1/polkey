import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:polkey/protocol/tunnel.dart';

void main() {
  final cases = (jsonDecode(File('test/tunnel_vectors.json').readAsStringSync()) as List)
      .cast<Map<String, dynamic>>();

  BigInt scalar(Map<String, dynamic> c) => BigInt.parse(c['hostScalar'] as String, radix: 16);

  test('handshake and frames match the reference implementation', () {
    for (final c in cases) {
      final handshake = TunnelHandshake(privateScalar: scalar(c));
      expect(bytesToHex(handshake.hostPublic), c['hostPublic']);
      expect(handshake.initLine, 'DH_INIT:${c['hostPublic']}');
      final tunnel = handshake.complete(c['ack'] as String);
      expect(tunnel.identity, c['identity']);
      expect(tunnel.pairingCode, c['code']);
      for (final frame in (c['sent'] as List).cast<Map<String, dynamic>>()) {
        expect(tunnel.seal(frame['text'] as String), frame['frame']);
      }
      for (final frame in (c['received'] as List).cast<Map<String, dynamic>>()) {
        expect(tunnel.open(frame['frame'] as String), frame['text']);
      }
    }
  });

  test('replayed, reordered and altered frames are refused', () {
    final c = cases.first;
    final tunnel = TunnelHandshake(privateScalar: scalar(c)).complete(c['ack'] as String);
    final frames = (c['received'] as List).cast<Map<String, dynamic>>();
    final first = frames[0]['frame'] as String;
    final second = frames[1]['frame'] as String;
    final altered = second.substring(0, second.length - 1) +
        (second.endsWith('0') ? '1' : '0');
    expect(tunnel.open(altered), isNull);
    expect(tunnel.open(second), isNotNull);
    expect(tunnel.open(second), isNull);
    expect(tunnel.open(first), isNull);
    final third = frames[2]['frame'] as String;
    expect(tunnel.open(third.replaceFirst('ENC:00000000', 'ENC:00000001')), isNull);
    expect(tunnel.open(c['sent'][2]['frame'] as String), isNull);
    expect(tunnel.open(third), isNotNull);
  });

  test('malformed frames are ignored', () {
    final c = cases.first;
    final tunnel = TunnelHandshake(privateScalar: scalar(c)).complete(c['ack'] as String);
    for (final line in [
      '',
      'ENC:',
      'ENC::',
      'ENC:00:11',
      'ENC:${'0' * 24}:zz',
      'ENC:${'z' * 24}:${'0' * 64}',
      'ENC:${'0' * 24}:${'0' * 33}',
      'ENC:${'0' * 24}:${'0' * 64}',
      'ENC:00000000ffffffffffffffff:${'0' * 64}',
      '{"type":"event"}',
    ]) {
      expect(tunnel.open(line), isNull, reason: line);
    }
  });

  test('a forged or damaged handshake reply is rejected', () {
    final c = cases.first;
    final ack = c['ack'] as String;
    final parts = ack.substring(7).split(':');
    final other = (cases[1]['ack'] as String).substring(7).split(':');
    String flip(String hex, int at) =>
        hex.substring(0, at) + (hex[at] == '0' ? '1' : '0') + hex.substring(at + 1);
    for (final bad in [
      'DH_ACK:${parts[0]}:${parts[1]}:${flip(parts[2], 20)}',
      'DH_ACK:${parts[0]}:${other[1]}:${parts[2]}',
      'DH_ACK:${other[0]}:${parts[1]}:${parts[2]}',
      'DH_ACK:${flip(parts[0], 100)}:${parts[1]}:${parts[2]}',
      'DH_ACK:${parts[0]}:${flip(parts[1], 100)}:${parts[2]}',
      'DH_ACK:${'04'}${'0' * 128}:${parts[1]}:${parts[2]}',
      'DH_ACK:${parts[0]}:${parts[1]}:${'0' * 128}',
      'DH_ACK:${parts[0]}:${parts[1]}',
      'DH_ACK:${parts[0]}:${parts[1]}:${parts[2]}00',
      'DH_ACK:zz:${parts[1]}:${parts[2]}',
    ]) {
      expect(() => TunnelHandshake(privateScalar: scalar(c)).complete(bad),
          throwsA(anything),
          reason: bad.substring(0, 40));
    }
    expect(() => TunnelHandshake(privateScalar: scalar(cases[1])).complete(ack),
        throwsA(isA<TunnelException>()));
  });

  test('a handshake can be completed only once', () {
    final c = cases.first;
    final handshake = TunnelHandshake(privateScalar: scalar(c));
    handshake.complete(c['ack'] as String);
    expect(() => handshake.complete(c['ack'] as String), throwsA(isA<TunnelException>()));
  });

  test('random handshakes use different keys', () {
    expect(TunnelHandshake().initLine, isNot(TunnelHandshake().initLine));
  });

  test('curve parameters accept the generator', () {
    final generator = P256.domain.G.getEncoded(false);
    expect(P256.decodePublic(generator), P256.domain.G);
  });
}
